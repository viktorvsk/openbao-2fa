package mobileauth

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"io"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"golang.org/x/time/rate"
)

const (
	defaultChallengeTTL = 2 * time.Minute
	defaultPollTimeout  = 8 * time.Second
	defaultTokenTTL     = "720h" // 30 days
	defaultWrapTTL      = "120s"
	maxPending          = 20
	verifyAlphabet      = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"
)

// LoginRequest describes a pending mobile app login waiting for owner Telegram approval.
type LoginRequest struct {
	ChallengeID string
	VerifyCode  string
	DeviceName  string
	ClientIP    string
	UserAgent   string
	TokenTTL    string
	ExpiresIn   time.Duration
}

// WrappedToken holds an OpenBao response-wrapped token returned upon owner approval.
type WrappedToken struct {
	Token    string
	Accessor string
	TTL      int
}

// TokenMinter mints single-use wrapped KV-admin tokens from OpenBao.
type TokenMinter interface {
	IsSealed(ctx context.Context) (bool, error)
	CreateKVAdminWrappedToken(ctx context.Context, deviceName, tokenTTL, wrapTTL string) (*WrappedToken, error)
}

// Notifier pushes an interactive login approval card to the owner's Telegram chat.
type Notifier interface {
	NotifyLogin(ctx context.Context, req LoginRequest) error
}

// Config configures the Telegram-backed mobile login Manager.
type Config struct {
	Minter       TokenMinter
	Notifier     Notifier
	PublicURL    string
	TokenTTL     string
	WrapTTL      string
	ChallengeTTL time.Duration
	PollTimeout  time.Duration
	Logger       *slog.Logger
	// PerIPLimit & GlobalLimit control anti-spam rate limiting on /auth/telegram/start.
	PerIPLimit  rate.Limit
	PerIPBurst  int
	GlobalLimit rate.Limit
	GlobalBurst int
}

type challengeState int

const (
	statePending challengeState = iota
	stateApproved
	stateDenied
)

type challenge struct {
	id         string
	pollSecret string
	verifyCode string
	deviceName string
	clientIP   string
	userAgent  string
	expiresAt  time.Time

	state     challengeState
	wrapToken string
	wrapTTL   int
	doneCh    chan struct{}
}

// Manager coordinates owner-approved mobile app login challenges via Telegram.
type Manager struct {
	cfg    Config
	logger *slog.Logger

	mu         sync.Mutex
	challenges map[string]*challenge

	rateMu      sync.Mutex
	globalLimit *rate.Limiter
	ipLimiters  map[string]*ipLimiterEntry
}

type ipLimiterEntry struct {
	limiter  *rate.Limiter
	lastSeen time.Time
}

// New creates a mobile login Manager.
func New(cfg Config) *Manager {
	if cfg.TokenTTL == "" {
		cfg.TokenTTL = defaultTokenTTL
	}
	if cfg.WrapTTL == "" {
		cfg.WrapTTL = defaultWrapTTL
	}
	if cfg.ChallengeTTL <= 0 {
		cfg.ChallengeTTL = defaultChallengeTTL
	}
	if cfg.PollTimeout <= 0 {
		cfg.PollTimeout = defaultPollTimeout
	}
	if cfg.PerIPLimit <= 0 {
		// 5 login requests per 10 minutes per IP.
		cfg.PerIPLimit = rate.Every(2 * time.Minute)
	}
	if cfg.PerIPBurst <= 0 {
		cfg.PerIPBurst = 5
	}
	if cfg.GlobalLimit <= 0 {
		// 10 login requests per 10 minutes globally.
		cfg.GlobalLimit = rate.Every(1 * time.Minute)
	}
	if cfg.GlobalBurst <= 0 {
		cfg.GlobalBurst = 10
	}
	logger := cfg.Logger
	if logger == nil {
		logger = slog.Default()
	}

	return &Manager{
		cfg:         cfg,
		logger:      logger,
		challenges:  make(map[string]*challenge),
		globalLimit: rate.NewLimiter(cfg.GlobalLimit, cfg.GlobalBurst),
		ipLimiters:  make(map[string]*ipLimiterEntry),
	}
}

// RegisterRoutes mounts the mobile Telegram login and deep-link pairing routes.
func (m *Manager) RegisterRoutes(mux *http.ServeMux) {
	mux.HandleFunc("/auth/telegram/start", m.handleStart)
	mux.HandleFunc("/auth/telegram/poll", m.handlePoll)
	mux.HandleFunc("/pair", m.handlePairPage)
}

// Approve is invoked by the Telegram bot callback handler ONLY after verifying
// the clicking user is in TELEGRAM_ALLOWED_USER_IDS and TELEGRAM_CHAT_ID.
func (m *Manager) Approve(ctx context.Context, challengeID string) (string, error) {
	m.mu.Lock()
	m.purgeExpiredLocked(time.Now())
	ch, ok := m.challenges[challengeID]
	if !ok {
		m.mu.Unlock()
		return "", errors.New("login request expired or already completed")
	}
	if ch.state != statePending {
		m.mu.Unlock()
		return "", errors.New("login request already decided")
	}
	deviceName := ch.deviceName
	verifyCode := ch.verifyCode
	m.mu.Unlock()

	if m.cfg.Minter == nil {
		return "", errors.New("openbao token minter not configured")
	}
	wrapped, err := m.cfg.Minter.CreateKVAdminWrappedToken(ctx, deviceName, m.cfg.TokenTTL, m.cfg.WrapTTL)
	if err != nil {
		return "", fmt.Errorf("mint kv-admin token: %w", err)
	}

	m.mu.Lock()
	defer m.mu.Unlock()
	ch, ok = m.challenges[challengeID]
	if !ok || ch.state != statePending {
		return "", errors.New("login request expired before approval completed")
	}
	ch.state = stateApproved
	ch.wrapToken = wrapped.Token
	ch.wrapTTL = wrapped.TTL
	// Ensure the approved wrap token remains claimable for a full 2 minutes after
	// approval so switching back from Telegram on iOS never races with expiry.
	minExpiry := time.Now().Add(2 * time.Minute)
	if ch.expiresAt.Before(minExpiry) {
		ch.expiresAt = minExpiry
	}
	close(ch.doneCh)

	m.logger.Info("approved mobile kv-admin login via telegram",
		"device", deviceName,
		"verify_code", verifyCode,
		"token_ttl", m.cfg.TokenTTL,
	)
	return verifyCode, nil
}

// Deny rejects a pending login challenge.
func (m *Manager) Deny(_ context.Context, challengeID string) (string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.purgeExpiredLocked(time.Now())

	ch, ok := m.challenges[challengeID]
	if !ok {
		return "", errors.New("login request expired or already completed")
	}
	if ch.state != statePending {
		return "", errors.New("login request already decided")
	}
	ch.state = stateDenied
	verifyCode := ch.verifyCode
	close(ch.doneCh)
	m.logger.Info("denied mobile kv-admin login via telegram", "device", ch.deviceName, "verify_code", verifyCode)
	return verifyCode, nil
}

// IssueDirectLogin mints a single-use wrapped 30d KV-admin token for the owner's `/login`
// Telegram command and returns the wrap token, TTL, and pairing URL (using #fragment so
// the wrap token is never sent in HTTP requests or proxy access logs).
func (m *Manager) IssueDirectLogin(ctx context.Context, actor string) (wrapToken string, wrapTTL int, pairURL string, err error) {
	if m.cfg.Minter == nil {
		return "", 0, "", errors.New("openbao token minter not configured")
	}
	sealed, err := m.cfg.Minter.IsSealed(ctx)
	if err != nil {
		return "", 0, "", fmt.Errorf("check openbao seal status: %w", err)
	}
	if sealed {
		return "", 0, "", errors.New("OpenBao is currently sealed — unseal it first from the scrt app or CLI")
	}

	wrapped, err := m.cfg.Minter.CreateKVAdminWrappedToken(ctx, "telegram-login:"+actor, m.cfg.TokenTTL, m.cfg.WrapTTL)
	if err != nil {
		return "", 0, "", err
	}
	base := strings.TrimRight(m.cfg.PublicURL, "/")
	if base != "" {
		pairURL = base + "/pair#" + wrapped.Token
	}
	return wrapped.Token, wrapped.TTL, pairURL, nil
}

// TokenTTL returns the configured KV-admin token lifetime (e.g. "720h").
func (m *Manager) TokenTTL() string {
	return m.cfg.TokenTTL
}

func (m *Manager) handleStart(w http.ResponseWriter, r *http.Request) {
	setNoStoreHeaders(w)
	if r.Method != http.MethodPost {
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	if m.cfg.Notifier == nil || m.cfg.Minter == nil {
		writeJSONError(w, http.StatusServiceUnavailable, "Telegram login is not configured on this server")
		return
	}

	clientIP := extractClientIP(r)
	if !m.allowStart(clientIP) {
		writeJSONError(w, http.StatusTooManyRequests, "too many login requests; please wait a couple minutes or send /login in Telegram")
		return
	}

	sealed, err := m.cfg.Minter.IsSealed(r.Context())
	if err != nil {
		m.logger.Warn("failed to check openbao seal status on login start", "error", err)
		writeJSONError(w, http.StatusBadGateway, "upstream OpenBao server unreachable")
		return
	}
	if sealed {
		writeJSONError(w, http.StatusServiceUnavailable, "OpenBao is sealed; unseal the vault before signing in")
		return
	}

	var reqBody struct {
		DeviceName string `json:"device_name"`
	}
	_ = json.NewDecoder(io.LimitReader(r.Body, 8<<10)).Decode(&reqBody)
	deviceName := sanitizeLine(reqBody.DeviceName, 80)
	if deviceName == "" {
		deviceName = "iOS Device"
	}

	challengeID, err := randomHex(16)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "failed to generate challenge")
		return
	}
	pollSecret, err := randomHex(32)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "failed to generate poll secret")
		return
	}
	verifyCode, err := randomVerifyCode()
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "failed to generate verify code")
		return
	}

	now := time.Now()
	ch := &challenge{
		id:         challengeID,
		pollSecret: pollSecret,
		verifyCode: verifyCode,
		deviceName: deviceName,
		clientIP:   clientIP,
		userAgent:  sanitizeLine(r.UserAgent(), 140),
		expiresAt:  now.Add(m.cfg.ChallengeTTL),
		state:      statePending,
		doneCh:     make(chan struct{}),
	}

	m.mu.Lock()
	m.purgeExpiredLocked(now)
	if len(m.challenges) >= maxPending {
		m.mu.Unlock()
		writeJSONError(w, http.StatusTooManyRequests, "too many pending login requests")
		return
	}
	m.challenges[challengeID] = ch
	m.mu.Unlock()

	notifyErr := m.cfg.Notifier.NotifyLogin(r.Context(), LoginRequest{
		ChallengeID: challengeID,
		VerifyCode:  verifyCode,
		DeviceName:  deviceName,
		ClientIP:    ch.clientIP,
		UserAgent:   ch.userAgent,
		TokenTTL:    m.cfg.TokenTTL,
		ExpiresIn:   m.cfg.ChallengeTTL,
	})
	if notifyErr != nil {
		m.mu.Lock()
		delete(m.challenges, challengeID)
		m.mu.Unlock()
		m.logger.Error("failed to send telegram login notification", "error", notifyErr)
		writeJSONError(w, http.StatusBadGateway, "failed to send Telegram approval prompt")
		return
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"challenge_id": challengeID,
		"poll_secret":  pollSecret,
		"verify_code":  verifyCode,
		"expires_in":   int(m.cfg.ChallengeTTL.Seconds()),
		"token_ttl":    m.cfg.TokenTTL,
	})
}

func (m *Manager) handlePoll(w http.ResponseWriter, r *http.Request) {
	setNoStoreHeaders(w)
	if r.Method != http.MethodPost {
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}

	var reqBody struct {
		ChallengeID string `json:"challenge_id"`
		PollSecret  string `json:"poll_secret"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 8<<10)).Decode(&reqBody); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid JSON payload")
		return
	}

	m.mu.Lock()
	m.purgeExpiredLocked(time.Now())
	ch, ok := m.challenges[reqBody.ChallengeID]
	if !ok {
		m.mu.Unlock()
		writeJSON(w, http.StatusOK, map[string]any{"status": "expired"})
		return
	}
	if subtle.ConstantTimeCompare([]byte(ch.pollSecret), []byte(reqBody.PollSecret)) != 1 {
		m.mu.Unlock()
		writeJSONError(w, http.StatusForbidden, "invalid poll secret")
		return
	}
	// Fast path: if already decided, respond immediately without waiting.
	alreadyDecided := ch.state != statePending
	doneCh := ch.doneCh
	expiresAt := ch.expiresAt
	m.mu.Unlock()

	if !alreadyDecided {
		waitDur := m.cfg.PollTimeout
		if rem := time.Until(expiresAt); rem < waitDur {
			waitDur = rem
		}
		if waitDur > 0 {
			timer := time.NewTimer(waitDur)
			select {
			case <-doneCh:
				timer.Stop()
			case <-timer.C:
			case <-r.Context().Done():
				timer.Stop()
				return
			}
		}
	}

	// Never deliver or mutate state if the client's socket already closed.
	if r.Context().Err() != nil {
		return
	}

	m.mu.Lock()
	defer m.mu.Unlock()
	ch, ok = m.challenges[reqBody.ChallengeID]
	if !ok || time.Now().After(ch.expiresAt) {
		delete(m.challenges, reqBody.ChallengeID)
		writeJSON(w, http.StatusOK, map[string]any{"status": "expired"})
		return
	}

	switch ch.state {
	case stateApproved:
		// Keep the approved challenge idempotently claimable by the same poll_secret until
		// expiresAt (2m). If a mobile app's backgrounded socket dropped the first response,
		// returning to foreground and re-polling safely retrieves the same OpenBao single-use
		// wrap_token (OpenBao enforces num_uses=1 on /v1/sys/wrapping/unwrap).
		m.logger.Info("delivered approved wrap token to mobile poller",
			"device", ch.deviceName,
			"verify_code", ch.verifyCode,
		)
		writeJSON(w, http.StatusOK, map[string]any{
			"status":     "approved",
			"wrap_token": ch.wrapToken,
			"wrap_ttl":   ch.wrapTTL,
			"token_ttl":  m.cfg.TokenTTL,
		})
	case stateDenied:
		writeJSON(w, http.StatusOK, map[string]any{"status": "denied"})
	default:
		rem := int(time.Until(ch.expiresAt).Seconds())
		if rem < 0 {
			rem = 0
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"status":     "pending",
			"expires_in": rem,
		})
	}
}

func (m *Manager) handlePairPage(w http.ResponseWriter, r *http.Request) {
	setNoStoreHeaders(w)
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'")
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}

	origin := resolveOrigin(r, m.cfg.PublicURL)
	page := fmt.Sprintf(`<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Open in scrt</title>
<style>
  body { font-family: -apple-system, BlinkMacSystemFont, sans-serif; background: #0f1115; color: #f5f7fa; display: flex; align-items: center; justify-content: center; min-height: 100vh; margin: 0; padding: 24px; box-sizing: border-box; }
  .card { max-width: 420px; width: 100%%; background: #181b22; border: 1px solid #2b303b; border-radius: 18px; padding: 28px; text-align: center; }
  h1 { font-size: 22px; margin: 0 0 10px; }
  p { color: #a3abb8; font-size: 15px; line-height: 1.5; margin: 0 0 20px; }
  a.btn, button { display: block; width: 100%%; box-sizing: border-box; padding: 14px 18px; border-radius: 12px; font-size: 16px; font-weight: 600; text-decoration: none; border: 0; cursor: pointer; margin-bottom: 10px; }
  a.btn { background: #2f7cf6; color: #fff; }
  button { background: #262b36; color: #e5e9f0; }
  .note { font-size: 12px; color: #7e8796; margin-top: 12px; }
</style>
</head>
<body>
<div class="card">
  <h1>Sign in to scrt</h1>
  <p id="msg">Opening the scrt app with your single-use wrapped login token...</p>
  <a id="openBtn" class="btn" href="#">Open scrt App</a>
  <button id="copyBtn" type="button">Copy Wrap Token</button>
  <div class="note">Single-use token · expires in 2 minutes · never sent in URL queries</div>
</div>
<script>
(function() {
  var wrap = (window.location.hash || '').replace(/^#/, '').trim();
  var server = %q;
  var openBtn = document.getElementById('openBtn');
  var copyBtn = document.getElementById('copyBtn');
  var msg = document.getElementById('msg');
  if (!wrap) {
    msg.textContent = 'No pairing token found in link. Send /login to your Telegram bot to generate a new one.';
    openBtn.style.display = 'none';
    copyBtn.style.display = 'none';
    return;
  }
  var deepLink = 'scrt://pair?server=' + encodeURIComponent(server) + '&wrap=' + encodeURIComponent(wrap);
  openBtn.href = deepLink;
  copyBtn.addEventListener('click', function() {
    navigator.clipboard.writeText(wrap).then(function() {
      copyBtn.textContent = 'Copied!';
    });
  });
  window.location.replace(deepLink);
})();
</script>
</body>
</html>`, html.EscapeString(origin))

	w.WriteHeader(http.StatusOK)
	_, _ = io.WriteString(w, page)
}

func (m *Manager) allowStart(ip string) bool {
	m.rateMu.Lock()
	defer m.rateMu.Unlock()

	if !m.globalLimit.Allow() {
		return false
	}
	now := time.Now()
	if len(m.ipLimiters) > 1024 {
		for k, v := range m.ipLimiters {
			if now.Sub(v.lastSeen) > 30*time.Minute {
				delete(m.ipLimiters, k)
			}
		}
	}
	entry, exists := m.ipLimiters[ip]
	if !exists {
		entry = &ipLimiterEntry{limiter: rate.NewLimiter(m.cfg.PerIPLimit, m.cfg.PerIPBurst)}
		m.ipLimiters[ip] = entry
	}
	entry.lastSeen = now
	return entry.limiter.Allow()
}

func (m *Manager) purgeExpiredLocked(now time.Time) {
	for id, ch := range m.challenges {
		if now.After(ch.expiresAt) {
			if ch.state == statePending {
				close(ch.doneCh)
			}
			delete(m.challenges, id)
		}
	}
}

func setNoStoreHeaders(w http.ResponseWriter) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("X-Frame-Options", "DENY")
	w.Header().Set("Referrer-Policy", "no-referrer")
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}

func writeJSONError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]any{"errors": []string{msg}})
}

func randomHex(nBytes int) (string, error) {
	buf := make([]byte, nBytes)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return hex.EncodeToString(buf), nil
}

func randomVerifyCode() (string, error) {
	out := make([]byte, 7)
	max := big.NewInt(int64(len(verifyAlphabet)))
	for i := 0; i < 6; i++ {
		n, err := rand.Int(rand.Reader, max)
		if err != nil {
			return "", err
		}
		pos := i
		if i >= 3 {
			pos = i + 1
		}
		out[pos] = verifyAlphabet[n.Int64()]
	}
	out[3] = '-'
	return string(out), nil
}

func extractClientIP(r *http.Request) string {
	if xff := strings.TrimSpace(r.Header.Get("X-Forwarded-For")); xff != "" {
		first := strings.TrimSpace(strings.Split(xff, ",")[0])
		if first != "" {
			return first
		}
	}
	if xri := strings.TrimSpace(r.Header.Get("X-Real-IP")); xri != "" {
		return xri
	}
	if host, _, err := net.SplitHostPort(strings.TrimSpace(r.RemoteAddr)); err == nil && host != "" {
		return host
	}
	return strings.TrimSpace(r.RemoteAddr)
}

func resolveOrigin(r *http.Request, configured string) string {
	if strings.TrimSpace(configured) != "" {
		return strings.TrimRight(strings.TrimSpace(configured), "/")
	}
	scheme := "https"
	if proto := strings.TrimSpace(strings.Split(r.Header.Get("X-Forwarded-Proto"), ",")[0]); proto != "" {
		scheme = proto
	} else if r.TLS == nil && strings.HasPrefix(r.Host, "127.0.0.1") || strings.HasPrefix(r.Host, "localhost") {
		scheme = "http"
	}
	host := strings.TrimSpace(strings.Split(r.Header.Get("X-Forwarded-Host"), ",")[0])
	if host == "" {
		host = r.Host
	}
	if host == "" {
		return "https://localhost:8080"
	}
	return scheme + "://" + host
}

func sanitizeLine(s string, maxRunes int) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return ""
	}
	var b strings.Builder
	count := 0
	for _, r := range s {
		if count >= maxRunes {
			break
		}
		if r == '\n' || r == '\r' || r == '\t' {
			b.WriteByte(' ')
		} else if r >= 32 {
			b.WriteRune(r)
		}
		count++
	}
	return strings.TrimSpace(b.String())
}
