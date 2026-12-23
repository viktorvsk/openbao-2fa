package telegram

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"html"
	"io"
	"log/slog"
	"net/http"
	"os"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/viktorvsk/openbao-2fa/internal/approval"
	"github.com/viktorvsk/openbao-2fa/internal/mobileauth"
)

const defaultAPIBase = "https://api.telegram.org"

// Config configures the Telegram 2FA approval strategy.
type Config struct {
	BotToken       string
	ChatID         int64
	AllowedUserIDs []int64
	BaseURL        string // Optional override for testing (defaults to https://api.telegram.org)
	HTTPClient     *http.Client
	Logger         *slog.Logger
}

// LoginHandler handles owner-only Telegram login approvals and /login commands.
type LoginHandler struct {
	Approve          func(ctx context.Context, challengeID string) (verifyCode string, err error)
	Deny             func(ctx context.Context, challengeID string) (verifyCode string, err error)
	IssueDirectLogin func(ctx context.Context, actor string) (wrapToken string, wrapTTL int, pairURL string, err error)
	TokenTTL         string
}

// Strategy implements approval.Strategy using Telegram inline-keyboard messages and long-polling.
type Strategy struct {
	cfg        Config
	baseURL    string
	httpClient *http.Client
	logger     *slog.Logger

	mu            sync.RWMutex
	shortAccessor map[string]string // fallback only if an accessor exceeds Telegram's 64-byte callback_data limit

	loginMu      sync.RWMutex
	loginHandler *LoginHandler
}

// New constructs a Telegram approval Strategy.
func New(cfg Config) (*Strategy, error) {
	cfg.BotToken = strings.TrimPrefix(strings.TrimSpace(cfg.BotToken), "bot")
	if cfg.BotToken == "" {
		return nil, errors.New("telegram bot token is required")
	}
	if cfg.ChatID == 0 {
		return nil, errors.New("telegram chat ID is required")
	}
	// For direct 1:1 chats (positive ChatID), default AllowedUserIDs to that user if unset.
	if len(cfg.AllowedUserIDs) == 0 && cfg.ChatID > 0 {
		cfg.AllowedUserIDs = []int64{cfg.ChatID}
	}
	if len(cfg.AllowedUserIDs) == 0 {
		return nil, errors.New("TELEGRAM_ALLOWED_USER_IDS is required when using a group TELEGRAM_CHAT_ID")
	}

	baseURL := strings.TrimRight(cfg.BaseURL, "/")
	if baseURL == "" {
		baseURL = defaultAPIBase
	}
	hc := cfg.HTTPClient
	if hc == nil {
		hc = &http.Client{Timeout: 35 * time.Second}
	}
	logger := cfg.Logger
	if logger == nil {
		logger = slog.Default()
	}

	return &Strategy{
		cfg:           cfg,
		baseURL:       baseURL,
		httpClient:    hc,
		logger:        logger,
		shortAccessor: make(map[string]string),
	}, nil
}

func (s *Strategy) Name() string {
	return "telegram"
}

// SetLoginHandler registers callbacks for owner-only mobile app logins via Telegram.
func (s *Strategy) SetLoginHandler(h LoginHandler) {
	s.loginMu.Lock()
	s.loginHandler = &h
	s.loginMu.Unlock()
}

// NotifyLogin sends an interactive mobile app login approval card strictly to the owner's chat.
func (s *Strategy) NotifyLogin(ctx context.Context, req mobileauth.LoginRequest) error {
	var sb strings.Builder
	sb.WriteString("📱 <b>scrt App Login Requested</b>\n\n")
	fmt.Fprintf(&sb, "🔑 <b>Verify Code:</b> <code>%s</code>\n", html.EscapeString(req.VerifyCode))
	fmt.Fprintf(&sb, "📲 <b>Device:</b> <code>%s</code>\n", html.EscapeString(req.DeviceName))
	ttl := req.TokenTTL
	if ttl == "" {
		ttl = "720h"
	}
	fmt.Fprintf(&sb, "🔐 <b>Scope:</b> <code>scrt-kv-admin</code> (expires in %s)\n", html.EscapeString(ttl))
	if req.ClientIP != "" {
		fmt.Fprintf(&sb, "🌐 <b>IP:</b> <code>%s</code>\n", html.EscapeString(req.ClientIP))
	}
	if req.UserAgent != "" {
		fmt.Fprintf(&sb, "🖥 <b>UA:</b> <code>%s</code>\n", html.EscapeString(req.UserAgent))
	}
	sb.WriteString("\n<i>Confirm the code above matches your app screen before approving.</i>")

	payload := map[string]any{
		"chat_id":                  s.cfg.ChatID,
		"text":                     sb.String(),
		"parse_mode":               "HTML",
		"disable_web_page_preview": true,
		"reply_markup": map[string]any{
			"inline_keyboard": [][]map[string]string{
				{
					{"text": "✅ Approve Login", "callback_data": "la:" + req.ChallengeID},
					{"text": "❌ Deny", "callback_data": "ld:" + req.ChallengeID},
				},
			},
		},
	}

	return s.callAPI(ctx, "sendMessage", payload, nil)
}

// Notify sends an HTML message with Approve / Deny inline buttons to the owner's Telegram chat.
func (s *Strategy) Notify(ctx context.Context, req approval.Request) error {
	text := FormatHTML(req)
	approveData, denyData := s.encodeCallbackTokens(req.Accessor)

	payload := map[string]any{
		"chat_id":                  s.cfg.ChatID,
		"text":                     text,
		"parse_mode":               "HTML",
		"disable_web_page_preview": true,
		"reply_markup": map[string]any{
			"inline_keyboard": [][]map[string]string{
				{
					{"text": "✅ Approve", "callback_data": approveData},
					{"text": "❌ Deny", "callback_data": denyData},
				},
			},
		},
	}

	return s.callAPI(ctx, "sendMessage", payload, nil)
}

// Run polls Telegram getUpdates until ctx is cancelled, invoking handler.Approve or handler.Deny
// when an authorized owner taps an inline button.
func (s *Strategy) Run(ctx context.Context, handler approval.DecisionHandler) error {
	s.logger.Info("starting telegram approval callback poller", "chat_id", s.cfg.ChatID)
	var offset int64
	backoff := time.Second

	for {
		if ctx.Err() != nil {
			return nil
		}

		updates, err := s.getUpdates(ctx, offset, 25)
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			s.logger.Warn("telegram getUpdates error, retrying", "error", err, "backoff", backoff)
			select {
			case <-ctx.Done():
				return nil
			case <-time.After(backoff):
			}
			if backoff < 15*time.Second {
				backoff *= 2
			}
			continue
		}
		backoff = time.Second

		for _, u := range updates {
			if u.UpdateID >= offset {
				offset = u.UpdateID + 1
			}
			if u.CallbackQuery != nil {
				s.handleCallback(ctx, u.CallbackQuery, handler)
			}
			if u.Message != nil {
				s.handleMessage(ctx, u.Message)
			}
		}
	}
}

// Provider wires CLI flags and environment variables for the Telegram strategy.
type Provider struct {
	token      string
	chatIDRaw  string
	allowedRaw string
}

// NewProvider returns an approval.Provider for Telegram.
func NewProvider() *Provider {
	return &Provider{}
}

func (p *Provider) Name() string {
	return "telegram"
}

func (p *Provider) BindFlags(fs *flag.FlagSet) {
	fs.StringVar(&p.token, "telegram-token", os.Getenv("TELEGRAM_BOT_TOKEN"), "Telegram Bot API token")
	fs.StringVar(&p.chatIDRaw, "telegram-chat-id", os.Getenv("TELEGRAM_CHAT_ID"), "Telegram chat ID to receive approval cards")
	fs.StringVar(&p.allowedRaw, "telegram-allowed-users", os.Getenv("TELEGRAM_ALLOWED_USER_IDS"), "Comma-separated Telegram user IDs allowed to approve")
}

func (p *Provider) Build(logger *slog.Logger) (approval.Strategy, bool, error) {
	if strings.TrimSpace(p.token) == "" {
		return nil, false, nil
	}
	chatID, err := strconv.ParseInt(strings.TrimSpace(p.chatIDRaw), 10, 64)
	if err != nil || chatID == 0 {
		return nil, false, errors.New("TELEGRAM_CHAT_ID (--telegram-chat-id) must be a valid non-zero integer when TELEGRAM_BOT_TOKEN is set")
	}
	allowedIDs, err := parseIDList(p.allowedRaw)
	if err != nil {
		return nil, false, fmt.Errorf("parse --telegram-allowed-users: %w", err)
	}

	st, err := New(Config{
		BotToken:       p.token,
		ChatID:         chatID,
		AllowedUserIDs: allowedIDs,
		Logger:         logger,
	})
	if err != nil {
		return nil, false, err
	}
	return st, true, nil
}

// FormatHTML renders a clean, HTML-escaped approval summary for Telegram.
func FormatHTML(req approval.Request) string {
	var sb strings.Builder
	sb.WriteString("🔐 <b>Secret Access Approval Requested</b>\n\n")

	who := req.Who
	if who == "" {
		who = "unknown"
	}
	fmt.Fprintf(&sb, "👤 <b>Who:</b> <code>%s</code>\n", html.EscapeString(who))
	if len(req.Policies) > 0 {
		fmt.Fprintf(&sb, "🏷 <b>Policies:</b> <code>%s</code>\n", html.EscapeString(strings.Join(req.Policies, ", ")))
	}
	if len(req.Meta) > 0 {
		keys := make([]string, 0, len(req.Meta))
		for k := range req.Meta {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		pairs := make([]string, 0, len(keys))
		for _, k := range keys {
			pairs = append(pairs, fmt.Sprintf("%s=%s", k, req.Meta[k]))
		}
		fmt.Fprintf(&sb, "🔖 <b>Caller Meta:</b> <code>%s</code>\n", html.EscapeString(strings.Join(pairs, ", ")))
	}

	if req.Reason != "" {
		fmt.Fprintf(&sb, "💬 <b>Why:</b> %s\n", html.EscapeString(req.Reason))
	} else {
		sb.WriteString("💬 <b>Why:</b> <i>(no reason provided)</i>\n")
	}

	sb.WriteString("\n")
	fmt.Fprintf(&sb, "📂 <b>Secret:</b> <code>%s</code>\n", html.EscapeString(req.SecretPath))
	op := req.Operation
	if op == "" {
		op = "access"
	}
	if req.HTTPMethod != "" {
		fmt.Fprintf(&sb, "⚡ <b>Action:</b> <code>%s</code> (%s)\n", html.EscapeString(op), html.EscapeString(req.HTTPMethod))
	} else {
		fmt.Fprintf(&sb, "⚡ <b>Action:</b> <code>%s</code>\n", html.EscapeString(op))
	}

	sb.WriteString("\n🌐 <b>Request Metadata:</b>\n")
	ip := req.ClientIP
	if ip == "" {
		ip = "unknown"
	}
	fmt.Fprintf(&sb, "• <b>IP:</b> <code>%s</code>\n", html.EscapeString(ip))

	ua := req.UserAgent
	if ua == "" {
		ua = "(empty)"
	}
	fmt.Fprintf(&sb, "• <b>UA:</b> <code>%s</code>\n", html.EscapeString(ua))

	ts := req.CreationTime
	if ts.IsZero() {
		ts = time.Now()
	}
	if req.WrapTTL > 0 {
		fmt.Fprintf(&sb, "• <b>Time:</b> %s (TTL: %s)\n",
			html.EscapeString(ts.Local().Format("2006-01-02 15:04:05 MST")),
			html.EscapeString(req.WrapTTL.String()),
		)
	} else {
		fmt.Fprintf(&sb, "• <b>Time:</b> %s\n", html.EscapeString(ts.Local().Format("2006-01-02 15:04:05 MST")))
	}
	fmt.Fprintf(&sb, "• <b>Accessor:</b> <code>%s</code>", html.EscapeString(req.Accessor))

	return sb.String()
}

type telegramUpdate struct {
	UpdateID      int64                  `json:"update_id"`
	Message       *telegramMessage       `json:"message"`
	CallbackQuery *telegramCallbackQuery `json:"callback_query"`
}

type telegramMessage struct {
	MessageID int64         `json:"message_id"`
	Text      string        `json:"text"`
	From      *telegramUser `json:"from"`
	Chat      struct {
		ID    int64  `json:"id"`
		Title string `json:"title"`
		Type  string `json:"type"`
	} `json:"chat"`
}

type telegramUser struct {
	ID        int64  `json:"id"`
	Username  string `json:"username"`
	FirstName string `json:"first_name"`
}

type telegramCallbackQuery struct {
	ID      string           `json:"id"`
	From    telegramUser     `json:"from"`
	Message *telegramMessage `json:"message"`
	Data    string           `json:"data"`
}

func (s *Strategy) getUpdates(ctx context.Context, offset int64, timeoutSec int) ([]telegramUpdate, error) {
	payload := map[string]any{
		"offset":          offset,
		"timeout":         timeoutSec,
		"allowed_updates": []string{"callback_query", "message"},
	}
	var out []telegramUpdate
	if err := s.callAPI(ctx, "getUpdates", payload, &out); err != nil {
		return nil, err
	}
	return out, nil
}

func (s *Strategy) handleCallback(ctx context.Context, cb *telegramCallbackQuery, handler approval.DecisionHandler) {
	if !s.isAuthorizedUser(cb) {
		s.logger.Warn("unauthorized telegram callback rejected",
			"user_id", cb.From.ID,
			"username", cb.From.Username,
		)
		_ = s.answerCallback(ctx, cb.ID, "⛔ Unauthorized approver", true)
		return
	}

	if strings.HasPrefix(cb.Data, "la:") || strings.HasPrefix(cb.Data, "ld:") {
		s.handleLoginCallback(ctx, cb)
		return
	}

	action, accessor, ok := s.decodeCallbackToken(cb.Data)
	if !ok {
		_ = s.answerCallback(ctx, cb.ID, "⚠️ Unknown or expired button payload", true)
		return
	}

	actor := formatTelegramActor(cb.From)
	nowStr := time.Now().Local().Format("15:04:05 MST")
	ackCtx, ackCancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer ackCancel()

	switch action {
	case "a":
		if handler.Approve == nil {
			_ = s.answerCallback(ackCtx, cb.ID, "⚠️ Approve handler not configured", true)
			return
		}
		approved, err := handler.Approve(ctx, accessor)
		if err != nil {
			s.logger.Error("control group approve failed", "accessor", accessor, "error", err)
			_ = s.answerCallback(ackCtx, cb.ID, fmt.Sprintf("⚠️ Failed: %v", err), true)
			return
		}
		statusLine := fmt.Sprintf("✅ <b>APPROVED</b> by %s at %s", html.EscapeString(actor), html.EscapeString(nowStr))
		if !approved {
			statusLine = fmt.Sprintf("⏳ <b>Recorded approval</b> by %s at %s (awaiting additional factors)", html.EscapeString(actor), html.EscapeString(nowStr))
		}
		s.logger.Info("secret request approved via telegram", "accessor", accessor, "by", actor, "approved", approved)
		_ = s.answerCallback(ackCtx, cb.ID, "✅ Approved! Client can now unwrap the secret.", false)
		s.appendDecisionToMessage(ackCtx, cb.Message, accessor, statusLine)

	case "d":
		if handler.Deny == nil {
			_ = s.answerCallback(ackCtx, cb.ID, "⚠️ Deny handler not configured", true)
			return
		}
		if err := handler.Deny(ctx, accessor); err != nil {
			s.logger.Error("control group deny failed", "accessor", accessor, "error", err)
			_ = s.answerCallback(ackCtx, cb.ID, fmt.Sprintf("⚠️ Failed: %v", err), true)
			return
		}
		statusLine := fmt.Sprintf("❌ <b>DENIED (token revoked)</b> by %s at %s", html.EscapeString(actor), html.EscapeString(nowStr))
		s.logger.Info("secret request denied via telegram", "accessor", accessor, "by", actor)
		_ = s.answerCallback(ackCtx, cb.ID, "❌ Denied & wrapping token revoked.", false)
		s.appendDecisionToMessage(ackCtx, cb.Message, accessor, statusLine)
	}
}

func (s *Strategy) isAuthorizedUser(cb *telegramCallbackQuery) bool {
	if cb.Message == nil || cb.Message.Chat.ID != s.cfg.ChatID {
		return false
	}
	if len(s.cfg.AllowedUserIDs) > 0 {
		return slices.Contains(s.cfg.AllowedUserIDs, cb.From.ID)
	}
	return false
}

func (s *Strategy) isAuthorizedMessage(msg *telegramMessage) bool {
	if msg == nil || msg.From == nil || msg.Chat.ID != s.cfg.ChatID {
		return false
	}
	if len(s.cfg.AllowedUserIDs) > 0 {
		return slices.Contains(s.cfg.AllowedUserIDs, msg.From.ID)
	}
	return false
}

func (s *Strategy) handleLoginCallback(ctx context.Context, cb *telegramCallbackQuery) {
	s.loginMu.RLock()
	lh := s.loginHandler
	s.loginMu.RUnlock()

	ackCtx, ackCancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer ackCancel()

	if lh == nil {
		_ = s.answerCallback(ackCtx, cb.ID, "⚠️ Mobile login handler not configured", true)
		return
	}

	actor := formatTelegramActor(cb.From)
	nowStr := time.Now().Local().Format("15:04:05 MST")

	if strings.HasPrefix(cb.Data, "la:") {
		challengeID := strings.TrimPrefix(cb.Data, "la:")
		if lh.Approve == nil {
			_ = s.answerCallback(ackCtx, cb.ID, "⚠️ Approve handler not configured", true)
			return
		}
		code, err := lh.Approve(ctx, challengeID)
		if err != nil {
			s.logger.Warn("mobile login approve failed", "error", err)
			_ = s.answerCallback(ackCtx, cb.ID, fmt.Sprintf("⚠️ %v", err), true)
			return
		}
		statusLine := fmt.Sprintf("✅ <b>LOGIN APPROVED</b> (%s) by %s at %s", html.EscapeString(code), html.EscapeString(actor), html.EscapeString(nowStr))
		_ = s.answerCallback(ackCtx, cb.ID, "✅ Login approved! Return to the scrt app.", false)
		s.appendDecisionToMessage(ackCtx, cb.Message, code, statusLine)
		return
	}

	if strings.HasPrefix(cb.Data, "ld:") {
		challengeID := strings.TrimPrefix(cb.Data, "ld:")
		if lh.Deny == nil {
			_ = s.answerCallback(ackCtx, cb.ID, "⚠️ Deny handler not configured", true)
			return
		}
		code, err := lh.Deny(ctx, challengeID)
		if err != nil {
			_ = s.answerCallback(ackCtx, cb.ID, fmt.Sprintf("⚠️ %v", err), true)
			return
		}
		statusLine := fmt.Sprintf("❌ <b>LOGIN DENIED</b> (%s) by %s at %s", html.EscapeString(code), html.EscapeString(actor), html.EscapeString(nowStr))
		_ = s.answerCallback(ackCtx, cb.ID, "❌ Login denied.", false)
		s.appendDecisionToMessage(ackCtx, cb.Message, code, statusLine)
	}
}

func (s *Strategy) handleMessage(ctx context.Context, msg *telegramMessage) {
	if !s.isAuthorizedMessage(msg) {
		var uid int64
		var uname string
		if msg != nil && msg.From != nil {
			uid = msg.From.ID
			uname = msg.From.Username
		}
		s.logger.Warn("unauthorized telegram message ignored", "user_id", uid, "username", uname)
		return
	}

	text := strings.TrimSpace(msg.Text)
	if text == "" {
		return
	}
	fields := strings.Fields(text)
	cmd := strings.ToLower(fields[0])
	if at := strings.IndexByte(cmd, '@'); at > 0 {
		cmd = cmd[:at]
	}

	isLogin := cmd == "/login" || (cmd == "/start" && len(fields) > 1 && strings.EqualFold(fields[1], "login"))
	if isLogin {
		s.handleDirectLoginCommand(ctx, msg)
		return
	}

	if cmd == "/start" || cmd == "/help" {
		_ = s.callAPI(ctx, "sendMessage", map[string]any{
			"chat_id":    s.cfg.ChatID,
			"parse_mode": "HTML",
			"text":       "🔐 <b>scrt Owner Bot</b>\n\n• Send <code>/login</code> to generate a 2-minute single-use link to sign into your scrt iOS app (30d KV-admin token).\n• Out-of-scope secret access and app login prompts will appear here with Approve/Deny buttons.",
		}, nil)
	}
}

func (s *Strategy) handleDirectLoginCommand(ctx context.Context, msg *telegramMessage) {
	s.loginMu.RLock()
	lh := s.loginHandler
	s.loginMu.RUnlock()

	if lh == nil || lh.IssueDirectLogin == nil {
		_ = s.callAPI(ctx, "sendMessage", map[string]any{
			"chat_id": s.cfg.ChatID,
			"text":    "⚠️ Mobile login is not enabled on this server.",
		}, nil)
		return
	}

	actor := formatTelegramActor(*msg.From)
	wrapTok, wrapTTL, pairURL, err := lh.IssueDirectLogin(ctx, actor)
	if err != nil {
		_ = s.callAPI(ctx, "sendMessage", map[string]any{
			"chat_id":    s.cfg.ChatID,
			"parse_mode": "HTML",
			"text":       fmt.Sprintf("⚠️ <b>Could not issue login token:</b> %s", html.EscapeString(err.Error())),
		}, nil)
		return
	}

	ttlLabel := lh.TokenTTL
	if ttlLabel == "" {
		ttlLabel = "720h"
	}
	var sb strings.Builder
	sb.WriteString("🔑 <b>scrt App Single-Use Login</b>\n\n")
	fmt.Fprintf(&sb, "• <b>Scope:</b> <code>scrt-kv-admin</code> (%s)\n", html.EscapeString(ttlLabel))
	fmt.Fprintf(&sb, "• <b>Expires in:</b> %ds (single-use; burns on first unwrap)\n\n", wrapTTL)
	fmt.Fprintf(&sb, "<b>Wrap token (tap to copy):</b>\n<code>%s</code>\n\n", html.EscapeString(wrapTok))
	sb.WriteString("<i>This message auto-deletes when the wrap token expires.</i>")

	payload := map[string]any{
		"chat_id":                  s.cfg.ChatID,
		"text":                     sb.String(),
		"parse_mode":               "HTML",
		"disable_web_page_preview": true,
	}
	if pairURL != "" {
		payload["reply_markup"] = map[string]any{
			"inline_keyboard": [][]map[string]string{
				{
					{"text": "📱 Open in scrt App", "url": pairURL},
				},
			},
		}
	}

	var sent struct {
		MessageID int64 `json:"message_id"`
	}
	if err := s.callAPI(ctx, "sendMessage", payload, &sent); err != nil {
		s.logger.Error("failed to send direct login reply", "error", err)
		return
	}

	// Best-effort cleanup of the login message after the wrap token expires.
	if sent.MessageID != 0 {
		deleteAfter := time.Duration(wrapTTL) * time.Second
		if deleteAfter <= 0 || deleteAfter > 5*time.Minute {
			deleteAfter = 2 * time.Minute
		}
		go func(chatID, msgID int64, delay time.Duration) {
			timer := time.NewTimer(delay)
			defer timer.Stop()
			select {
			case <-ctx.Done():
				return
			case <-timer.C:
			}
			delCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			_ = s.callAPI(delCtx, "deleteMessage", map[string]any{
				"chat_id":    chatID,
				"message_id": msgID,
			}, nil)
		}(s.cfg.ChatID, sent.MessageID, deleteAfter)
	}
}

func (s *Strategy) answerCallback(ctx context.Context, callbackID, text string, alert bool) error {
	return s.callAPI(ctx, "answerCallbackQuery", map[string]any{
		"callback_query_id": callbackID,
		"text":              text,
		"show_alert":        alert,
	}, nil)
}

func (s *Strategy) appendDecisionToMessage(ctx context.Context, msg *telegramMessage, accessor, statusHTML string) {
	if msg == nil {
		return
	}
	updated := fmt.Sprintf("%s\n\n%s", html.EscapeString(msg.Text), statusHTML)
	if msg.Text == "" {
		updated = fmt.Sprintf("Accessor <code>%s</code>\n\n%s", html.EscapeString(accessor), statusHTML)
	}
	_ = s.callAPI(ctx, "editMessageText", map[string]any{
		"chat_id":                  msg.Chat.ID,
		"message_id":               msg.MessageID,
		"text":                     updated,
		"parse_mode":               "HTML",
		"disable_web_page_preview": true,
	}, nil)
}

func (s *Strategy) encodeCallbackTokens(accessor string) (approveData, denyData string) {
	approveData = "a:" + accessor
	denyData = "d:" + accessor
	if len(approveData) <= 64 && len(denyData) <= 64 {
		return approveData, denyData
	}
	sum := sha256.Sum256([]byte(accessor))
	short := hex.EncodeToString(sum[:12])
	s.mu.Lock()
	s.shortAccessor[short] = accessor
	s.mu.Unlock()
	return "ah:" + short, "dh:" + short
}

func (s *Strategy) decodeCallbackToken(data string) (action, accessor string, ok bool) {
	switch {
	case strings.HasPrefix(data, "a:"):
		return "a", strings.TrimPrefix(data, "a:"), true
	case strings.HasPrefix(data, "d:"):
		return "d", strings.TrimPrefix(data, "d:"), true
	case strings.HasPrefix(data, "ah:"):
		short := strings.TrimPrefix(data, "ah:")
		s.mu.RLock()
		acc, exists := s.shortAccessor[short]
		s.mu.RUnlock()
		return "a", acc, exists
	case strings.HasPrefix(data, "dh:"):
		short := strings.TrimPrefix(data, "dh:")
		s.mu.RLock()
		acc, exists := s.shortAccessor[short]
		s.mu.RUnlock()
		return "d", acc, exists
	default:
		return "", "", false
	}
}

func (s *Strategy) callAPI(ctx context.Context, method string, payload any, result any) error {
	bodyBytes, err := json.Marshal(payload)
	if err != nil {
		return fmt.Errorf("marshal telegram %s payload: %w", method, err)
	}
	endpoint := fmt.Sprintf("%s/bot%s/%s", s.baseURL, s.cfg.BotToken, method)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(bodyBytes))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")

	resp, err := s.httpClient.Do(req)
	if err != nil {
		return s.redactError(err)
	}
	defer resp.Body.Close()

	respBytes, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return s.redactError(err)
	}

	var env struct {
		OK          bool            `json:"ok"`
		Description string          `json:"description"`
		Result      json.RawMessage `json:"result"`
	}
	if err := json.Unmarshal(respBytes, &env); err != nil {
		return fmt.Errorf("telegram %s status %d: invalid json", method, resp.StatusCode)
	}
	if !env.OK {
		return fmt.Errorf("telegram %s failed (%d): %s", method, resp.StatusCode, env.Description)
	}
	if result != nil && len(env.Result) > 0 {
		if err := json.Unmarshal(env.Result, result); err != nil {
			return fmt.Errorf("unmarshal telegram %s result: %w", method, err)
		}
	}
	return nil
}

func (s *Strategy) redactError(err error) error {
	if err == nil || s.cfg.BotToken == "" {
		return err
	}
	msg := strings.ReplaceAll(err.Error(), s.cfg.BotToken, "[REDACTED]")
	return errors.New(msg)
}

func formatTelegramActor(u telegramUser) string {
	if u.Username != "" {
		return "@" + u.Username
	}
	if u.FirstName != "" {
		return fmt.Sprintf("%s (id:%d)", u.FirstName, u.ID)
	}
	return fmt.Sprintf("id:%d", u.ID)
}

func parseIDList(raw string) ([]int64, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, nil
	}
	parts := strings.Split(raw, ",")
	out := make([]int64, 0, len(parts))
	for _, p := range parts {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		id, err := strconv.ParseInt(p, 10, 64)
		if err != nil {
			return nil, fmt.Errorf("invalid user ID %q: %w", p, err)
		}
		out = append(out, id)
	}
	return out, nil
}

// BotIdentity holds basic metadata returned by Telegram's getMe endpoint.
type BotIdentity struct {
	ID       int64  `json:"id"`
	Username string `json:"username"`
	Name     string `json:"first_name"`
}

// VerifyBot checks the bot token via Telegram's getMe API.
func VerifyBot(ctx context.Context, botToken, baseURL string) (*BotIdentity, error) {
	if baseURL == "" {
		baseURL = defaultAPIBase
	}
	st := &Strategy{
		cfg:        Config{BotToken: strings.TrimPrefix(strings.TrimSpace(botToken), "bot")},
		baseURL:    strings.TrimRight(baseURL, "/"),
		httpClient: &http.Client{Timeout: 10 * time.Second},
		logger:     slog.Default(),
	}
	var me BotIdentity
	if err := st.callAPI(ctx, "getMe", map[string]any{}, &me); err != nil {
		return nil, err
	}
	return &me, nil
}

// DiscoverChat waits for a message sent to the bot (e.g., "/start") and returns the chat_id and user_id,
// sending a confirmation reply back to the chat.
func DiscoverChat(ctx context.Context, botToken, baseURL string) (chatID, userID int64, username string, err error) {
	if baseURL == "" {
		baseURL = defaultAPIBase
	}
	st := &Strategy{
		cfg:        Config{BotToken: strings.TrimPrefix(strings.TrimSpace(botToken), "bot")},
		baseURL:    strings.TrimRight(baseURL, "/"),
		httpClient: &http.Client{Timeout: 35 * time.Second},
		logger:     slog.Default(),
	}

	ackAndReply := func(u telegramUpdate) (int64, int64, string, error) {
		cid := u.Message.Chat.ID
		uid := u.Message.From.ID
		uname := u.Message.From.Username
		_ = st.callAPI(ctx, "getUpdates", map[string]any{
			"offset":  u.UpdateID + 1,
			"timeout": 0,
		}, nil)
		_ = st.callAPI(ctx, "sendMessage", map[string]any{
			"chat_id":    cid,
			"parse_mode": "HTML",
			"text":       fmt.Sprintf("✅ <b>scrt connected!</b>\nOwner Chat ID: <code>%d</code>\nReady to approve OpenBao secret requests.", cid),
		}, nil)
		return cid, uid, uname, nil
	}

	var offset int64
	var initial []telegramUpdate
	if err := st.callAPI(ctx, "getUpdates", map[string]any{
		"timeout":         0,
		"allowed_updates": []string{"message", "callback_query"},
	}, &initial); err != nil {
		return 0, 0, "", err
	}
	for _, u := range initial {
		if u.Message != nil && u.Message.From != nil {
			return ackAndReply(u)
		}
		if u.UpdateID >= offset {
			offset = u.UpdateID + 1
		}
	}

	for {
		var updates []telegramUpdate
		if err := st.callAPI(ctx, "getUpdates", map[string]any{
			"offset":          offset,
			"timeout":         25,
			"allowed_updates": []string{"message", "callback_query"},
		}, &updates); err != nil {
			return 0, 0, "", err
		}
		for _, u := range updates {
			if u.UpdateID >= offset {
				offset = u.UpdateID + 1
			}
			if u.Message != nil && u.Message.From != nil {
				return ackAndReply(u)
			}
		}
	}
}
