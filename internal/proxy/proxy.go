package proxy

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/viktorvsk/openbao-2fa/internal/approval"
	"github.com/viktorvsk/openbao-2fa/internal/bao"
	"golang.org/x/time/rate"
)

const (
	maxInspectBodyBytes = 2 << 20 // 2 MiB safety bound for peeking JSON wrap_info
	maxReasonRunes      = 300
	maxUserAgentRunes   = 160
)

var reasonHeaders = []string{
	"X-Reason",
	"X-Bao-Reason",
	"X-Access-Reason",
}

type reqMetaKey struct{}

type requestMetadata struct {
	callerToken string
	reason      string
	clientIP    string
	userAgent   string
	method      string
	rawPath     string
}

// Config configures the thin OpenBao reverse proxy.
type Config struct {
	UpstreamAddr  string
	Approver      *bao.ApproverClient
	Strategy      approval.Strategy
	Logger        *slog.Logger
	NotifyTimeout time.Duration
	// RequireReason, when true, revokes out-of-scope Control Group wrap tokens
	// and returns HTTP 400 if the client did not supply an X-Reason header.
	RequireReason bool
}

// Handler is a thin, stateless HTTP reverse proxy in front of OpenBao.
type Handler struct {
	cfg     Config
	target  *url.URL
	reverse *httputil.ReverseProxy
	logger  *slog.Logger

	rateMu       sync.Mutex
	strictLimits map[string]*ipRateEntry
	unwrapLimits map[string]*ipRateEntry
}

type ipRateEntry struct {
	limiter  *rate.Limiter
	lastSeen time.Time
}

// New creates a new thin reverse proxy Handler targeting an OpenBao server.
func New(cfg Config) (*Handler, error) {
	target, err := url.Parse(cfg.UpstreamAddr)
	if err != nil {
		return nil, fmt.Errorf("parse upstream openbao url: %w", err)
	}
	if target.Scheme == "" || target.Host == "" {
		return nil, fmt.Errorf("upstream openbao url must include scheme and host: %q", cfg.UpstreamAddr)
	}
	if cfg.NotifyTimeout <= 0 {
		cfg.NotifyTimeout = 10 * time.Second
	}
	logger := cfg.Logger
	if logger == nil {
		logger = slog.Default()
	}

	h := &Handler{
		cfg:          cfg,
		target:       target,
		logger:       logger,
		strictLimits: make(map[string]*ipRateEntry),
		unwrapLimits: make(map[string]*ipRateEntry),
	}

	rp := &httputil.ReverseProxy{
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.SetURL(target)
			pr.Out.Host = target.Host

			// OpenBao's wire protocol uses X-Vault-* headers under the hood for backwards compatibility.
			// Normalize X-Bao-* and X-API-KEY headers to X-Vault-* so all header styles work seamlessly.
			if pr.Out.Header.Get("X-Vault-Token") == "" {
				if baoTok := strings.TrimSpace(pr.In.Header.Get("X-Bao-Token")); baoTok != "" {
					pr.Out.Header.Set("X-Vault-Token", baoTok)
				} else if apiKey := extractBearer(pr.In.Header.Get("X-API-KEY")); apiKey != "" {
					pr.Out.Header.Set("X-Vault-Token", apiKey)
				}
			}
			if pr.Out.Header.Get("X-Vault-Wrap-TTL") == "" {
				if wrapTTL := strings.TrimSpace(pr.In.Header.Get("X-Bao-Wrap-TTL")); wrapTTL != "" {
					pr.Out.Header.Set("X-Vault-Wrap-TTL", wrapTTL)
				}
			}
			if pr.Out.Header.Get("X-Vault-Namespace") == "" {
				if ns := strings.TrimSpace(pr.In.Header.Get("X-Bao-Namespace")); ns != "" {
					pr.Out.Header.Set("X-Vault-Namespace", ns)
				}
			}
			pr.Out.Header.Del("X-API-KEY")
			for _, rh := range reasonHeaders {
				pr.Out.Header.Del(rh)
			}
		},
		ModifyResponse: h.modifyResponse,
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			logger.Error("upstream openbao proxy error", "path", r.URL.Path, "error", err)
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusBadGateway)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"errors": []string{"upstream OpenBao server unreachable"},
			})
		},
	}

	h.reverse = rp
	return h, nil
}

func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path == "/healthz" && (r.Method == http.MethodGet || r.Method == http.MethodHead) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"status":"ok"}`))
		return
	}
	if !h.checkRateLimit(r) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(http.StatusTooManyRequests)
		_, _ = w.Write([]byte(`{"errors":["rate limit exceeded; please slow down"]}`))
		return
	}
	meta := requestMetadata{
		callerToken: extractCallerToken(r),
		reason:      extractReason(r),
		clientIP:    extractClientIP(r),
		userAgent:   sanitizeLine(r.UserAgent(), maxUserAgentRunes),
		method:      r.Method,
		rawPath:     r.URL.Path,
	}
	ctx := context.WithValue(r.Context(), reqMetaKey{}, meta)
	h.reverse.ServeHTTP(w, r.WithContext(ctx))
}

func (h *Handler) checkRateLimit(r *http.Request) bool {
	p := r.URL.Path
	switch {
	case p == "/v1/sys/unseal" || p == "/v1/sys/init" ||
		strings.HasPrefix(p, "/v1/auth/userpass/") ||
		strings.HasPrefix(p, "/v1/auth/approle/") ||
		strings.HasPrefix(p, "/v1/auth/ldap/"):
		return h.allowIP(h.strictLimits, extractRateKey(r), rate.Every(2*time.Second), 15)
	case p == "/v1/sys/wrapping/unwrap":
		return h.allowIP(h.unwrapLimits, extractRateKey(r), rate.Limit(5), 60)
	default:
		return true
	}
}

func (h *Handler) allowIP(bucket map[string]*ipRateEntry, key string, r rate.Limit, burst int) bool {
	h.rateMu.Lock()
	defer h.rateMu.Unlock()
	now := time.Now()
	if len(bucket) > 1024 {
		for k, v := range bucket {
			if now.Sub(v.lastSeen) > 30*time.Minute {
				delete(bucket, k)
			}
		}
	}
	entry, exists := bucket[key]
	if !exists {
		entry = &ipRateEntry{limiter: rate.NewLimiter(r, burst)}
		bucket[key] = entry
	}
	entry.lastSeen = now
	return entry.limiter.Allow()
}

func extractRateKey(r *http.Request) string {
	if xff := strings.TrimSpace(r.Header.Get("X-Forwarded-For")); xff != "" {
		if first := strings.TrimSpace(strings.Split(xff, ",")[0]); first != "" {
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

type wrapEnvelope struct {
	WrapInfo *struct {
		Token        string    `json:"token"`
		Accessor     string    `json:"accessor"`
		TTL          int       `json:"ttl"`
		CreationTime time.Time `json:"creation_time"`
		CreationPath string    `json:"creation_path"`
	} `json:"wrap_info"`
}

func (h *Handler) modifyResponse(resp *http.Response) error {
	resp.Header.Set("X-Content-Type-Options", "nosniff")
	resp.Header.Set("X-Frame-Options", "DENY")
	resp.Header.Set("Referrer-Policy", "no-referrer")
	if resp.Request != nil && strings.HasPrefix(resp.Request.URL.Path, "/v1/") {
		resp.Header.Set("Cache-Control", "no-store")
	}

	if h.cfg.Approver == nil || h.cfg.Strategy == nil {
		return nil
	}
	if resp.StatusCode != http.StatusOK {
		return nil
	}
	if !strings.Contains(strings.ToLower(resp.Header.Get("Content-Type")), "application/json") {
		return nil
	}
	if resp.Request != nil && strings.HasPrefix(resp.Request.URL.Path, "/v1/sys/control-group/") {
		return nil
	}

	// Read up to maxInspectBodyBytes+1 and always restore the original body untouched.
	rawBytes, err := io.ReadAll(io.LimitReader(resp.Body, maxInspectBodyBytes+1))
	_ = resp.Body.Close()
	if err != nil {
		return err
	}
	if len(rawBytes) > maxInspectBodyBytes {
		// Response is huge (cannot be a tiny wrap_info envelope); stitch stream back untouched.
		resp.Body = io.NopCloser(bytes.NewReader(rawBytes))
		return nil
	}
	resp.Body = io.NopCloser(bytes.NewReader(rawBytes))

	jsonBytes, err := maybeGunzip(rawBytes, resp.Header.Get("Content-Encoding"))
	if err != nil {
		return nil
	}
	// Fast path: skip JSON unmarshaling unless "wrap_info" appears in payload.
	if !bytes.Contains(jsonBytes, []byte(`"wrap_info"`)) {
		return nil
	}

	var env wrapEnvelope
	if err := json.Unmarshal(jsonBytes, &env); err != nil || env.WrapInfo == nil || env.WrapInfo.Accessor == "" {
		return nil
	}

	var meta requestMetadata
	if resp.Request != nil {
		if m, ok := resp.Request.Context().Value(reqMetaKey{}).(requestMetadata); ok {
			meta = m
		}
	}

	// If RequireReason is enabled and no reason was passed, check synchronously so we can
	// revoke the unused wrap token and return a helpful 400 error right away.
	if h.cfg.RequireReason && meta.reason == "" {
		ctx, cancel := context.WithTimeout(resp.Request.Context(), h.cfg.NotifyTimeout)
		defer cancel()

		cg, err := h.cfg.Approver.InspectControlGroup(ctx, env.WrapInfo.Accessor)
		if err == nil && cg != nil && !cg.Approved {
			_ = h.cfg.Approver.DenyControlGroup(ctx, env.WrapInfo.Accessor)
			errPayload, _ := json.Marshal(map[string]any{
				"errors": []string{`out-of-scope secret access requires a brief justification header, e.g. -H "X-Reason: why you need access"`},
			})
			resp.StatusCode = http.StatusBadRequest
			resp.Status = "400 Bad Request"
			resp.Header.Del("Content-Encoding")
			resp.Header.Set("Content-Length", fmt.Sprintf("%d", len(errPayload)))
			resp.ContentLength = int64(len(errPayload))
			resp.Body = io.NopCloser(bytes.NewReader(errPayload))
			return nil
		}
		return nil
	}

	// Dispatch Control Group verification + owner notification asynchronously
	// so the client receives OpenBao's wrap_info immediately without blocking on Telegram.
	wrapInfo := *env.WrapInfo
	go h.inspectAndNotify(meta, wrapInfo.Accessor, wrapInfo.TTL, wrapInfo.CreationTime, wrapInfo.CreationPath)
	return nil
}

func (h *Handler) inspectAndNotify(meta requestMetadata, accessor string, ttlSec int, createdAt time.Time, creationPath string) {
	ctx, cancel := context.WithTimeout(context.Background(), h.cfg.NotifyTimeout)
	defer cancel()

	cg, err := h.cfg.Approver.InspectControlGroup(ctx, accessor)
	if err != nil {
		if !errors.Is(err, bao.ErrNotControlGroupToken) {
			h.logger.Warn("failed to inspect wrapped token for control group", "accessor", accessor, "error", err)
		}
		return
	}
	if cg.Approved {
		return
	}

	mergedMeta := make(map[string]string)
	maps.Copy(mergedMeta, cg.EntityMeta)

	var policies []string
	var tokenDisplayName string
	if meta.callerToken != "" {
		if tokInfo, err := h.cfg.Approver.LookupCallerToken(ctx, meta.callerToken); err == nil && tokInfo != nil {
			tokenDisplayName = tokInfo.DisplayName
			policies = tokInfo.Policies
			maps.Copy(mergedMeta, tokInfo.Meta)
		}
	}

	who := resolveWho(cg.EntityName, tokenDisplayName, cg.EntityID)
	secretPath := cg.RequestPath
	if secretPath == "" {
		secretPath = creationPath
	}
	if createdAt.IsZero() {
		createdAt = time.Now()
	}

	req := approval.Request{
		Accessor:     accessor,
		WrapTTL:      time.Duration(ttlSec) * time.Second,
		CreationTime: createdAt,
		Who:          who,
		EntityName:   cg.EntityName,
		EntityID:     cg.EntityID,
		Policies:     policies,
		Meta:         mergedMeta,
		Reason:       meta.reason,
		SecretPath:   secretPath,
		Operation:    cg.RequestOperation,
		HTTPMethod:   meta.method,
		ClientIP:     meta.clientIP,
		UserAgent:    meta.userAgent,
	}

	if err := h.cfg.Strategy.Notify(ctx, req); err != nil {
		h.logger.Error("failed to send approval notification", "accessor", accessor, "error", err)
	}
}

func resolveWho(entityName, displayName, entityID string) string {
	switch {
	case entityName != "" && displayName != "" && displayName != "token" && !strings.EqualFold(entityName, displayName):
		return fmt.Sprintf("%s (%s)", entityName, displayName)
	case entityName != "":
		return entityName
	case displayName != "":
		return displayName
	case entityID != "":
		return entityID
	default:
		return "unknown-token"
	}
}

func maybeGunzip(raw []byte, contentEncoding string) ([]byte, error) {
	if !strings.EqualFold(strings.TrimSpace(contentEncoding), "gzip") {
		return raw, nil
	}
	gr, err := gzip.NewReader(bytes.NewReader(raw))
	if err != nil {
		return nil, err
	}
	defer gr.Close()
	return io.ReadAll(io.LimitReader(gr, maxInspectBodyBytes))
}

func extractCallerToken(r *http.Request) string {
	if tok := strings.TrimSpace(r.Header.Get("X-Bao-Token")); tok != "" {
		return tok
	}
	if tok := strings.TrimSpace(r.Header.Get("X-Vault-Token")); tok != "" {
		return tok
	}
	if tok := extractBearer(r.Header.Get("Authorization")); tok != "" {
		return tok
	}
	if tok := extractBearer(r.Header.Get("X-API-KEY")); tok != "" {
		return tok
	}
	return ""
}

func extractBearer(val string) string {
	val = strings.TrimSpace(val)
	if val == "" {
		return ""
	}
	if len(val) > 7 && strings.EqualFold(val[:7], "Bearer ") {
		return strings.TrimSpace(val[7:])
	}
	return val
}

func extractReason(r *http.Request) string {
	for _, h := range reasonHeaders {
		if v := sanitizeLine(r.Header.Get(h), maxReasonRunes); v != "" {
			return v
		}
	}
	return ""
}

func extractClientIP(r *http.Request) string {
	remote := strings.TrimSpace(r.RemoteAddr)
	if host, _, err := net.SplitHostPort(remote); err == nil && host != "" {
		remote = host
	}
	xff := sanitizeLine(r.Header.Get("X-Forwarded-For"), 100)
	if xff == "" {
		xff = sanitizeLine(r.Header.Get("X-Real-IP"), 100)
	}
	if xff != "" && xff != remote {
		return fmt.Sprintf("%s (forwarded: %s)", remote, xff)
	}
	if remote == "" {
		return "unknown"
	}
	return remote
}

func sanitizeLine(s string, maxRunes int) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return ""
	}
	var b strings.Builder
	b.Grow(len(s))
	count := 0
	for _, r := range s {
		if count >= maxRunes {
			b.WriteString("…")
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
