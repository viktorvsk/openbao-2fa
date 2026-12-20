package unwrap

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strings"
	"time"
	"unicode"
)

// Handler serves /unwrap/{dotenv,sh,raw} by consuming a single-use OpenBao wrapping token
// against /v1/sys/wrapping/unwrap and streaming shell-safe environment output.
type Handler struct {
	upstreamAddr string
	httpClient   *http.Client
}

// NewHandler creates an unwrap formatting HTTP handler targeting upstreamAddr.
func NewHandler(upstreamAddr string) *Handler {
	return &Handler{
		upstreamAddr: strings.TrimRight(upstreamAddr, "/"),
		httpClient:   &http.Client{Timeout: 15 * time.Second},
	}
}

func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if r.Method != http.MethodPost {
		http.Error(w, "POST required", http.StatusMethodNotAllowed)
		return
	}

	format := strings.TrimPrefix(r.URL.Path, "/unwrap/")
	switch format {
	case "dotenv", "sh", "raw":
	default:
		http.Error(w, "unknown unwrap format (expected dotenv, sh, or raw)", http.StatusNotFound)
		return
	}

	wrapToken := extractToken(r)
	if wrapToken == "" {
		http.Error(w, "missing single-use wrapping token in X-Bao-Token or Authorization header", http.StatusUnauthorized)
		return
	}

	body, statusCode, err := h.unwrapFromBao(r.Context(), wrapToken)
	if err != nil {
		http.Error(w, "upstream OpenBao unreachable", http.StatusBadGateway)
		return
	}
	if statusCode != http.StatusOK {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(statusCode)
		_, _ = w.Write(body)
		return
	}

	// When X-Vault-Wrap-TTL is combined with a Control Group deferred request,
	// unwrapping the outer Control Group token executes the deferred request and
	// yields the inner single-use wrapped response. Unwrap that inner token atomically.
	if innerWrapToken := extractNestedWrapToken(body); innerWrapToken != "" {
		body, statusCode, err = h.unwrapFromBao(r.Context(), innerWrapToken)
		if err != nil {
			http.Error(w, "upstream OpenBao unreachable", http.StatusBadGateway)
			return
		}
		if statusCode != http.StatusOK {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(statusCode)
			_, _ = w.Write(body)
			return
		}
	}

	kv, err := extractKVMap(body)
	if err != nil {
		http.Error(w, err.Error(), http.StatusUnprocessableEntity)
		return
	}

	field := strings.TrimSpace(r.URL.Query().Get("field"))
	asEnv := strings.TrimSpace(r.URL.Query().Get("as"))
	forceUpper := r.URL.Query().Get("upper") == "1" || strings.EqualFold(r.URL.Query().Get("upper"), "true")

	if format == "raw" {
		val, ok, errMsg := selectSingleField(kv, field)
		if !ok {
			http.Error(w, errMsg, http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, val)
		return
	}

	pairs := buildEnvPairs(kv, field, asEnv, forceUpper)
	if len(pairs) == 0 {
		http.Error(w, "selected field not found in secret", http.StatusBadRequest)
		return
	}

	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	var sb strings.Builder
	for _, p := range pairs {
		if format == "sh" {
			fmt.Fprintf(&sb, "export %s=%s\n", p.key, shellSingleQuote(p.val))
		} else {
			fmt.Fprintf(&sb, "%s=%s\n", p.key, dotenvQuote(p.val))
		}
	}
	_, _ = io.WriteString(w, sb.String())
}

func (h *Handler) unwrapFromBao(ctx context.Context, token string) ([]byte, int, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, h.upstreamAddr+"/v1/sys/wrapping/unwrap", nil)
	if err != nil {
		return nil, 0, err
	}
	req.Header.Set("X-Vault-Token", token)

	resp, err := h.httpClient.Do(req)
	if err != nil {
		return nil, 0, err
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
	if err != nil {
		return nil, 0, err
	}
	return body, resp.StatusCode, nil
}

func extractNestedWrapToken(raw []byte) string {
	var env struct {
		WrapInfo *struct {
			Token string `json:"token"`
		} `json:"wrap_info"`
	}
	if err := json.Unmarshal(raw, &env); err == nil && env.WrapInfo != nil {
		return env.WrapInfo.Token
	}
	return ""
}

type envPair struct {
	key string
	val string
}

func buildEnvPairs(kv map[string]string, field, asEnv string, forceUpper bool) []envPair {
	if field != "" {
		val, ok := kv[field]
		if !ok {
			return nil
		}
		name := field
		if asEnv != "" {
			name = asEnv
		} else if forceUpper {
			name = strings.ToUpper(name)
		}
		return []envPair{{key: SanitizeEnvIdentifier(name), val: val}}
	}

	if asEnv != "" && len(kv) == 1 {
		for _, val := range kv {
			return []envPair{{key: SanitizeEnvIdentifier(asEnv), val: val}}
		}
	}

	keys := make([]string, 0, len(kv))
	for k := range kv {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	out := make([]envPair, 0, len(keys))
	for _, k := range keys {
		name := k
		if forceUpper {
			name = strings.ToUpper(name)
		}
		out = append(out, envPair{
			key: SanitizeEnvIdentifier(name),
			val: kv[k],
		})
	}
	if asEnv != "" {
		if v, exists := kv[asEnv]; exists {
			return []envPair{{key: SanitizeEnvIdentifier(asEnv), val: v}}
		}
		out = append(out, envPair{key: SanitizeEnvIdentifier(asEnv), val: out[0].val})
	}
	return out
}

func selectSingleField(kv map[string]string, field string) (string, bool, string) {
	if field != "" {
		v, ok := kv[field]
		if !ok {
			return "", false, fmt.Sprintf("field %q not found (available keys: %s)", field, strings.Join(sortedKeys(kv), ", "))
		}
		return v, true, ""
	}
	if len(kv) == 1 {
		for _, v := range kv {
			return v, true, ""
		}
	}
	return "", false, fmt.Sprintf("secret has multiple fields (%s); pass ?field=<name>", strings.Join(sortedKeys(kv), ", "))
}

func sortedKeys(m map[string]string) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

func extractKVMap(raw []byte) (map[string]string, error) {
	var env struct {
		Data map[string]any `json:"data"`
	}
	if err := json.Unmarshal(raw, &env); err != nil || env.Data == nil {
		return nil, fmt.Errorf("unexpected secret payload format")
	}

	target := env.Data
	// KV v2 nests key-values under data.data alongside data.metadata.
	if nested, ok := env.Data["data"].(map[string]any); ok {
		if _, hasMeta := env.Data["metadata"]; hasMeta || len(env.Data) == 1 {
			target = nested
		}
	}

	out := make(map[string]string, len(target))
	for k, v := range target {
		switch val := v.(type) {
		case string:
			out[k] = val
		case nil:
			out[k] = ""
		default:
			b, err := json.Marshal(val)
			if err != nil {
				out[k] = fmt.Sprint(val)
			} else {
				out[k] = string(b)
			}
		}
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("secret contains no key-value fields")
	}
	return out, nil
}

// SanitizeEnvIdentifier converts arbitrary key strings into safe POSIX shell variable names.
func SanitizeEnvIdentifier(raw string) string {
	raw = strings.TrimSpace(raw)
	var sb strings.Builder
	for i, r := range raw {
		validFirst := (r >= 'A' && r <= 'Z') || (r >= 'a' && r <= 'z') || r == '_'
		validNext := validFirst || (r >= '0' && r <= '9')
		switch {
		case i == 0 && validFirst:
			sb.WriteRune(r)
		case i == 0 && (r >= '0' && r <= '9'):
			sb.WriteByte('_')
			sb.WriteRune(r)
		case i > 0 && validNext:
			sb.WriteRune(r)
		case unicode.IsSpace(r) || r == '-' || r == '.':
			sb.WriteByte('_')
		}
	}
	res := strings.Trim(sb.String(), "_")
	if res == "" {
		return "SECRET_VALUE"
	}
	if res[0] >= '0' && res[0] <= '9' {
		return "_" + res
	}
	return res
}

// shellSingleQuote safely quotes any string as a literal POSIX sh single-quoted value.
func shellSingleQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// dotenvQuote formats a safe .env value (single-quoted when single-line without `'`,
// otherwise double-quoted with standard escapes so `$` and backticks never expand).
func dotenvQuote(s string) string {
	if !strings.ContainsAny(s, "'\n\r\x00") {
		return "'" + s + "'"
	}
	var sb strings.Builder
	sb.WriteByte('"')
	for _, r := range s {
		switch r {
		case '\\':
			sb.WriteString(`\\`)
		case '"':
			sb.WriteString(`\"`)
		case '$':
			sb.WriteString(`\$`)
		case '`':
			sb.WriteString("\\`")
		case '\n':
			sb.WriteString(`\n`)
		case '\r':
			sb.WriteString(`\r`)
		case 0:
		default:
			sb.WriteRune(r)
		}
	}
	sb.WriteByte('"')
	return sb.String()
}

func extractToken(r *http.Request) string {
	for _, hdr := range []string{"X-Bao-Token", "X-Vault-Token"} {
		if v := strings.TrimSpace(r.Header.Get(hdr)); v != "" {
			return v
		}
	}
	for _, hdr := range []string{"Authorization", "X-API-KEY"} {
		v := strings.TrimSpace(r.Header.Get(hdr))
		if len(v) > 7 && strings.EqualFold(v[:7], "Bearer ") {
			return strings.TrimSpace(v[7:])
		}
	}
	return ""
}
