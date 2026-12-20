package proxy_test

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/viktorvsk/openbao-2fa/internal/approval"
	"github.com/viktorvsk/openbao-2fa/internal/approval/telegram"
	"github.com/viktorvsk/openbao-2fa/internal/bao"
	"github.com/viktorvsk/openbao-2fa/internal/proxy"
)

// fakeTelegram simulates the Telegram Bot API end-to-end (sendMessage + getUpdates + button clicks).
type fakeTelegram struct {
	server *httptest.Server

	mu         sync.Mutex
	messages   []sentTelegramMessage
	updates    []map[string]any
	nextUpdate int64
	msgWaiters []chan sentTelegramMessage
}

type sentTelegramMessage struct {
	Text        string
	ApproveData string
	DenyData    string
	MessageID   int64
}

func newFakeTelegram(t *testing.T, ownerChatID int64) *fakeTelegram {
	t.Helper()
	ft := &fakeTelegram{nextUpdate: 1}

	ft.server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		w.Header().Set("Content-Type", "application/json")

		ft.mu.Lock()
		defer ft.mu.Unlock()

		switch {
		case strings.HasSuffix(r.URL.Path, "/sendMessage"):
			msgID := int64(100 + len(ft.messages) + 1)
			msg := sentTelegramMessage{
				Text:      fmt.Sprint(body["text"]),
				MessageID: msgID,
			}
			if rm, ok := body["reply_markup"].(map[string]any); ok {
				if rows, ok := rm["inline_keyboard"].([]any); ok && len(rows) > 0 {
					if row, ok := rows[0].([]any); ok {
						for _, btnRaw := range row {
							if btn, ok := btnRaw.(map[string]any); ok {
								data := fmt.Sprint(btn["callback_data"])
								if strings.HasPrefix(data, "a:") || strings.HasPrefix(data, "ah:") {
									msg.ApproveData = data
								}
								if strings.HasPrefix(data, "d:") || strings.HasPrefix(data, "dh:") {
									msg.DenyData = data
								}
							}
						}
					}
				}
			}
			ft.messages = append(ft.messages, msg)
			for _, ch := range ft.msgWaiters {
				select {
				case ch <- msg:
				default:
				}
			}
			ft.msgWaiters = nil
			_ = json.NewEncoder(w).Encode(map[string]any{
				"ok":     true,
				"result": map[string]any{"message_id": msgID},
			})

		case strings.HasSuffix(r.URL.Path, "/getUpdates"):
			batch := ft.updates
			ft.updates = nil
			if batch == nil {
				batch = []map[string]any{}
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "result": batch})

		case strings.HasSuffix(r.URL.Path, "/answerCallbackQuery"), strings.HasSuffix(r.URL.Path, "/editMessageText"):
			_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "result": true})

		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(ft.server.Close)
	return ft
}

func (ft *fakeTelegram) waitNextMessage(t *testing.T, timeout time.Duration) sentTelegramMessage {
	t.Helper()
	ft.mu.Lock()
	if n := len(ft.messages); n > 0 {
		msg := ft.messages[n-1]
		ft.messages = nil
		ft.mu.Unlock()
		return msg
	}
	ch := make(chan sentTelegramMessage, 1)
	ft.msgWaiters = append(ft.msgWaiters, ch)
	ft.mu.Unlock()

	select {
	case msg := <-ch:
		ft.mu.Lock()
		ft.messages = nil
		ft.mu.Unlock()
		return msg
	case <-time.After(timeout):
		t.Fatalf("timed out after %s waiting for Telegram approval message", timeout)
		return sentTelegramMessage{}
	}
}

func (ft *fakeTelegram) assertNoMessage(t *testing.T, wait time.Duration) {
	t.Helper()
	time.Sleep(wait)
	ft.mu.Lock()
	defer ft.mu.Unlock()
	if len(ft.messages) > 0 {
		t.Fatalf("expected zero Telegram notifications, but got %d: %+v", len(ft.messages), ft.messages[0].Text)
	}
}

func (ft *fakeTelegram) clickButton(ownerChatID, ownerUserID int64, msg sentTelegramMessage, callbackData string) {
	ft.mu.Lock()
	defer ft.mu.Unlock()
	id := ft.nextUpdate
	ft.nextUpdate++
	ft.updates = append(ft.updates, map[string]any{
		"update_id": id,
		"callback_query": map[string]any{
			"id":   fmt.Sprintf("cb-%d", id),
			"from": map[string]any{"id": ownerUserID, "username": "secret_owner"},
			"message": map[string]any{
				"message_id": msg.MessageID,
				"text":       msg.Text,
				"chat":       map[string]any{"id": ownerChatID},
			},
			"data": callbackData,
		},
	})
}

func findBaoBinary() string {
	candidates := []string{
		filepath.Join("..", "..", ".bin", "bao"),
		".bin/bao",
	}
	for _, c := range candidates {
		if st, err := os.Stat(c); err == nil && !st.IsDir() {
			abs, err := filepath.Abs(c)
			if err == nil {
				return abs
			}
		}
	}
	if p, err := exec.LookPath("bao"); err == nil {
		return p
	}
	return ""
}

func freeLocalPort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen ephemeral port: %v", err)
	}
	defer ln.Close()
	return ln.Addr().(*net.TCPAddr).Port
}

func startDevOpenBao(t *testing.T, baoBin string) (addr, rootToken string) {
	t.Helper()
	port := freeLocalPort(t)
	listen := fmt.Sprintf("127.0.0.1:%d", port)
	addr = "http://" + listen
	rootToken = "test-root-token"

	ctx, cancel := context.WithCancel(context.Background())
	cmd := exec.CommandContext(ctx, baoBin, "server", "-dev",
		"-dev-root-token-id="+rootToken,
		"-dev-listen-address="+listen,
		"-dev-no-store-token",
	)
	var outBuf bytes.Buffer
	cmd.Stdout = &outBuf
	cmd.Stderr = &outBuf

	if err := cmd.Start(); err != nil {
		cancel()
		t.Fatalf("start bao server: %v", err)
	}
	t.Cleanup(func() {
		cancel()
		_ = cmd.Wait()
	})

	// Wait until /v1/sys/health responds 200.
	deadline := time.Now().Add(15 * time.Second)
	for time.Now().Before(deadline) {
		resp, err := http.Get(addr + "/v1/sys/health")
		if err == nil {
			_ = resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				return addr, rootToken
			}
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatalf("openbao server did not become healthy in time; output:\n%s", outBuf.String())
	return "", ""
}

func TestEndToEnd_LiveOpenBaoControlGroupsAndTelegram2FA(t *testing.T) {
	baoBin := findBaoBinary()
	if baoBin == "" {
		t.Skip("skipping live OpenBao E2E test: 'bao' binary not found (run 'make fetch-bao')")
	}

	baoAddr, rootToken := startDevOpenBao(t, baoBin)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// 1. Bootstrap OpenBao Control Groups, owner identity, and least-privilege approver token.
	bootRes, err := bao.Bootstrap(ctx, baoAddr, rootToken, bao.BootstrapOptions{
		KVMount: "secret",
		WrapTTL: "5m",
	})
	if err != nil {
		t.Fatalf("Bootstrap failed: %v", err)
	}

	// 2. Wire up simulated Telegram Bot + real ApproverClient + real scrt ReverseProxy.
	const ownerID int64 = 5551234
	fakeTG := newFakeTelegram(t, ownerID)

	tgStrategy, err := telegram.New(telegram.Config{
		BotToken:       "fake-bot-token",
		ChatID:         ownerID,
		AllowedUserIDs: []int64{ownerID},
		BaseURL:        fakeTG.server.URL,
	})
	if err != nil {
		t.Fatalf("telegram.New: %v", err)
	}

	approver, err := bao.NewApproverClient(baoAddr, bootRes.ApproverToken)
	if err != nil {
		t.Fatalf("NewApproverClient: %v", err)
	}

	go func() {
		_ = tgStrategy.Run(ctx, approval.DecisionHandler{
			Approve: approver.AuthorizeControlGroup,
			Deny:    approver.DenyControlGroup,
		})
	}()

	proxyHandler, err := proxy.New(proxy.Config{
		UpstreamAddr: baoAddr,
		Approver:     approver,
		Strategy:     tgStrategy,
	})
	if err != nil {
		t.Fatalf("proxy.New: %v", err)
	}
	proxyServer := httptest.NewServer(proxyHandler)
	defer proxyServer.Close()

	// 3. Seed two secrets through the proxy: one in-scope (app1/db) and one restricted (prod/stripe).
	writeKV(t, proxyServer.URL, rootToken, "secret/data/app1/db", map[string]string{"password": "app1-db-secret"})
	writeKV(t, proxyServer.URL, rootToken, "secret/data/prod/stripe", map[string]string{"api_key": "sk_live_prod_secret"})

	// 4. Verify security invariant: BAO_APPROVER_TOKEN itself CANNOT read secrets!
	status, _ := doBaoRequest(t, http.MethodGet, proxyServer.URL+"/v1/secret/data/prod/stripe", bootRes.ApproverToken, nil, nil)
	if status != http.StatusForbidden {
		t.Fatalf("expected BAO_APPROVER_TOKEN secret read to be 403 Forbidden, got %d", status)
	}

	// 5. Mint a Super Admin API key and a Scoped API key.
	superAdminKey, err := bao.CreateAPIKey(ctx, baoAddr, rootToken, bao.KeyCreateOptions{
		Name:       "ops-super-admin",
		SuperAdmin: true,
	})
	if err != nil {
		t.Fatalf("CreateAPIKey super-admin: %v", err)
	}

	scopedKey, err := bao.CreateAPIKey(ctx, baoAddr, rootToken, bao.KeyCreateOptions{
		Name:         "checkout-worker",
		AllowedPaths: []string{"secret/data/app1/*"},
		Capabilities: []string{"read", "list"},
		Meta:         map[string]string{"team": "payments"},
	})
	if err != nil {
		t.Fatalf("CreateAPIKey scoped: %v", err)
	}

	// 6. Case 1: Super Admin reads prod/stripe directly in 1 request, zero Telegram prompts.
	status, body := doBaoRequest(t, http.MethodGet, proxyServer.URL+"/v1/secret/data/prod/stripe", superAdminKey.Token, nil, nil)
	if status != http.StatusOK || extractSecretField(t, body, "api_key") != "sk_live_prod_secret" {
		t.Fatalf("super-admin read failed (%d): %s", status, string(body))
	}
	fakeTG.assertNoMessage(t, 150*time.Millisecond)

	// 7. Case 2: Scoped key reads IN-SCOPE secret (app1/db) directly in 1 request, zero Telegram prompts.
	status, body = doBaoRequest(t, http.MethodGet, proxyServer.URL+"/v1/secret/data/app1/db", scopedKey.Token, nil, nil)
	if status != http.StatusOK || extractSecretField(t, body, "password") != "app1-db-secret" {
		t.Fatalf("scoped in-scope read failed (%d): %s", status, string(body))
	}
	fakeTG.assertNoMessage(t, 150*time.Millisecond)

	// 8. Case 2b: Explicit user-requested X-Vault-Wrap-TTL on an IN-SCOPE secret does NOT trigger false 2FA alert.
	status, body = doBaoRequest(t, http.MethodGet, proxyServer.URL+"/v1/secret/data/app1/db", scopedKey.Token, map[string]string{
		"X-Bao-Wrap-TTL": "60s",
	}, nil)
	if status != http.StatusOK {
		t.Fatalf("user-wrapped in-scope read failed (%d): %s", status, string(body))
	}
	normalWrapToken, _ := extractWrapInfo(t, body)
	fakeTG.assertNoMessage(t, 200*time.Millisecond)
	status, body = doBaoRequest(t, http.MethodPost, proxyServer.URL+"/v1/sys/wrapping/unwrap", normalWrapToken, nil, nil)
	if status != http.StatusOK || extractSecretField(t, body, "password") != "app1-db-secret" {
		t.Fatalf("unwrap normal wrapped response failed (%d): %s", status, string(body))
	}

	// 9. Case 3 (Approve Flow): Scoped key requests OUT-OF-SCOPE secret (prod/stripe) with X-Reason & metadata.
	status, body = doBaoRequest(t, http.MethodGet, proxyServer.URL+"/v1/secret/data/prod/stripe", scopedKey.Token, map[string]string{
		"X-Reason":        "Investigating checkout webhook 500s (INC-77)",
		"User-Agent":      "curl/8.7.1",
		"X-Forwarded-For": "198.51.100.77",
	}, nil)
	if status != http.StatusOK {
		t.Fatalf("expected 200 wrapped response for out-of-scope secret, got %d: %s", status, string(body))
	}
	wrapToken, wrapAccessor := extractWrapInfo(t, body)

	// Verify rich Telegram card arrives with Who, Why, Path, IP, and UA.
	tgMsg := fakeTG.waitNextMessage(t, 4*time.Second)
	for _, expected := range []string{
		"checkout-worker",
		"team=payments",
		"Investigating checkout webhook 500s (INC-77)",
		"secret/data/prod/stripe",
		"198.51.100.77",
		"curl/8.7.1",
		wrapAccessor,
	} {
		if !strings.Contains(tgMsg.Text, expected) {
			t.Errorf("Telegram notification missing %q\ngot:\n%s", expected, tgMsg.Text)
		}
	}

	// Premature unwrap BEFORE owner approves must fail AND must NOT burn the single-use token.
	preStatus, _ := doBaoRequest(t, http.MethodPost, proxyServer.URL+"/v1/sys/wrapping/unwrap", wrapToken, nil, nil)
	if preStatus == http.StatusOK {
		t.Fatal("premature unwrap succeeded before owner approval!")
	}

	// Owner taps "✅ Approve" in Telegram!
	fakeTG.clickButton(ownerID, ownerID, tgMsg, tgMsg.ApproveData)

	// Poll unwrap briefly until Telegram polling loop processes the button click against OpenBao.
	var unwrappedBody []byte
	var unwrapStatus int
	deadline := time.Now().Add(4 * time.Second)
	for time.Now().Before(deadline) {
		unwrapStatus, unwrappedBody = doBaoRequest(t, http.MethodPost, proxyServer.URL+"/v1/sys/wrapping/unwrap", wrapToken, nil, nil)
		if unwrapStatus == http.StatusOK {
			break
		}
		time.Sleep(80 * time.Millisecond)
	}
	if unwrapStatus != http.StatusOK {
		t.Fatalf("unwrap after owner approval failed (%d): %s", unwrapStatus, string(unwrappedBody))
	}
	if got := extractSecretField(t, unwrappedBody, "api_key"); got != "sk_live_prod_secret" {
		t.Fatalf("unexpected unwrapped secret value: %q", got)
	}

	// Single-use invariant: attempting to unwrap the same wrapping token a second time MUST fail.
	replayStatus, _ := doBaoRequest(t, http.MethodPost, proxyServer.URL+"/v1/sys/wrapping/unwrap", wrapToken, nil, nil)
	if replayStatus == http.StatusOK {
		t.Fatal("replaying single-use wrapping token must not succeed a second time!")
	}

	// 10. Case 4 (Deny Flow): Scoped key requests OUT-OF-SCOPE secret and owner taps "❌ Deny".
	status, body = doBaoRequest(t, http.MethodGet, proxyServer.URL+"/v1/secret/data/prod/stripe", scopedKey.Token, map[string]string{
		"X-Reason": "Suspicious request",
	}, nil)
	if status != http.StatusOK {
		t.Fatalf("expected wrapped response, got %d", status)
	}
	deniedWrapToken, deniedAccessor := extractWrapInfo(t, body)
	denyMsg := fakeTG.waitNextMessage(t, 4*time.Second)

	// Owner taps "❌ Deny" in Telegram.
	fakeTG.clickButton(ownerID, ownerID, denyMsg, denyMsg.DenyData)

	// Wait until accessor is revoked in OpenBao, then confirm unwrap is permanently rejected.
	revoked := false
	deadline = time.Now().Add(4 * time.Second)
	for time.Now().Before(deadline) {
		if _, err := approver.InspectControlGroup(ctx, deniedAccessor); err != nil {
			revoked = true
			break
		}
		time.Sleep(80 * time.Millisecond)
	}
	if !revoked {
		t.Fatal("denied accessor was not revoked in time")
	}

	denyUnwrapStatus, _ := doBaoRequest(t, http.MethodPost, proxyServer.URL+"/v1/sys/wrapping/unwrap", deniedWrapToken, nil, nil)
	if denyUnwrapStatus == http.StatusOK {
		t.Fatal("unwrap succeeded on a DENIED request!")
	}
}

func writeKV(t *testing.T, baseURL, token, path string, kv map[string]string) {
	t.Helper()
	payload, _ := json.Marshal(map[string]any{"data": kv})
	status, body := doBaoRequest(t, http.MethodPost, baseURL+"/v1/"+path, token, nil, payload)
	if status != http.StatusOK && status != http.StatusNoContent {
		t.Fatalf("writeKV %s failed (%d): %s", path, status, string(body))
	}
}

func doBaoRequest(t *testing.T, method, url, token string, headers map[string]string, body []byte) (int, []byte) {
	t.Helper()
	var reader io.Reader
	if len(body) > 0 {
		reader = bytes.NewReader(body)
	}
	req, err := http.NewRequest(method, url, reader)
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	if token != "" {
		req.Header.Set("X-Bao-Token", token)
	}
	if len(body) > 0 {
		req.Header.Set("Content-Type", "application/json")
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}

	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("http do %s %s: %v", method, url, err)
	}
	defer resp.Body.Close()
	respBytes, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read body: %v", err)
	}
	return resp.StatusCode, respBytes
}

func extractSecretField(t *testing.T, raw []byte, key string) string {
	t.Helper()
	var parsed struct {
		Data struct {
			Data map[string]string `json:"data"`
		} `json:"data"`
	}
	if err := json.Unmarshal(raw, &parsed); err != nil {
		t.Fatalf("unmarshal secret payload: %v\nraw: %s", err, string(raw))
	}
	return parsed.Data.Data[key]
}

func extractWrapInfo(t *testing.T, raw []byte) (token, accessor string) {
	t.Helper()
	var parsed struct {
		WrapInfo struct {
			Token    string `json:"token"`
			Accessor string `json:"accessor"`
		} `json:"wrap_info"`
	}
	if err := json.Unmarshal(raw, &parsed); err != nil {
		t.Fatalf("unmarshal wrap_info: %v\nraw: %s", err, string(raw))
	}
	if parsed.WrapInfo.Token == "" || parsed.WrapInfo.Accessor == "" {
		t.Fatalf("expected non-empty wrap_info.token and accessor, got: %s", string(raw))
	}
	return parsed.WrapInfo.Token, parsed.WrapInfo.Accessor
}
