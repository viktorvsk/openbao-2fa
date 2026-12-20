package mcp_test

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
	"github.com/viktorvsk/openbao-2fa/internal/mcp"
	"github.com/viktorvsk/openbao-2fa/internal/proxy"
	"github.com/viktorvsk/openbao-2fa/internal/unwrap"
)

type fakeTelegramAPI struct {
	server *httptest.Server

	mu         sync.Mutex
	messages   []tgMsg
	updates    []map[string]any
	nextUpdate int64
	waiters    []chan tgMsg
}

type tgMsg struct {
	Text        string
	ApproveData string
	DenyData    string
	MessageID   int64
}

func startFakeTelegram(t *testing.T) *fakeTelegramAPI {
	t.Helper()
	ft := &fakeTelegramAPI{nextUpdate: 1}
	ft.server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		w.Header().Set("Content-Type", "application/json")

		ft.mu.Lock()
		defer ft.mu.Unlock()

		switch {
		case strings.HasSuffix(r.URL.Path, "/sendMessage"):
			id := int64(200 + len(ft.messages) + 1)
			m := tgMsg{Text: fmt.Sprint(body["text"]), MessageID: id}
			if rm, ok := body["reply_markup"].(map[string]any); ok {
				if rows, ok := rm["inline_keyboard"].([]any); ok && len(rows) > 0 {
					if row, ok := rows[0].([]any); ok {
						for _, btnRaw := range row {
							if btn, ok := btnRaw.(map[string]any); ok {
								data := fmt.Sprint(btn["callback_data"])
								if strings.HasPrefix(data, "a:") || strings.HasPrefix(data, "ah:") {
									m.ApproveData = data
								}
								if strings.HasPrefix(data, "d:") || strings.HasPrefix(data, "dh:") {
									m.DenyData = data
								}
							}
						}
					}
				}
			}
			ft.messages = append(ft.messages, m)
			for _, ch := range ft.waiters {
				select {
				case ch <- m:
				default:
				}
			}
			ft.waiters = nil
			_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "result": map[string]any{"message_id": id}})

		case strings.HasSuffix(r.URL.Path, "/getUpdates"):
			batch := ft.updates
			ft.updates = nil
			if batch == nil {
				batch = []map[string]any{}
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "result": batch})

		default:
			_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "result": true})
		}
	}))
	t.Cleanup(ft.server.Close)
	return ft
}

func (ft *fakeTelegramAPI) waitMessage(t *testing.T, timeout time.Duration) tgMsg {
	t.Helper()
	ft.mu.Lock()
	if len(ft.messages) > 0 {
		m := ft.messages[len(ft.messages)-1]
		ft.messages = nil
		ft.mu.Unlock()
		return m
	}
	ch := make(chan tgMsg, 1)
	ft.waiters = append(ft.waiters, ch)
	ft.mu.Unlock()

	select {
	case m := <-ch:
		ft.mu.Lock()
		ft.messages = nil
		ft.mu.Unlock()
		return m
	case <-time.After(timeout):
		t.Fatalf("timed out waiting for Telegram notification")
		return tgMsg{}
	}
}

func (ft *fakeTelegramAPI) click(ownerID int64, m tgMsg, data string) {
	ft.mu.Lock()
	defer ft.mu.Unlock()
	id := ft.nextUpdate
	ft.nextUpdate++
	ft.updates = append(ft.updates, map[string]any{
		"update_id": id,
		"callback_query": map[string]any{
			"id":   fmt.Sprintf("cb-%d", id),
			"from": map[string]any{"id": ownerID, "username": "owner"},
			"message": map[string]any{
				"message_id": m.MessageID,
				"text":       m.Text,
				"chat":       map[string]any{"id": ownerID},
			},
			"data": data,
		},
	})
}

func findBaoBin() string {
	for _, c := range []string{filepath.Join("..", "..", ".bin", "bao"), ".bin/bao"} {
		if st, err := os.Stat(c); err == nil && !st.IsDir() {
			if abs, err := filepath.Abs(c); err == nil {
				return abs
			}
		}
	}
	if p, err := exec.LookPath("bao"); err == nil {
		return p
	}
	return ""
}

func startBao(t *testing.T, baoBin string) (string, string) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()

	listen := fmt.Sprintf("127.0.0.1:%d", port)
	addr := "http://" + listen
	rootTok := "mcp-test-root"

	ctx, cancel := context.WithCancel(context.Background())
	cmd := exec.CommandContext(ctx, baoBin, "server", "-dev",
		"-dev-root-token-id="+rootTok,
		"-dev-listen-address="+listen,
		"-dev-no-store-token",
	)
	if err := cmd.Start(); err != nil {
		cancel()
		t.Fatalf("start bao: %v", err)
	}
	t.Cleanup(func() {
		cancel()
		_ = cmd.Wait()
	})

	deadline := time.Now().Add(15 * time.Second)
	for time.Now().Before(deadline) {
		if resp, err := http.Get(addr + "/v1/sys/health"); err == nil {
			_ = resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				return addr, rootTok
			}
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatal("bao health check timed out")
	return "", ""
}

func TestMCP_BlindSecretWorkflow_LiveOpenBao(t *testing.T) {
	baoBin := findBaoBin()
	if baoBin == "" {
		t.Skip("skipping live OpenBao MCP E2E test: 'bao' binary not found")
	}

	baoAddr, rootTok := startBao(t, baoBin)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	boot, err := bao.Bootstrap(ctx, baoAddr, rootTok, bao.BootstrapOptions{KVMount: "secret", WrapTTL: "5m"})
	if err != nil {
		t.Fatalf("Bootstrap: %v", err)
	}

	const ownerID int64 = 888111
	fakeTG := startFakeTelegram(t)
	tgStrategy, err := telegram.New(telegram.Config{
		BotToken:       "fake-tok",
		ChatID:         ownerID,
		AllowedUserIDs: []int64{ownerID},
		BaseURL:        fakeTG.server.URL,
	})
	if err != nil {
		t.Fatalf("telegram.New: %v", err)
	}

	approver, err := bao.NewApproverClient(baoAddr, boot.ApproverToken)
	if err != nil {
		t.Fatalf("NewApproverClient: %v", err)
	}
	broker := approval.NewBroker()
	go func() {
		_ = tgStrategy.Run(ctx, broker.WrapHandler(approval.DecisionHandler{
			Approve: approver.AuthorizeControlGroup,
			Deny:    approver.DenyControlGroup,
		}))
	}()

	proxyHandler, err := proxy.New(proxy.Config{
		UpstreamAddr: baoAddr,
		Approver:     approver,
		Strategy:     tgStrategy,
	})
	if err != nil {
		t.Fatalf("proxy.New: %v", err)
	}
	mcpHandler := mcp.NewServer(mcp.Config{
		UpstreamAddr: baoAddr,
		KVMount:      "secret",
		Approver:     approver,
		Strategy:     tgStrategy,
		Broker:       broker,
	})
	unwrapHandler := unwrap.NewHandler(baoAddr)

	mux := http.NewServeMux()
	mux.Handle("/mcp", mcpHandler)
	mux.Handle("/unwrap/", unwrapHandler)
	mux.Handle("/", proxyHandler)

	srv := httptest.NewServer(mux)
	defer srv.Close()

	// Seed in-scope and out-of-scope secrets with distinctive secret values.
	const (
		inScopeSecretVal    = "SUPER_SENSITIVE_APP1_DB_PASS_9911"
		outOfScopeSecretVal = "SK_LIVE_PROD_NEVER_IN_LLM_LOGS_7722"
	)
	seedSecret(t, srv.URL, rootTok, "secret/data/app1/db", map[string]string{"DB_PASS": inScopeSecretVal})
	seedSecret(t, srv.URL, rootTok, "secret/data/prod/stripe", map[string]string{"api_key": outOfScopeSecretVal})

	agentKey, err := bao.CreateAPIKey(ctx, baoAddr, rootTok, bao.KeyCreateOptions{
		Name:         "coding-agent",
		AllowedPaths: []string{"secret/data/app1/*"},
		Capabilities: []string{"read", "list"},
		Meta:         map[string]string{"agent": "claude-code"},
	})
	if err != nil {
		t.Fatalf("CreateAPIKey: %v", err)
	}

	// 1. MCP initialize -> verify Mcp-Session-Id carries client identity.
	initResp, sessionID := callMCP(t, srv.URL+"/mcp", agentKey.Token, "", map[string]any{
		"jsonrpc": "2.0",
		"id":      1,
		"method":  "initialize",
		"params": map[string]any{
			"protocolVersion": "2025-03-26",
			"clientInfo":      map[string]any{"name": "claude-code", "version": "1.2"},
		},
	})
	if !strings.Contains(sessionID, "claude-code") {
		t.Fatalf("expected Mcp-Session-Id to include claude-code, got %q (resp=%s)", sessionID, string(initResp))
	}

	// 2. secret_list on in-scope "app1" -> instant key list, zero secret values.
	listBytes, _ := callMCP(t, srv.URL+"/mcp", agentKey.Token, sessionID, map[string]any{
		"jsonrpc": "2.0",
		"id":      2,
		"method":  "tools/call",
		"params": map[string]any{
			"name":      "secret_list",
			"arguments": map[string]any{"path": "app1"},
		},
	})
	if !strings.Contains(string(listBytes), `"db"`) {
		t.Fatalf("expected secret_list to include 'db', got: %s", string(listBytes))
	}

	// 3. secret_prepare on IN-SCOPE "app1/db" -> instant, zero secret bytes in MCP output, single-use unwrap!
	prepInBytes, _ := callMCP(t, srv.URL+"/mcp", agentKey.Token, sessionID, map[string]any{
		"jsonrpc": "2.0",
		"id":      3,
		"method":  "tools/call",
		"params": map[string]any{
			"name": "secret_prepare",
			"arguments": map[string]any{
				"path":   "app1/db",
				"reason": "Run local app1 unit tests",
			},
		},
	})
	if strings.Contains(string(prepInBytes), inScopeSecretVal) {
		t.Fatalf("SECURITY VIOLATION: plaintext secret appeared in MCP response!\n%s", string(prepInBytes))
	}
	inDotenvCmd := extractCommand(t, prepInBytes, "write_dotenv")

	// Execute the generated write_dotenv shell command in a temp dir and verify .env receives the secret
	// while stdout contains ZERO secret bytes!
	tmpDir := t.TempDir()
	out, err := exec.Command("/bin/sh", "-c", "cd "+tmpDir+" && "+inDotenvCmd).CombinedOutput()
	if err != nil {
		t.Fatalf("running write_dotenv command failed: %v\nout: %s", err, string(out))
	}
	if strings.Contains(string(out), inScopeSecretVal) {
		t.Fatalf("SECURITY VIOLATION: command stdout leaked secret value: %s", string(out))
	}
	dotenvContent, err := os.ReadFile(filepath.Join(tmpDir, ".env"))
	if err != nil || !strings.Contains(string(dotenvContent), "DB_PASS='"+inScopeSecretVal+"'") {
		t.Fatalf("expected .env to contain DB_PASS, got err=%v content=%q", err, string(dotenvContent))
	}

	// Re-running the exact same one-liner MUST fail because the single-use token burned itself!
	if _, replayErr := exec.Command("/bin/sh", "-c", "cd "+tmpDir+" && "+inDotenvCmd).CombinedOutput(); replayErr == nil {
		t.Fatal("replaying single-use write_dotenv command must fail on 2nd run!")
	}

	// 4. secret_prepare on OUT-OF-SCOPE "prod/stripe" -> blocks until owner taps Approve in Telegram,
	// wakes immediately via Broker, never exposes secret in MCP output, and binds STRIPE_API_KEY in subshell!
	type callResult struct {
		raw []byte
	}
	resCh := make(chan callResult, 1)
	go func() {
		raw, _ := callMCP(t, srv.URL+"/mcp", agentKey.Token, sessionID, map[string]any{
			"jsonrpc": "2.0",
			"id":      4,
			"method":  "tools/call",
			"params": map[string]any{
				"name": "secret_prepare",
				"arguments": map[string]any{
					"path":     "prod/stripe",
					"reason":   "Run Stripe webhook verification script",
					"env_name": "STRIPE_API_KEY",
				},
			},
		})
		resCh <- callResult{raw: raw}
	}()

	tgCard := fakeTG.waitMessage(t, 4*time.Second)
	for _, want := range []string{"coding-agent", "Run Stripe webhook verification script", "MCP/claude-code-1.2", "secret/data/prod/stripe"} {
		if !strings.Contains(tgCard.Text, want) {
			t.Errorf("Telegram 2FA card missing %q\ngot:\n%s", want, tgCard.Text)
		}
	}

	// Owner clicks Approve in Telegram -> MCP call wakes up in milliseconds!
	approveStart := time.Now()
	fakeTG.click(ownerID, tgCard, tgCard.ApproveData)

	var approvedMCP []byte
	select {
	case r := <-resCh:
		approvedMCP = r.raw
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for MCP secret_prepare to return after Telegram approval")
	}
	if elapsed := time.Since(approveStart); elapsed > 1500*time.Millisecond {
		t.Logf("note: wakeup took %s", elapsed)
	}
	if strings.Contains(string(approvedMCP), outOfScopeSecretVal) {
		t.Fatalf("SECURITY VIOLATION: out-of-scope secret value leaked in MCP response!\n%s", string(approvedMCP))
	}

	subshellCmd := extractCommand(t, approvedMCP, "exec_subshell")
	// Replace <YOUR_COMMAND> with a child command that verifies $STRIPE_API_KEY length without printing the secret!
	verifyCmd := strings.Replace(subshellCmd, "<YOUR_COMMAND>", `/bin/sh -c '[ "$STRIPE_API_KEY" = "`+outOfScopeSecretVal+`" ] && echo "VERIFIED_BLIND_INJECTION"'`, 1)
	subOut, err := exec.Command("/bin/sh", "-c", verifyCmd).CombinedOutput()
	if err != nil || strings.TrimSpace(string(subOut)) != "VERIFIED_BLIND_INJECTION" {
		t.Fatalf("subshell blind injection failed: err=%v out=%q\ncmd=%s", err, string(subOut), verifyCmd)
	}

	// 5. secret_prepare on OUT-OF-SCOPE "prod/stripe" + Owner clicks Deny -> returns immediate error!
	denyResCh := make(chan []byte, 1)
	go func() {
		raw, _ := callMCP(t, srv.URL+"/mcp", agentKey.Token, sessionID, map[string]any{
			"jsonrpc": "2.0",
			"id":      5,
			"method":  "tools/call",
			"params": map[string]any{
				"name": "secret_prepare",
				"arguments": map[string]any{
					"path":   "prod/stripe",
					"reason": "Untrusted access attempt",
				},
			},
		})
		denyResCh <- raw
	}()

	denyCard := fakeTG.waitMessage(t, 4*time.Second)
	fakeTG.click(ownerID, denyCard, denyCard.DenyData)

	select {
	case raw := <-denyResCh:
		if !strings.Contains(string(raw), `"isError":true`) || !strings.Contains(strings.ToLower(string(raw)), "denied") {
			t.Fatalf("expected MCP tool error on owner Deny, got: %s", string(raw))
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for MCP secret_prepare to return after Telegram denial")
	}
}

func seedSecret(t *testing.T, baseURL, token, path string, kv map[string]string) {
	t.Helper()
	b, _ := json.Marshal(map[string]any{"data": kv})
	req, _ := http.NewRequest(http.MethodPost, baseURL+"/v1/"+path, bytes.NewReader(b))
	req.Header.Set("X-Bao-Token", token)
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("seedSecret: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusNoContent {
		t.Fatalf("seedSecret %s status %d", path, resp.StatusCode)
	}
}

func callMCP(t *testing.T, endpoint, token, sessionID string, rpcPayload any) ([]byte, string) {
	t.Helper()
	b, _ := json.Marshal(rpcPayload)
	req, _ := http.NewRequest(http.MethodPost, endpoint, bytes.NewReader(b))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+token)
	if sessionID != "" {
		req.Header.Set("Mcp-Session-Id", sessionID)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("callMCP: %v", err)
	}
	defer resp.Body.Close()
	out, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("callMCP status %d: %s", resp.StatusCode, string(out))
	}
	return out, resp.Header.Get("Mcp-Session-Id")
}

func extractCommand(t *testing.T, rpcRaw []byte, cmdKey string) string {
	t.Helper()
	var env struct {
		Result struct {
			IsError           bool `json:"isError"`
			StructuredContent struct {
				Commands map[string]string `json:"commands"`
			} `json:"structuredContent"`
			Content []struct {
				Text string `json:"text"`
			} `json:"content"`
		} `json:"result"`
	}
	if err := json.Unmarshal(rpcRaw, &env); err != nil {
		t.Fatalf("unmarshal MCP response: %v\nraw: %s", err, string(rpcRaw))
	}
	if env.Result.IsError {
		t.Fatalf("unexpected MCP tool error: %s", string(rpcRaw))
	}
	cmd := env.Result.StructuredContent.Commands[cmdKey]
	if cmd == "" {
		t.Fatalf("missing command %q in MCP response: %s", cmdKey, string(rpcRaw))
	}
	return cmd
}
