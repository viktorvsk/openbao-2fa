package telegram_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/viktorvsk/openbao-2fa/internal/approval"
	"github.com/viktorvsk/openbao-2fa/internal/approval/telegram"
	"github.com/viktorvsk/openbao-2fa/internal/mobileauth"
)

func TestFormatHTML_EscapesAndIncludesMetadata(t *testing.T) {
	msg := telegram.FormatHTML(approval.Request{
		Accessor:     "Acc12345",
		WrapTTL:      10 * time.Minute,
		CreationTime: time.Date(2026, 12, 20, 19, 30, 0, 0, time.UTC),
		Who:          "checkout-worker",
		Policies:     []string{"scrt-cg-fallback", "scrt-scope-checkout"},
		Meta:         map[string]string{"team": "payments", "env": "prod"},
		Reason:       "Fix <urgent> & broken webhook",
		SecretPath:   "secret/data/prod/stripe",
		Operation:    "read",
		HTTPMethod:   "GET",
		ClientIP:     "127.0.0.1 (forwarded: 203.0.113.9)",
		UserAgent:    "curl/8.7.1 <custom>",
	})

	mustContain := []string{
		"<code>checkout-worker</code>",
		"env=prod, team=payments",
		"Fix &lt;urgent&gt; &amp; broken webhook",
		"<code>secret/data/prod/stripe</code>",
		"<code>read</code> (GET)",
		"127.0.0.1 (forwarded: 203.0.113.9)",
		"curl/8.7.1 &lt;custom&gt;",
		"<code>Acc12345</code>",
	}
	for _, want := range mustContain {
		if !strings.Contains(msg, want) {
			t.Errorf("formatted HTML missing %q\nfull output:\n%s", want, msg)
		}
	}
}

func TestStrategy_CallbackAuthorizationAndDecisions(t *testing.T) {
	const (
		ownerChatID    int64 = 777001
		ownerUserID    int64 = 777001
		attackerUserID int64 = 999666
	)

	var (
		mu             sync.Mutex
		sentMessages   []map[string]any
		editedMessages []map[string]any
		queuedUpdates  []map[string]any
	)

	tgServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)

		mu.Lock()
		defer mu.Unlock()

		w.Header().Set("Content-Type", "application/json")
		switch {
		case strings.HasSuffix(r.URL.Path, "/sendMessage"):
			sentMessages = append(sentMessages, body)
			_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "result": map[string]any{"message_id": 42}})

		case strings.HasSuffix(r.URL.Path, "/getUpdates"):
			batch := queuedUpdates
			queuedUpdates = nil
			_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "result": batch})

		case strings.HasSuffix(r.URL.Path, "/answerCallbackQuery"):
			_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "result": true})

		case strings.HasSuffix(r.URL.Path, "/editMessageText"):
			editedMessages = append(editedMessages, body)
			_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "result": true})

		default:
			t.Errorf("unexpected telegram endpoint: %s", r.URL.Path)
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer tgServer.Close()

	st, err := telegram.New(telegram.Config{
		BotToken:       "test-token",
		ChatID:         ownerChatID,
		AllowedUserIDs: []int64{ownerUserID},
		BaseURL:        tgServer.URL,
	})
	if err != nil {
		t.Fatalf("telegram.New: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	err = st.Notify(ctx, approval.Request{
		Accessor:   "AccApproveMe",
		Who:        "billing-bot",
		Reason:     "Need stripe secret",
		SecretPath: "secret/data/prod/stripe",
		Operation:  "read",
		HTTPMethod: "GET",
		ClientIP:   "127.0.0.1",
		UserAgent:  "curl/8.7.1",
	})
	if err != nil {
		t.Fatalf("Notify: %v", err)
	}

	mu.Lock()
	if len(sentMessages) != 1 {
		t.Fatalf("expected 1 sendMessage call, got %d", len(sentMessages))
	}
	queuedUpdates = []map[string]any{
		{
			"update_id": 1,
			"callback_query": map[string]any{
				"id":   "cb-unauth",
				"from": map[string]any{"id": attackerUserID, "username": "mallory"},
				"message": map[string]any{
					"message_id": 42,
					"text":       "Secret Access Approval Requested",
					"chat":       map[string]any{"id": ownerChatID},
				},
				"data": "a:AccApproveMe",
			},
		},
		{
			"update_id": 2,
			"callback_query": map[string]any{
				"id":   "cb-approve",
				"from": map[string]any{"id": ownerUserID, "username": "owner"},
				"message": map[string]any{
					"message_id": 42,
					"text":       "Secret Access Approval Requested",
					"chat":       map[string]any{"id": ownerChatID},
				},
				"data": "a:AccApproveMe",
			},
		},
		{
			"update_id": 3,
			"callback_query": map[string]any{
				"id":   "cb-deny",
				"from": map[string]any{"id": ownerUserID, "username": "owner"},
				"message": map[string]any{
					"message_id": 43,
					"text":       "Second Request",
					"chat":       map[string]any{"id": ownerChatID},
				},
				"data": "d:AccDenyMe",
			},
		},
	}
	mu.Unlock()

	approvedCh := make(chan string, 2)
	deniedCh := make(chan string, 2)

	go func() {
		_ = st.Run(ctx, approval.DecisionHandler{
			Approve: func(_ context.Context, accessor string) (bool, error) {
				approvedCh <- accessor
				return true, nil
			},
			Deny: func(_ context.Context, accessor string) error {
				deniedCh <- accessor
				return nil
			},
		})
	}()

	select {
	case acc := <-approvedCh:
		if acc != "AccApproveMe" {
			t.Fatalf("expected approved accessor AccApproveMe, got %q", acc)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for authorized approve callback")
	}

	select {
	case acc := <-deniedCh:
		if acc != "AccDenyMe" {
			t.Fatalf("expected denied accessor AccDenyMe, got %q", acc)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for authorized deny callback")
	}

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		mu.Lock()
		n := len(editedMessages)
		mu.Unlock()
		if n >= 2 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	cancel()

	if len(approvedCh) != 0 {
		t.Fatalf("unauthorized callback must not trigger Approve")
	}

	mu.Lock()
	defer mu.Unlock()
	if len(editedMessages) != 2 {
		t.Fatalf("expected 2 editMessageText calls (approve + deny), got %d", len(editedMessages))
	}
	if !strings.Contains(editedMessages[0]["text"].(string), "APPROVED") {
		t.Errorf("expected first edited message to contain APPROVED, got %v", editedMessages[0]["text"])
	}
	if !strings.Contains(editedMessages[1]["text"].(string), "DENIED") {
		t.Errorf("expected second edited message to contain DENIED, got %v", editedMessages[1]["text"])
	}
}

func TestStrategy_RedactsBotTokenOnTransportError(t *testing.T) {
	secretBotToken := "123456789:SECRET_BOT_TOKEN_SHOULD_NOT_LEAK"
	st, err := telegram.New(telegram.Config{
		BotToken:       secretBotToken,
		ChatID:         100,
		AllowedUserIDs: []int64{100},
		BaseURL:        "http://127.0.0.1:1", // Closed port triggers *url.Error containing full URL
		HTTPClient:     &http.Client{Timeout: 500 * time.Millisecond},
	})
	if err != nil {
		t.Fatal(err)
	}
	err = st.NotifyLogin(context.Background(), mobileauth.LoginRequest{
		ChallengeID: "abc123",
		VerifyCode:  "K7M-9P2",
		DeviceName:  "iPhone",
	})
	if err == nil {
		t.Fatal("expected transport error against closed port")
	}
	if strings.Contains(err.Error(), secretBotToken) {
		t.Fatalf("bot token leaked in error message: %v", err)
	}
	if !strings.Contains(err.Error(), "[REDACTED]") {
		t.Fatalf("expected [REDACTED] in sanitized error, got: %v", err)
	}
}

func TestStrategy_OwnerOnlyLoginCommandAndCallback(t *testing.T) {
	const (
		ownerID    int64 = 555001
		attackerID int64 = 999002
	)

	var (
		mu             sync.Mutex
		sentMessages   []map[string]any
		queuedUpdates  []map[string]any
		directRequests []string
		approvedIDs    []string
	)

	tgServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		mu.Lock()
		defer mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		switch {
		case strings.HasSuffix(r.URL.Path, "/sendMessage"):
			sentMessages = append(sentMessages, body)
			_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "result": map[string]any{"message_id": 99}})
		case strings.HasSuffix(r.URL.Path, "/getUpdates"):
			batch := queuedUpdates
			queuedUpdates = nil
			_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "result": batch})
		case strings.HasSuffix(r.URL.Path, "/answerCallbackQuery"),
			strings.HasSuffix(r.URL.Path, "/editMessageText"),
			strings.HasSuffix(r.URL.Path, "/deleteMessage"):
			_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "result": true})
		}
	}))
	defer tgServer.Close()

	st, err := telegram.New(telegram.Config{
		BotToken:       "bot-token-test",
		ChatID:         ownerID,
		AllowedUserIDs: []int64{ownerID},
		BaseURL:        tgServer.URL,
	})
	if err != nil {
		t.Fatal(err)
	}

	doneDirect := make(chan struct{}, 2)
	doneApprove := make(chan struct{}, 2)
	st.SetLoginHandler(telegram.LoginHandler{
		TokenTTL: "720h",
		Approve: func(_ context.Context, challengeID string) (string, error) {
			mu.Lock()
			approvedIDs = append(approvedIDs, challengeID)
			mu.Unlock()
			doneApprove <- struct{}{}
			return "K7M-9P2", nil
		},
		IssueDirectLogin: func(_ context.Context, actor string) (string, int, string, error) {
			mu.Lock()
			directRequests = append(directRequests, actor)
			mu.Unlock()
			doneDirect <- struct{}{}
			return "hvs.wrap.direct", 120, "https://openbao-2fa.fibe.live/pair#hvs.wrap.direct", nil
		},
	})

	mu.Lock()
	queuedUpdates = []map[string]any{
		// Attacker trying /login must be ignored
		{
			"update_id": 10,
			"message": map[string]any{
				"message_id": 1,
				"text":       "/login",
				"from":       map[string]any{"id": attackerID, "username": "evil"},
				"chat":       map[string]any{"id": attackerID},
			},
		},
		// Attacker trying to approve login callback in owner chat must be rejected
		{
			"update_id": 11,
			"callback_query": map[string]any{
				"id":   "cb-evil",
				"from": map[string]any{"id": attackerID, "username": "evil"},
				"message": map[string]any{
					"message_id": 2,
					"text":       "Login Requested",
					"chat":       map[string]any{"id": ownerID},
				},
				"data": "la:chal-1",
			},
		},
		// Owner sending /login succeeds
		{
			"update_id": 12,
			"message": map[string]any{
				"message_id": 3,
				"text":       "/login",
				"from":       map[string]any{"id": ownerID, "username": "vvsk"},
				"chat":       map[string]any{"id": ownerID},
			},
		},
		// Owner clicking Approve Login succeeds
		{
			"update_id": 13,
			"callback_query": map[string]any{
				"id":   "cb-owner",
				"from": map[string]any{"id": ownerID, "username": "vvsk"},
				"message": map[string]any{
					"message_id": 4,
					"text":       "Login Requested",
					"chat":       map[string]any{"id": ownerID},
				},
				"data": "la:chal-1",
			},
		},
	}
	mu.Unlock()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() {
		_ = st.Run(ctx, approval.DecisionHandler{})
	}()

	select {
	case <-doneDirect:
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for owner /login")
	}
	select {
	case <-doneApprove:
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for owner login approve")
	}
	cancel()

	mu.Lock()
	defer mu.Unlock()
	if len(directRequests) != 1 || directRequests[0] != "@vvsk" {
		t.Fatalf("expected only owner @vvsk direct login, got %v", directRequests)
	}
	if len(approvedIDs) != 1 || approvedIDs[0] != "chal-1" {
		t.Fatalf("expected only chal-1 approved once, got %v", approvedIDs)
	}
	if len(sentMessages) != 1 || !strings.Contains(sentMessages[0]["text"].(string), "hvs.wrap.direct") {
		t.Fatalf("expected direct login reply with wrap token, got %v", sentMessages)
	}
}
