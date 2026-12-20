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
