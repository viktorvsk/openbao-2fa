package mobileauth

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

type fakeMinter struct {
	sealed bool
	token  string
}

func (f *fakeMinter) IsSealed(context.Context) (bool, error) { return f.sealed, nil }
func (f *fakeMinter) CreateKVAdminWrappedToken(_ context.Context, _, _, _ string) (*WrappedToken, error) {
	return &WrappedToken{Token: f.token, Accessor: "acc-123", TTL: 120}, nil
}

type fakeNotifier struct {
	mu   sync.Mutex
	reqs []LoginRequest
}

func (f *fakeNotifier) NotifyLogin(_ context.Context, req LoginRequest) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.reqs = append(f.reqs, req)
	return nil
}

func TestMobileLoginApproveFlow(t *testing.T) {
	minter := &fakeMinter{token: "hvs.wrap.test123"}
	notifier := &fakeNotifier{}
	mgr := New(Config{
		Minter:       minter,
		Notifier:     notifier,
		PublicURL:    "https://vault.example.com",
		ChallengeTTL: 10 * time.Second,
		PollTimeout:  2 * time.Second,
	})
	mux := http.NewServeMux()
	mgr.RegisterRoutes(mux)

	// 1. Start login
	startReq := httptest.NewRequest(http.MethodPost, "/auth/telegram/start", strings.NewReader(`{"device_name":"Viktor iPhone"}`))
	startRec := httptest.NewRecorder()
	mux.ServeHTTP(startRec, startReq)
	if startRec.Code != http.StatusOK {
		t.Fatalf("start status = %d body=%s", startRec.Code, startRec.Body.String())
	}

	var startResp struct {
		ChallengeID string `json:"challenge_id"`
		PollSecret  string `json:"poll_secret"`
		VerifyCode  string `json:"verify_code"`
	}
	if err := json.Unmarshal(startRec.Body.Bytes(), &startResp); err != nil {
		t.Fatal(err)
	}
	if startResp.ChallengeID == "" || startResp.PollSecret == "" || len(startResp.VerifyCode) != 7 {
		t.Fatalf("unexpected start response: %+v", startResp)
	}

	// 2. Approve asynchronously while polling
	go func() {
		time.Sleep(50 * time.Millisecond)
		if _, err := mgr.Approve(context.Background(), startResp.ChallengeID); err != nil {
			t.Errorf("Approve failed: %v", err)
		}
	}()

	pollBody, _ := json.Marshal(map[string]string{
		"challenge_id": startResp.ChallengeID,
		"poll_secret":  startResp.PollSecret,
	})
	pollReq := httptest.NewRequest(http.MethodPost, "/auth/telegram/poll", bytes.NewReader(pollBody))
	pollRec := httptest.NewRecorder()
	mux.ServeHTTP(pollRec, pollReq)
	if pollRec.Code != http.StatusOK {
		t.Fatalf("poll status = %d body=%s", pollRec.Code, pollRec.Body.String())
	}

	var pollResp struct {
		Status    string `json:"status"`
		WrapToken string `json:"wrap_token"`
	}
	if err := json.Unmarshal(pollRec.Body.Bytes(), &pollResp); err != nil {
		t.Fatal(err)
	}
	if pollResp.Status != "approved" || pollResp.WrapToken != "hvs.wrap.test123" {
		t.Fatalf("unexpected poll response: %+v", pollResp)
	}

	// 3. Re-polling with the same valid poll_secret remains idempotent until expiry
	// (prevents mobile background socket drops from losing an approved single-use wrap_token).
	pollReq2 := httptest.NewRequest(http.MethodPost, "/auth/telegram/poll", bytes.NewReader(pollBody))
	pollRec2 := httptest.NewRecorder()
	mux.ServeHTTP(pollRec2, pollReq2)
	if !strings.Contains(pollRec2.Body.String(), `"hvs.wrap.test123"`) {
		t.Fatalf("expected idempotent poll to still return wrap_token until expiry, got %s", pollRec2.Body.String())
	}
}

func TestMobileLoginBlockedWhenSealed(t *testing.T) {
	mgr := New(Config{
		Minter:   &fakeMinter{sealed: true},
		Notifier: &fakeNotifier{},
	})
	mux := http.NewServeMux()
	mgr.RegisterRoutes(mux)

	req := httptest.NewRequest(http.MethodPost, "/auth/telegram/start", strings.NewReader(`{}`))
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 when sealed, got %d (%s)", rec.Code, rec.Body.String())
	}
}

func TestMobileLoginSurvivesDroppedPollWhileBackgrounded(t *testing.T) {
	mgr := New(Config{
		Minter:       &fakeMinter{token: "hvs.wrap.bg777"},
		Notifier:     &fakeNotifier{},
		PublicURL:    "https://vault.example.com",
		ChallengeTTL: 10 * time.Second,
		PollTimeout:  2 * time.Second,
	})
	mux := http.NewServeMux()
	mgr.RegisterRoutes(mux)

	startReq := httptest.NewRequest(http.MethodPost, "/auth/telegram/start", strings.NewReader(`{"device_name":"iPhone"}`))
	startRec := httptest.NewRecorder()
	mux.ServeHTTP(startRec, startReq)

	var startResp struct {
		ChallengeID string `json:"challenge_id"`
		PollSecret  string `json:"poll_secret"`
	}
	_ = json.Unmarshal(startRec.Body.Bytes(), &startResp)

	// Simulate iOS suspending socket and cancelling the first poll request.
	bgCtx, bgCancel := context.WithCancel(context.Background())
	pollBody, _ := json.Marshal(map[string]string{
		"challenge_id": startResp.ChallengeID,
		"poll_secret":  startResp.PollSecret,
	})
	go func() {
		time.Sleep(30 * time.Millisecond)
		bgCancel()
	}()
	droppedReq := httptest.NewRequest(http.MethodPost, "/auth/telegram/poll", bytes.NewReader(pollBody)).WithContext(bgCtx)
	mux.ServeHTTP(httptest.NewRecorder(), droppedReq)

	// User approves in Telegram while app is backgrounded.
	if _, err := mgr.Approve(context.Background(), startResp.ChallengeID); err != nil {
		t.Fatalf("Approve: %v", err)
	}

	// User returns to foreground and app resumes polling.
	resumeReq := httptest.NewRequest(http.MethodPost, "/auth/telegram/poll", bytes.NewReader(pollBody))
	resumeRec := httptest.NewRecorder()
	mux.ServeHTTP(resumeRec, resumeReq)
	if !strings.Contains(resumeRec.Body.String(), `"hvs.wrap.bg777"`) {
		t.Fatalf("expected resumed poll to claim approved wrap token, got %s", resumeRec.Body.String())
	}
}
