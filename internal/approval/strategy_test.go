package approval_test

import (
	"context"
	"sync/atomic"
	"testing"
	"time"

	"github.com/viktorvsk/openbao-2fa/internal/approval"
)

type fakeCustomStrategy struct {
	name      string
	notified  atomic.Int32
	decisions chan string
}

func (f *fakeCustomStrategy) Name() string { return f.name }

func (f *fakeCustomStrategy) Notify(_ context.Context, _ approval.Request) error {
	f.notified.Add(1)
	return nil
}

func (f *fakeCustomStrategy) Run(ctx context.Context, handler approval.DecisionHandler) error {
	for {
		select {
		case <-ctx.Done():
			return nil
		case acc := <-f.decisions:
			_, _ = handler.Approve(ctx, acc)
		}
	}
}

func TestMulti_FansOutNotifyAndRunsMultipleStrategies(t *testing.T) {
	s1 := &fakeCustomStrategy{name: "slack", decisions: make(chan string, 1)}
	s2 := &fakeCustomStrategy{name: "webhook", decisions: make(chan string, 1)}

	multi := approval.NewMulti(nil, s1, s2)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	if err := multi.Notify(ctx, approval.Request{Accessor: "AccMulti1"}); err != nil {
		t.Fatalf("Notify: %v", err)
	}
	if s1.notified.Load() != 1 || s2.notified.Load() != 1 {
		t.Fatalf("expected both strategies to be notified once, got s1=%d s2=%d", s1.notified.Load(), s2.notified.Load())
	}

	approved := make(chan string, 2)
	done := make(chan error, 1)
	go func() {
		done <- multi.Run(ctx, approval.DecisionHandler{
			Approve: func(_ context.Context, accessor string) (bool, error) {
				approved <- accessor
				return true, nil
			},
		})
	}()

	// Either strategy can approve a pending request.
	s2.decisions <- "AccMulti1"
	select {
	case got := <-approved:
		if got != "AccMulti1" {
			t.Fatalf("expected AccMulti1, got %q", got)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for decision from secondary strategy")
	}

	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("multi.Run returned error: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for multi.Run shutdown")
	}
}
