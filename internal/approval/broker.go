package approval

import (
	"context"
	"sync"
)

// Outcome represents the owner's 2FA decision for a pending Control Group accessor.
type Outcome int

const (
	OutcomeApproved Outcome = iota + 1
	OutcomeDenied
)

// Broker wraps a DecisionHandler and broadcasts owner Approve/Deny outcomes
// in-process so waiting MCP requests wake up immediately with zero polling latency.
type Broker struct {
	mu      sync.Mutex
	waiters map[string][]chan Outcome
	outcome map[string]Outcome
	order   []string
}

// NewBroker creates an in-process decision event broker.
func NewBroker() *Broker {
	return &Broker{
		waiters: make(map[string][]chan Outcome),
		outcome: make(map[string]Outcome),
	}
}

// Subscribe returns a buffered channel that receives OutcomeApproved or OutcomeDenied
// as soon as the owner decides on accessor, plus a cleanup func to call on exit.
func (b *Broker) Subscribe(accessor string) (<-chan Outcome, func()) {
	ch := make(chan Outcome, 1)
	b.mu.Lock()
	if prev, exists := b.outcome[accessor]; exists {
		ch <- prev
		b.mu.Unlock()
		return ch, func() {}
	}
	b.waiters[accessor] = append(b.waiters[accessor], ch)
	b.mu.Unlock()

	cleanup := func() {
		b.mu.Lock()
		defer b.mu.Unlock()
		list := b.waiters[accessor]
		for i, c := range list {
			if c == ch {
				b.waiters[accessor] = append(list[:i], list[i+1:]...)
				break
			}
		}
		if len(b.waiters[accessor]) == 0 {
			delete(b.waiters, accessor)
		}
	}
	return ch, cleanup
}

// Publish notifies any subscribers waiting on accessor.
func (b *Broker) Publish(accessor string, out Outcome) {
	b.mu.Lock()
	if _, exists := b.outcome[accessor]; !exists {
		b.order = append(b.order, accessor)
		if len(b.order) > 256 {
			oldest := b.order[0]
			b.order = b.order[1:]
			delete(b.outcome, oldest)
		}
	}
	b.outcome[accessor] = out
	subs := b.waiters[accessor]
	delete(b.waiters, accessor)
	b.mu.Unlock()

	for _, ch := range subs {
		select {
		case ch <- out:
		default:
		}
	}
}

// WrapHandler returns a DecisionHandler that forwards decisions to base and broadcasts
// final outcomes to any waiting MCP calls.
func (b *Broker) WrapHandler(base DecisionHandler) DecisionHandler {
	return DecisionHandler{
		Approve: func(ctx context.Context, accessor string) (bool, error) {
			approved, err := base.Approve(ctx, accessor)
			if err != nil {
				return false, err
			}
			if approved {
				b.Publish(accessor, OutcomeApproved)
			}
			return approved, nil
		},
		Deny: func(ctx context.Context, accessor string) error {
			if err := base.Deny(ctx, accessor); err != nil {
				return err
			}
			b.Publish(accessor, OutcomeDenied)
			return nil
		},
	}
}
