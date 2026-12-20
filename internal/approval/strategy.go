package approval

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"sync"
	"time"
)

// Request contains the full context of a deferred Control Group secret access request
// to be presented to the owner for 2FA approval.
type Request struct {
	Accessor     string
	WrapTTL      time.Duration
	CreationTime time.Time

	// Caller identity ("who wants access")
	Who        string
	EntityName string
	EntityID   string
	Policies   []string
	Meta       map[string]string

	// Justification ("brief description why")
	Reason string

	// Target secret & operation
	SecretPath string
	Operation  string
	HTTPMethod string

	// Request metadata ("IP, UA, etc.")
	ClientIP  string
	UserAgent string
}

// DecisionHandler executes an owner's Approve or Deny action against OpenBao.
type DecisionHandler struct {
	Approve func(ctx context.Context, accessor string) (bool, error)
	Deny    func(ctx context.Context, accessor string) error
}

// Strategy is a pluggable 2FA notification and approval channel
// (e.g. Telegram, Slack, Discord, Webhook, Email, or Console Log).
type Strategy interface {
	// Name returns a short identifier for logging (e.g. "telegram", "slack", "log").
	Name() string

	// Notify dispatches a pending secret approval prompt to the owner.
	Notify(ctx context.Context, req Request) error

	// Run starts any background listener (such as polling or a socket/webhook receiver)
	// that processes owner Approve/Deny actions via handler until ctx is cancelled.
	// Notification-only strategies may simply return nil.
	Run(ctx context.Context, handler DecisionHandler) error
}

// Provider registers CLI flags / environment variables for a Strategy and constructs
// it during `scrt serve` startup if configured.
type Provider interface {
	Name() string
	BindFlags(fs *flag.FlagSet)
	// Build returns (strategy, true, nil) when enabled, or (nil, false, nil) when not configured.
	Build(logger *slog.Logger) (Strategy, bool, error)
}

// Multi composes multiple active Strategy implementations, fanning out notifications
// and supervising all interactive callback loops concurrently.
type Multi struct {
	strategies []Strategy
	logger     *slog.Logger
}

// NewMulti creates a composite Strategy over one or more active strategies.
func NewMulti(logger *slog.Logger, strategies ...Strategy) *Multi {
	if logger == nil {
		logger = slog.Default()
	}
	filtered := make([]Strategy, 0, len(strategies))
	for _, s := range strategies {
		if s != nil {
			filtered = append(filtered, s)
		}
	}
	return &Multi{
		strategies: filtered,
		logger:     logger,
	}
}

func (m *Multi) Name() string {
	return "multi"
}

// Strategies returns the active underlying strategies.
func (m *Multi) Strategies() []Strategy {
	return m.strategies
}

// Notify fans out the approval request to every active strategy concurrently
// so a slow external API on one channel never delays another.
func (m *Multi) Notify(ctx context.Context, req Request) error {
	if len(m.strategies) == 0 {
		return nil
	}

	var (
		wg   sync.WaitGroup
		mu   sync.Mutex
		errs []error
	)

	for _, s := range m.strategies {
		wg.Add(1)
		go func(st Strategy) {
			defer wg.Done()
			if err := st.Notify(ctx, req); err != nil {
				m.logger.Error("approval strategy notify failed",
					"strategy", st.Name(),
					"accessor", req.Accessor,
					"error", err,
				)
				mu.Lock()
				errs = append(errs, fmt.Errorf("%s: %w", st.Name(), err))
				mu.Unlock()
			}
		}(s)
	}

	wg.Wait()
	return errors.Join(errs...)
}

// Run launches Run(ctx, handler) on every active strategy concurrently and waits
// for all of them to exit when ctx is cancelled.
func (m *Multi) Run(ctx context.Context, handler DecisionHandler) error {
	var (
		wg   sync.WaitGroup
		mu   sync.Mutex
		errs []error
	)

	for _, s := range m.strategies {
		wg.Add(1)
		go func(st Strategy) {
			defer wg.Done()
			if err := st.Run(ctx, handler); err != nil && ctx.Err() == nil {
				m.logger.Error("approval strategy runner exited with error",
					"strategy", st.Name(),
					"error", err,
				)
				mu.Lock()
				errs = append(errs, fmt.Errorf("%s: %w", st.Name(), err))
				mu.Unlock()
			}
		}(s)
	}

	wg.Wait()
	return errors.Join(errs...)
}
