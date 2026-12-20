package log

import (
	"context"
	"fmt"
	"log/slog"
	"strings"

	"github.com/viktorvsk/openbao-2fa/internal/approval"
)

// Strategy logs pending approval requests with copy-pasteable `scrt approve` / `scrt deny`
// CLI commands. It acts as an always-on local audit/fallback channel alongside remote strategies.
type Strategy struct {
	logger *slog.Logger
}

func New(logger *slog.Logger) *Strategy {
	if logger == nil {
		logger = slog.Default()
	}
	return &Strategy{logger: logger}
}

func (s *Strategy) Name() string {
	return "log"
}

func (s *Strategy) Notify(_ context.Context, req approval.Request) error {
	reason := req.Reason
	if reason == "" {
		reason = "(not provided)"
	}
	s.logger.Info("secret approval requested",
		"who", req.Who,
		"reason", reason,
		"path", req.SecretPath,
		"operation", req.Operation,
		"method", req.HTTPMethod,
		"ip", req.ClientIP,
		"ua", req.UserAgent,
		"policies", strings.Join(req.Policies, ","),
		"accessor", req.Accessor,
		"cli_approve", fmt.Sprintf("scrt approve %s", req.Accessor),
		"cli_deny", fmt.Sprintf("scrt deny %s", req.Accessor),
	)
	return nil
}

func (s *Strategy) Run(_ context.Context, _ approval.DecisionHandler) error {
	return nil
}
