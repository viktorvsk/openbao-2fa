package bao

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	openbao "github.com/openbao/openbao/api/v2"
)

// ErrNotControlGroupToken indicates the accessor belongs to a regular wrapping token
// (or an unknown/expired accessor), rather than a Control Group deferred request.
var ErrNotControlGroupToken = errors.New("not a control group wrapping token")

// ControlGroupStatus holds details returned by OpenBao's /v1/sys/control-group/request.
type ControlGroupStatus struct {
	Approved         bool
	RequestOperation string
	RequestPath      string
	EntityID         string
	EntityName       string
	EntityMeta       map[string]string
}

// CallerTokenInfo holds non-sensitive metadata from /v1/auth/token/lookup-self.
type CallerTokenInfo struct {
	Accessor    string
	DisplayName string
	EntityID    string
	Policies    []string
	Meta        map[string]string
}

// ApproverClient wraps the official OpenBao SDK for Control Group inspection,
// authorization, and denial (accessor revocation).
type ApproverClient struct {
	addr          string
	approverToken string
	baseClient    *openbao.Client
}

// NewApproverClient creates a least-privilege OpenBao client configured with the owner's approver token.
func NewApproverClient(addr, approverToken string) (*ApproverClient, error) {
	if strings.TrimSpace(addr) == "" {
		return nil, errors.New("openbao address is required")
	}
	cfg := openbao.DefaultConfig()
	cfg.Address = addr

	client, err := openbao.NewClient(cfg)
	if err != nil {
		return nil, fmt.Errorf("create openbao client: %w", err)
	}
	if approverToken != "" {
		client.SetToken(approverToken)
	}

	return &ApproverClient{
		addr:          addr,
		approverToken: approverToken,
		baseClient:    client,
	}, nil
}

// InspectControlGroup queries POST /v1/sys/control-group/request for a wrapping token accessor.
func (c *ApproverClient) InspectControlGroup(ctx context.Context, accessor string) (*ControlGroupStatus, error) {
	if c.approverToken == "" {
		return nil, errors.New("approver token is not configured")
	}
	sec, err := c.baseClient.Logical().WriteWithContext(ctx, "sys/control-group/request", map[string]any{
		"accessor": accessor,
	})
	if err != nil {
		var respErr *openbao.ResponseError
		if errors.As(err, &respErr) && respErr.StatusCode == 400 {
			return nil, ErrNotControlGroupToken
		}
		return nil, fmt.Errorf("inspect control group request: %w", err)
	}
	if sec == nil || sec.Data == nil {
		return nil, ErrNotControlGroupToken
	}

	status := &ControlGroupStatus{
		Approved:         asBool(sec.Data["approved"]),
		RequestOperation: asString(sec.Data["request_operation"]),
		RequestPath:      asString(sec.Data["request_path"]),
	}

	if entMap, ok := sec.Data["request_entity"].(map[string]any); ok {
		status.EntityID = firstNonEmptyMapString(entMap, "id", "ID")
		status.EntityName = firstNonEmptyMapString(entMap, "name", "Name")
		status.EntityMeta = asStringMap(firstNonNilMapVal(entMap, "metadata", "Metadata"))
	}

	return status, nil
}

// AuthorizeControlGroup calls POST /v1/sys/control-group/authorize as the owner entity.
func (c *ApproverClient) AuthorizeControlGroup(ctx context.Context, accessor string) (bool, error) {
	if c.approverToken == "" {
		return false, errors.New("approver token is not configured")
	}
	sec, err := c.baseClient.Logical().WriteWithContext(ctx, "sys/control-group/authorize", map[string]any{
		"accessor": accessor,
	})
	if err != nil {
		return false, fmt.Errorf("authorize control group: %w", err)
	}
	if sec == nil || sec.Data == nil {
		return false, nil
	}
	return asBool(sec.Data["approved"]), nil
}

// DenyControlGroup immediately revokes the pending wrapping token via its accessor
// so that it can never be unwrapped.
func (c *ApproverClient) DenyControlGroup(ctx context.Context, accessor string) error {
	if c.approverToken == "" {
		return errors.New("approver token is not configured")
	}
	_, err := c.baseClient.Logical().WriteWithContext(ctx, "auth/token/revoke-accessor", map[string]any{
		"accessor": accessor,
	})
	if err != nil {
		return fmt.Errorf("revoke wrapping token accessor: %w", err)
	}
	return nil
}

// LookupCallerToken queries GET /v1/auth/token/lookup-self using the requester's own token
// to enrich notifications with display_name, policies, and custom token metadata.
func (c *ApproverClient) LookupCallerToken(ctx context.Context, callerToken string) (*CallerTokenInfo, error) {
	if strings.TrimSpace(callerToken) == "" {
		return nil, errors.New("empty caller token")
	}
	cloned, err := c.baseClient.Clone()
	if err != nil {
		return nil, fmt.Errorf("clone openbao client: %w", err)
	}
	cloned.SetToken(callerToken)

	sec, err := cloned.Logical().ReadWithContext(ctx, "auth/token/lookup-self")
	if err != nil {
		return nil, fmt.Errorf("lookup-self: %w", err)
	}
	if sec == nil || sec.Data == nil {
		return nil, errors.New("empty lookup-self response")
	}

	return &CallerTokenInfo{
		Accessor:    asString(sec.Data["accessor"]),
		DisplayName: asString(sec.Data["display_name"]),
		EntityID:    asString(sec.Data["entity_id"]),
		Policies:    asStringSlice(sec.Data["policies"]),
		Meta:        asStringMap(sec.Data["meta"]),
	}, nil
}

func asString(v any) string {
	switch val := v.(type) {
	case string:
		return val
	case json.Number:
		return val.String()
	default:
		return ""
	}
}

func asBool(v any) bool {
	b, _ := v.(bool)
	return b
}

func asStringSlice(v any) []string {
	raw, ok := v.([]any)
	if !ok {
		if s, ok := v.([]string); ok {
			return s
		}
		return nil
	}
	out := make([]string, 0, len(raw))
	for _, item := range raw {
		if s := asString(item); s != "" {
			out = append(out, s)
		}
	}
	return out
}

func asStringMap(v any) map[string]string {
	raw, ok := v.(map[string]any)
	if !ok || len(raw) == 0 {
		return nil
	}
	out := make(map[string]string, len(raw))
	for k, val := range raw {
		if s := asString(val); s != "" {
			out[k] = s
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func firstNonEmptyMapString(m map[string]any, keys ...string) string {
	for _, k := range keys {
		if s := asString(m[k]); s != "" {
			return s
		}
	}
	return ""
}

func firstNonNilMapVal(m map[string]any, keys ...string) any {
	for _, k := range keys {
		if v, ok := m[k]; ok && v != nil {
			return v
		}
	}
	return nil
}
