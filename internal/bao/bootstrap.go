package bao

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"strings"

	openbao "github.com/openbao/openbao/api/v2"
)

const (
	OwnerEntityName      = "scrt-owner"
	MobileEntityName     = "scrt-mobile"
	OwnersGroupName      = "scrt-owners"
	ApproverPolicyName   = "scrt-approver"
	FallbackCGPolicyName = "scrt-cg-fallback"
	SuperAdminPolicyName = "scrt-super-admin"
	KVAdminPolicyName    = "scrt-kv-admin"
	ApproverRoleName     = "scrt-approver"
	KVAdminRoleName      = "scrt-kv-admin"
	ClientRoleName       = "scrt-client"

	DefaultKVAdminTTL = "720h" // 30 days
)

var slugSanitizer = regexp.MustCompile(`[^a-zA-Z0-9_-]+`)

// BootstrapOptions configures OpenBao Control Group initialization.
type BootstrapOptions struct {
	KVMount         string   // Defaults to "secret"
	WrapTTL         string   // Defaults to "10m"
	Capabilities    []string // Defaults to ["create", "read", "update", "delete", "list"]
	ApproverTokenTTL string  // Optional period/TTL for the minted approver token (e.g., "768h")
}

// BootstrapResult contains the artifacts produced by Bootstrap.
type BootstrapResult struct {
	ApproverToken string
	OwnerEntityID string
	OwnersGroupID string
	FallbackPolicy string
}

// KeyCreateOptions configures minting a new API key (OpenBao token).
type KeyCreateOptions struct {
	Name         string            // Required human/service identifier (e.g. "billing-app")
	SuperAdmin   bool              // Grants full unrestricted access if true
	KVAdmin      bool              // Grants KV v2 admin access only (default 720h TTL)
	AllowedPaths []string          // Direct access secret paths without 2FA (e.g. "secret/data/billing/*")
	Capabilities []string          // Capabilities on AllowedPaths (defaults to ["read", "list"])
	TTL          string            // Optional token TTL (e.g. "720h")
	Meta         map[string]string // Optional key=value metadata shown in Telegram prompts
}

// KeyCreateResult holds the newly minted API key details.
type KeyCreateResult struct {
	Token    string
	Accessor string
	EntityID string
	Policies []string
}

// Bootstrap idempotently configures OpenBao with:
//   - KV v2 secrets mount (if missing)
//   - Owner Identity Entity + Alias + "scrt-owners" Identity Group
//   - Least-privilege "scrt-approver" policy (zero secret-read access)
//   - "scrt-cg-fallback" Control Group policy for out-of-scope secret access
//   - Token roles to bind approver & client tokens to named Identity Entities
//   - A fresh approver token for the scrt proxy
func Bootstrap(ctx context.Context, addr, adminToken string, opts BootstrapOptions) (*BootstrapResult, error) {
	client, err := newAdminClient(addr, adminToken)
	if err != nil {
		return nil, err
	}

	kvMount := strings.Trim(opts.KVMount, "/")
	if kvMount == "" {
		kvMount = "secret"
	}
	wrapTTL := opts.WrapTTL
	if wrapTTL == "" {
		wrapTTL = "10m"
	}
	caps := opts.Capabilities
	if len(caps) == 0 {
		caps = []string{"create", "read", "update", "delete", "list"}
	}

	// 1. Ensure KV v2 mount exists.
	if err := ensureKVV2Mount(ctx, client, kvMount); err != nil {
		return nil, err
	}

	// 2. Look up auth/token/ mount accessor for Identity Entity Aliases.
	tokenAccessor, err := getTokenAuthAccessor(ctx, client)
	if err != nil {
		return nil, err
	}

	// 3. Install ACL policies.
	approverHCL := fmt.Sprintf(`
path "sys/control-group/request" {
  capabilities = ["create", "update"]
}
path "sys/control-group/authorize" {
  capabilities = ["create", "update"]
}
path "auth/token/revoke-accessor" {
  capabilities = ["update"]
}
path "auth/token/renew-self" {
  capabilities = ["update"]
}
path "auth/token/lookup-self" {
  capabilities = ["read"]
}
path "auth/token/create/%s" {
  capabilities = ["create", "update"]
}
`, KVAdminRoleName)
	if err := client.Sys().PutPolicyWithContext(ctx, ApproverPolicyName, strings.TrimSpace(approverHCL)); err != nil {
		return nil, fmt.Errorf("put %s policy: %w", ApproverPolicyName, err)
	}

	superAdminHCL := `
path "*" {
  capabilities = ["create", "read", "update", "delete", "list", "sudo"]
}
`
	if err := client.Sys().PutPolicyWithContext(ctx, SuperAdminPolicyName, strings.TrimSpace(superAdminHCL)); err != nil {
		return nil, fmt.Errorf("put %s policy: %w", SuperAdminPolicyName, err)
	}

	kvAdminHCL := buildKVAdminPolicyHCL(kvMount)
	if err := client.Sys().PutPolicyWithContext(ctx, KVAdminPolicyName, kvAdminHCL); err != nil {
		return nil, fmt.Errorf("put %s policy: %w", KVAdminPolicyName, err)
	}

	fallbackHCL := buildFallbackControlGroupHCL(kvMount, wrapTTL, caps)
	if err := client.Sys().PutPolicyWithContext(ctx, FallbackCGPolicyName, fallbackHCL); err != nil {
		return nil, fmt.Errorf("put %s policy: %w", FallbackCGPolicyName, err)
	}

	// 4. Ensure Owner and Mobile Identity Entities + Aliases on token auth mount.
	ownerEntityID, err := ensureEntityWithTokenAlias(ctx, client, OwnerEntityName, tokenAccessor, map[string]string{
		"role": "secret-owner",
	})
	if err != nil {
		return nil, fmt.Errorf("ensure owner entity: %w", err)
	}

	if _, err := ensureEntityWithTokenAlias(ctx, client, MobileEntityName, tokenAccessor, map[string]string{
		"role": "kv-admin-mobile",
	}); err != nil {
		return nil, fmt.Errorf("ensure mobile entity: %w", err)
	}

	// 5. Ensure "scrt-owners" Identity Group includes the Owner Entity.
	groupID, err := ensureOwnersGroup(ctx, client, OwnersGroupName, ownerEntityID)
	if err != nil {
		return nil, fmt.Errorf("ensure owners group: %w", err)
	}

	// 6. Configure token roles so minted tokens attach cleanly to Identity Entities.
	if _, err := client.Logical().WriteWithContext(ctx, "auth/token/roles/"+ApproverRoleName, map[string]any{
		"allowed_policies":       []string{ApproverPolicyName},
		"allowed_entity_aliases": []string{OwnerEntityName},
		"orphan":                 true,
		"renewable":              true,
	}); err != nil {
		return nil, fmt.Errorf("configure approver token role: %w", err)
	}

	if _, err := client.Logical().WriteWithContext(ctx, "auth/token/roles/"+KVAdminRoleName, map[string]any{
		"allowed_policies":       []string{KVAdminPolicyName},
		"allowed_entity_aliases": []string{MobileEntityName, OwnerEntityName},
		"orphan":                 true,
		"renewable":              false,
		"token_explicit_max_ttl": DefaultKVAdminTTL,
	}); err != nil {
		return nil, fmt.Errorf("configure kv-admin token role: %w", err)
	}

	if _, err := client.Logical().WriteWithContext(ctx, "auth/token/roles/"+ClientRoleName, map[string]any{
		"allowed_entity_aliases": []string{"*"},
		"orphan":                 true,
		"renewable":              true,
	}); err != nil {
		return nil, fmt.Errorf("configure client token role: %w", err)
	}

	// 7. Mint least-privilege approver token bound to scrt-owner entity.
	createReq := map[string]any{
		"policies":     []string{ApproverPolicyName},
		"entity_alias": OwnerEntityName,
		"display_name": OwnerEntityName,
	}
	if opts.ApproverTokenTTL != "" {
		createReq["period"] = opts.ApproverTokenTTL
	}
	tokSec, err := client.Logical().WriteWithContext(ctx, "auth/token/create/"+ApproverRoleName, createReq)
	if err != nil {
		return nil, fmt.Errorf("mint approver token: %w", err)
	}
	if tokSec == nil || tokSec.Auth == nil || tokSec.Auth.ClientToken == "" {
		return nil, errors.New("openbao returned empty approver token")
	}

	return &BootstrapResult{
		ApproverToken:  tokSec.Auth.ClientToken,
		OwnerEntityID:  ownerEntityID,
		OwnersGroupID:  groupID,
		FallbackPolicy: FallbackCGPolicyName,
	}, nil
}

// CreateAPIKey mints a Super Admin or Scoped OpenBao token bound to a named Identity Entity.
func CreateAPIKey(ctx context.Context, addr, adminToken string, opts KeyCreateOptions) (*KeyCreateResult, error) {
	name := sanitizeSlug(opts.Name)
	if name == "" {
		return nil, errors.New("key --name is required (e.g. 'billing-app')")
	}
	if strings.EqualFold(name, OwnerEntityName) {
		return nil, fmt.Errorf("name %q is reserved for the owner approver identity", OwnerEntityName)
	}

	client, err := newAdminClient(addr, adminToken)
	if err != nil {
		return nil, err
	}

	tokenAccessor, err := getTokenAuthAccessor(ctx, client)
	if err != nil {
		return nil, err
	}

	entityID, err := ensureEntityWithTokenAlias(ctx, client, name, tokenAccessor, opts.Meta)
	if err != nil {
		return nil, fmt.Errorf("ensure caller entity %q: %w", name, err)
	}

	var policies []string
	switch {
	case opts.SuperAdmin:
		policies = []string{SuperAdminPolicyName}
	case opts.KVAdmin:
		policies = []string{KVAdminPolicyName}
	default:
		policies = []string{FallbackCGPolicyName}
		if len(opts.AllowedPaths) > 0 {
			caps := opts.Capabilities
			if len(caps) == 0 {
				caps = []string{"read", "list"}
			}
			scopePolicyName := "scrt-scope-" + name
			scopeHCL := buildScopedPolicyHCL(opts.AllowedPaths, caps)
			if err := client.Sys().PutPolicyWithContext(ctx, scopePolicyName, scopeHCL); err != nil {
				return nil, fmt.Errorf("put scope policy %q: %w", scopePolicyName, err)
			}
			policies = append(policies, scopePolicyName)
		}
	}

	ttl := strings.TrimSpace(opts.TTL)
	if opts.KVAdmin && ttl == "" {
		ttl = DefaultKVAdminTTL
	}

	req := map[string]any{
		"policies":     policies,
		"entity_alias": name,
		"display_name": name,
	}
	if ttl != "" {
		req["ttl"] = ttl
	}
	if opts.KVAdmin {
		req["renewable"] = false
		req["explicit_max_ttl"] = ttl
	}
	if len(opts.Meta) > 0 {
		req["meta"] = opts.Meta
	}

	sec, err := client.Logical().WriteWithContext(ctx, "auth/token/create/"+ClientRoleName, req)
	if err != nil {
		return nil, fmt.Errorf("create api key token (did you run 'scrt bootstrap' first?): %w", err)
	}
	if sec == nil || sec.Auth == nil || sec.Auth.ClientToken == "" {
		return nil, errors.New("openbao returned empty token")
	}

	return &KeyCreateResult{
		Token:    sec.Auth.ClientToken,
		Accessor: sec.Auth.Accessor,
		EntityID: entityID,
		Policies: sec.Auth.Policies,
	}, nil
}

func newAdminClient(addr, adminToken string) (*openbao.Client, error) {
	if strings.TrimSpace(addr) == "" {
		return nil, errors.New("openbao address is required")
	}
	if strings.TrimSpace(adminToken) == "" {
		return nil, errors.New("openbao admin/root token is required")
	}
	cfg := openbao.DefaultConfig()
	cfg.Address = addr
	c, err := openbao.NewClient(cfg)
	if err != nil {
		return nil, err
	}
	c.SetToken(adminToken)
	return c, nil
}

func ensureKVV2Mount(ctx context.Context, client *openbao.Client, mount string) error {
	mounts, err := client.Sys().ListMountsWithContext(ctx)
	if err != nil {
		return fmt.Errorf("list mounts: %w", err)
	}
	key := mount + "/"
	if _, exists := mounts[key]; exists {
		return nil
	}
	return client.Sys().MountWithContext(ctx, mount, &openbao.MountInput{
		Type:        "kv",
		Description: "KV v2 secrets store",
		Options:     map[string]string{"version": "2"},
	})
}

func getTokenAuthAccessor(ctx context.Context, client *openbao.Client) (string, error) {
	auths, err := client.Sys().ListAuthWithContext(ctx)
	if err != nil {
		return "", fmt.Errorf("list auth mounts: %w", err)
	}
	tokMount, ok := auths["token/"]
	if !ok || tokMount == nil || tokMount.Accessor == "" {
		return "", errors.New("token/ auth mount accessor not found")
	}
	return tokMount.Accessor, nil
}

func ensureEntityWithTokenAlias(ctx context.Context, client *openbao.Client, name, mountAccessor string, meta map[string]string) (string, error) {
	payload := map[string]any{
		"name": name,
	}
	if len(meta) > 0 {
		payload["metadata"] = meta
	}

	// Reading by name first lets this work idempotently across repeated runs.
	sec, err := client.Logical().ReadWithContext(ctx, "identity/entity/name/"+name)
	if err != nil {
		return "", err
	}

	var entityID string
	var hasAlias bool
	if sec != nil && sec.Data != nil {
		entityID = asString(sec.Data["id"])
		if aliases, ok := sec.Data["aliases"].([]any); ok {
			for _, raw := range aliases {
				if am, ok := raw.(map[string]any); ok {
					if asString(am["mount_accessor"]) == mountAccessor && strings.EqualFold(asString(am["name"]), name) {
						hasAlias = true
					}
				}
			}
		}
		if len(meta) > 0 {
			_, _ = client.Logical().WriteWithContext(ctx, "identity/entity/name/"+name, payload)
		}
	} else {
		created, err := client.Logical().WriteWithContext(ctx, "identity/entity", payload)
		if err != nil {
			return "", err
		}
		if created != nil && created.Data != nil {
			entityID = asString(created.Data["id"])
		}
		if entityID == "" {
			reread, err := client.Logical().ReadWithContext(ctx, "identity/entity/name/"+name)
			if err != nil || reread == nil || reread.Data == nil {
				return "", errors.New("failed to resolve created entity ID")
			}
			entityID = asString(reread.Data["id"])
		}
	}

	if !hasAlias {
		_, err := client.Logical().WriteWithContext(ctx, "identity/entity-alias", map[string]any{
			"name":           name,
			"canonical_id":   entityID,
			"mount_accessor": mountAccessor,
		})
		if err != nil && !strings.Contains(strings.ToLower(err.Error()), "already in use") {
			return "", fmt.Errorf("create entity-alias: %w", err)
		}
	}

	return entityID, nil
}

func ensureOwnersGroup(ctx context.Context, client *openbao.Client, groupName, ownerEntityID string) (string, error) {
	sec, err := client.Logical().ReadWithContext(ctx, "identity/group/name/"+groupName)
	if err != nil {
		return "", err
	}

	members := []string{ownerEntityID}
	if sec != nil && sec.Data != nil {
		existing := asStringSlice(sec.Data["member_entity_ids"])
		for _, id := range existing {
			if id != ownerEntityID {
				members = append(members, id)
			}
		}
		if _, err := client.Logical().WriteWithContext(ctx, "identity/group/name/"+groupName, map[string]any{
			"name":              groupName,
			"member_entity_ids": members,
		}); err != nil {
			return "", err
		}
		return asString(sec.Data["id"]), nil
	}

	created, err := client.Logical().WriteWithContext(ctx, "identity/group", map[string]any{
		"name":              groupName,
		"member_entity_ids": members,
	})
	if err != nil {
		return "", err
	}
	if created != nil && created.Data != nil {
		return asString(created.Data["id"]), nil
	}
	return "", nil
}

func buildKVAdminPolicyHCL(kvMount string) string {
	return strings.TrimSpace(fmt.Sprintf(`
path "%s/data/*" {
  capabilities = ["create", "read", "update", "delete", "list"]
}

path "%s/metadata" {
  capabilities = ["read", "list"]
}

path "%s/metadata/*" {
  capabilities = ["read", "list", "delete"]
}

path "%s/delete/*" {
  capabilities = ["update"]
}

path "%s/undelete/*" {
  capabilities = ["update"]
}

path "%s/destroy/*" {
  capabilities = ["update"]
}

path "auth/token/lookup-self" {
  capabilities = ["read"]
}

path "auth/token/revoke-self" {
  capabilities = ["update"]
}
`, kvMount, kvMount, kvMount, kvMount, kvMount, kvMount))
}

func buildFallbackControlGroupHCL(kvMount, wrapTTL string, caps []string) string {
	quotedCaps := quoteList(caps)
	metaCaps := quoteList(intersectOrDefault(caps, []string{"read", "list", "delete"}, []string{"read", "list"}))

	return strings.TrimSpace(fmt.Sprintf(`
path "%s/data/*" {
  capabilities = [%s]
  control_group {
    ttl = %q
    factor "owner" {
      identity {
        group_names = [%q]
        approvals   = 1
      }
    }
  }
}

path "%s/metadata/*" {
  capabilities = [%s]
  control_group {
    ttl = %q
    factor "owner" {
      identity {
        group_names = [%q]
        approvals   = 1
      }
    }
  }
}
`, kvMount, quotedCaps, wrapTTL, OwnersGroupName, kvMount, metaCaps, wrapTTL, OwnersGroupName))
}

func buildScopedPolicyHCL(paths, caps []string) string {
	quotedCaps := quoteList(caps)
	hasList := false
	for _, c := range caps {
		if strings.TrimSpace(c) == "list" {
			hasList = true
			break
		}
	}
	metaCaps := quoteList(intersectOrDefault(caps, []string{"read", "list"}, []string{"list"}))

	var blocks []string
	seen := make(map[string]bool)
	for _, p := range paths {
		clean := strings.TrimPrefix(strings.TrimSpace(p), "/")
		if clean == "" || seen[clean] {
			continue
		}
		seen[clean] = true
		blocks = append(blocks, fmt.Sprintf("path %q {\n  capabilities = [%s]\n}", clean, quotedCaps))

		// In KV v2, listing secrets under "<mount>/data/<prefix>" hits "<mount>/metadata/<prefix>".
		// Automatically mirror list/read scope onto metadata so in-scope secret_list works directly.
		if hasList {
			if mount, rest, ok := strings.Cut(clean, "/data/"); ok && mount != "" {
				metaPath := mount + "/metadata/" + rest
				if !seen[metaPath] {
					seen[metaPath] = true
					blocks = append(blocks, fmt.Sprintf("path %q {\n  capabilities = [%s]\n}", metaPath, metaCaps))
				}
			}
		}
	}
	return strings.Join(blocks, "\n\n")
}

func quoteList(items []string) string {
	out := make([]string, 0, len(items))
	for _, s := range items {
		s = strings.TrimSpace(s)
		if s != "" {
			out = append(out, fmt.Sprintf("%q", s))
		}
	}
	return strings.Join(out, ", ")
}

func intersectOrDefault(src, allowed, fallback []string) []string {
	var out []string
	for _, s := range src {
		for _, a := range allowed {
			if s == a {
				out = append(out, s)
				break
			}
		}
	}
	if len(out) == 0 {
		return fallback
	}
	return out
}

func sanitizeSlug(s string) string {
	s = strings.TrimSpace(strings.ToLower(s))
	s = slugSanitizer.ReplaceAllString(s, "-")
	return strings.Trim(s, "-")
}
