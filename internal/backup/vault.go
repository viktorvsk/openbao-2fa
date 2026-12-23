package backup

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strings"
	"time"

	openbao "github.com/openbao/openbao/api/v2"
)

// LogicalDump is the portable plaintext JSON schema encrypted inside kv-logical backups.
type LogicalDump struct {
	SchemaVersion int              `json:"schema_version"`
	ExportedAt    time.Time        `json:"exported_at"`
	SourceAddr    string           `json:"source_addr,omitempty"`
	KVMount       string           `json:"kv_mount"`
	Secrets       []ExportedSecret `json:"secrets"`
	Policies      []ExportedPolicy `json:"policies,omitempty"`
	Entities      []ExportedEntity `json:"entities,omitempty"`
}

// ExportedSecret captures the current version data and optional custom metadata for a KV v2 path.
type ExportedSecret struct {
	Path           string            `json:"path"`
	Data           map[string]any    `json:"data"`
	CustomMetadata map[string]string `json:"custom_metadata,omitempty"`
	Version        int               `json:"version,omitempty"`
}

// ExportedPolicy captures a custom scrt-scope-* ACL policy.
type ExportedPolicy struct {
	Name  string `json:"name"`
	Rules string `json:"rules"`
}

// ExportedEntity captures a non-owner Identity Entity (name + metadata).
type ExportedEntity struct {
	Name     string            `json:"name"`
	Metadata map[string]string `json:"metadata,omitempty"`
}

// ExportOptions configures a logical KV v2 backup export.
type ExportOptions struct {
	KVMount         string
	IncludePolicies bool
}

// ExportSummary summarizes an export operation without revealing any secret values.
type ExportSummary struct {
	KVMount     string
	SecretPaths []string
	PolicyNames []string
	EntityNames []string
}

// RestoreOptions configures restoring a logical KV v2 backup.
type RestoreOptions struct {
	KVMount         string // Defaults to dump.KVMount ("secret")
	IncludePolicies bool
	DryRun          bool
}

// RestoreSummary summarizes a restore operation without revealing any secret values.
type RestoreSummary struct {
	KVMount     string
	SecretPaths []string
	PolicyNames []string
	EntityNames []string
	DryRun      bool
}

// ExportLogical walks the KV v2 mount (and optionally custom scrt-scope-* policies & entities)
// and returns the LogicalDump ready for encryption.
func ExportLogical(ctx context.Context, addr, token string, opts ExportOptions) (*LogicalDump, *ExportSummary, error) {
	client, err := newBaoClient(addr, token)
	if err != nil {
		return nil, nil, err
	}
	kvMount := strings.Trim(opts.KVMount, "/")
	if kvMount == "" {
		kvMount = "secret"
	}

	var paths []string
	if err := walkKVMetadata(ctx, client, kvMount, "", &paths); err != nil {
		return nil, nil, fmt.Errorf("walk %s/metadata: %w", kvMount, err)
	}
	sort.Strings(paths)

	dump := &LogicalDump{
		SchemaVersion: 1,
		ExportedAt:    time.Now().UTC().Truncate(time.Second),
		SourceAddr:    strings.TrimRight(addr, "/"),
		KVMount:       kvMount,
		Secrets:       make([]ExportedSecret, 0, len(paths)),
	}
	summary := &ExportSummary{
		KVMount:     kvMount,
		SecretPaths: make([]string, 0, len(paths)),
	}

	for _, p := range paths {
		sec, err := client.Logical().ReadWithContext(ctx, kvMount+"/data/"+p)
		if err != nil {
			return nil, nil, fmt.Errorf("read secret %q: %w", p, err)
		}
		if sec == nil || sec.Data == nil {
			continue
		}
		rawData, ok := sec.Data["data"].(map[string]any)
		if !ok || rawData == nil {
			// Deleted latest version has data == nil; skip tombstones.
			continue
		}
		entry := ExportedSecret{
			Path: p,
			Data: rawData,
		}
		if metaMap, ok := sec.Data["metadata"].(map[string]any); ok {
			entry.Version = asInt(metaMap["version"])
			if cm, ok := metaMap["custom_metadata"].(map[string]any); ok && len(cm) > 0 {
				entry.CustomMetadata = toStringMap(cm)
			}
		}
		dump.Secrets = append(dump.Secrets, entry)
		summary.SecretPaths = append(summary.SecretPaths, p)
	}

	if opts.IncludePolicies {
		policies, err := exportScopePolicies(ctx, client)
		if err == nil {
			dump.Policies = policies
			for _, pol := range policies {
				summary.PolicyNames = append(summary.PolicyNames, pol.Name)
			}
		}
		entities, err := exportCustomEntities(ctx, client)
		if err == nil {
			dump.Entities = entities
			for _, ent := range entities {
				summary.EntityNames = append(summary.EntityNames, ent.Name)
			}
		}
	}

	return dump, summary, nil
}

// RestoreLogical writes secrets (and optionally policies & entities) from a decrypted LogicalDump.
func RestoreLogical(ctx context.Context, addr, token string, dump *LogicalDump, opts RestoreOptions) (*RestoreSummary, error) {
	if dump == nil {
		return nil, errors.New("backup dump is nil")
	}
	kvMount := strings.Trim(opts.KVMount, "/")
	if kvMount == "" {
		kvMount = strings.Trim(dump.KVMount, "/")
	}
	if kvMount == "" {
		kvMount = "secret"
	}

	summary := &RestoreSummary{
		KVMount: kvMount,
		DryRun:  opts.DryRun,
	}

	if opts.DryRun {
		for _, s := range dump.Secrets {
			summary.SecretPaths = append(summary.SecretPaths, s.Path)
		}
		if opts.IncludePolicies {
			for _, p := range dump.Policies {
				summary.PolicyNames = append(summary.PolicyNames, p.Name)
			}
			for _, e := range dump.Entities {
				summary.EntityNames = append(summary.EntityNames, e.Name)
			}
		}
		return summary, nil
	}

	client, err := newBaoClient(addr, token)
	if err != nil {
		return nil, err
	}

	// Ensure KV v2 mount exists when caller has sys/mounts permission (best-effort for KV-admin tokens).
	if mounts, err := client.Sys().ListMountsWithContext(ctx); err == nil {
		if _, exists := mounts[kvMount+"/"]; !exists {
			if err := client.Sys().MountWithContext(ctx, kvMount, &openbao.MountInput{
				Type:        "kv",
				Description: "KV v2 secrets store",
				Options:     map[string]string{"version": "2"},
			}); err != nil {
				return nil, fmt.Errorf("mount kv v2 at %q: %w", kvMount, err)
			}
		}
	}

	for _, s := range dump.Secrets {
		if strings.TrimSpace(s.Path) == "" {
			continue
		}
		if _, err := client.Logical().WriteWithContext(ctx, kvMount+"/data/"+s.Path, map[string]any{
			"data": s.Data,
		}); err != nil {
			return nil, fmt.Errorf("write secret %q: %w", s.Path, err)
		}
		if len(s.CustomMetadata) > 0 {
			if _, err := client.Logical().WriteWithContext(ctx, kvMount+"/metadata/"+s.Path, map[string]any{
				"custom_metadata": s.CustomMetadata,
			}); err != nil {
				return nil, fmt.Errorf("write custom metadata for %q: %w", s.Path, err)
			}
		}
		summary.SecretPaths = append(summary.SecretPaths, s.Path)
	}

	if opts.IncludePolicies {
		for _, p := range dump.Policies {
			if err := client.Sys().PutPolicyWithContext(ctx, p.Name, p.Rules); err != nil {
				return nil, fmt.Errorf("restore policy %q: %w", p.Name, err)
			}
			summary.PolicyNames = append(summary.PolicyNames, p.Name)
		}
		if len(dump.Entities) > 0 {
			if err := restoreEntities(ctx, client, dump.Entities); err != nil {
				return nil, fmt.Errorf("restore entities: %w", err)
			}
			for _, e := range dump.Entities {
				summary.EntityNames = append(summary.EntityNames, e.Name)
			}
		}
	}

	return summary, nil
}

// ExportRaftSnapshot downloads a raw OpenBao Raft integrated storage snapshot
// via GET /v1/sys/storage/raft/snapshot.
func ExportRaftSnapshot(ctx context.Context, addr, token string) ([]byte, error) {
	endpoint := strings.TrimRight(addr, "/") + "/v1/sys/storage/raft/snapshot"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("X-Vault-Token", strings.TrimSpace(token))

	hc := &http.Client{Timeout: 2 * time.Minute}
	resp, err := hc.Do(req)
	if err != nil {
		return nil, fmt.Errorf("request raft snapshot: %w", err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, 256<<20))
	if err != nil {
		return nil, fmt.Errorf("read raft snapshot: %w", err)
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("raft snapshot failed (HTTP %d): %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	if len(body) == 0 {
		return nil, errors.New("openbao returned an empty raft snapshot")
	}
	return body, nil
}

// RestoreRaftSnapshot uploads a decrypted OpenBao Raft snapshot via
// POST /v1/sys/storage/raft/snapshot-force.
func RestoreRaftSnapshot(ctx context.Context, addr, token string, snapshot []byte) error {
	if len(snapshot) == 0 {
		return errors.New("raft snapshot is empty")
	}
	endpoint := strings.TrimRight(addr, "/") + "/v1/sys/storage/raft/snapshot-force"
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(snapshot))
	if err != nil {
		return err
	}
	req.Header.Set("X-Vault-Token", strings.TrimSpace(token))
	req.Header.Set("Content-Type", "application/octet-stream")

	hc := &http.Client{Timeout: 2 * time.Minute}
	resp, err := hc.Do(req)
	if err != nil {
		return fmt.Errorf("upload raft snapshot: %w", err)
	}
	defer resp.Body.Close()

	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode != http.StatusNoContent && resp.StatusCode != http.StatusOK {
		return fmt.Errorf("raft snapshot restore failed (HTTP %d): %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	return nil
}

func walkKVMetadata(ctx context.Context, client *openbao.Client, kvMount, prefix string, out *[]string) error {
	listPath := kvMount + "/metadata"
	if prefix != "" {
		listPath += "/" + strings.Trim(prefix, "/")
	}
	sec, err := client.Logical().ListWithContext(ctx, listPath)
	if err != nil {
		return err
	}
	if sec == nil || sec.Data == nil {
		return nil
	}
	rawKeys, ok := sec.Data["keys"].([]any)
	if !ok {
		return nil
	}
	for _, rk := range rawKeys {
		key, _ := rk.(string)
		if key == "" {
			continue
		}
		if strings.HasSuffix(key, "/") {
			sub := strings.TrimSuffix(key, "/")
			next := sub
			if prefix != "" {
				next = strings.TrimSuffix(prefix, "/") + "/" + sub
			}
			if err := walkKVMetadata(ctx, client, kvMount, next, out); err != nil {
				return err
			}
		} else {
			full := key
			if prefix != "" {
				full = strings.TrimSuffix(prefix, "/") + "/" + key
			}
			*out = append(*out, full)
		}
	}
	return nil
}

func exportScopePolicies(ctx context.Context, client *openbao.Client) ([]ExportedPolicy, error) {
	names, err := client.Sys().ListPoliciesWithContext(ctx)
	if err != nil {
		return nil, err
	}
	sort.Strings(names)
	var out []ExportedPolicy
	for _, name := range names {
		if !strings.HasPrefix(name, "scrt-scope-") {
			continue
		}
		rules, err := client.Sys().GetPolicyWithContext(ctx, name)
		if err != nil {
			return nil, fmt.Errorf("read policy %q: %w", name, err)
		}
		out = append(out, ExportedPolicy{Name: name, Rules: rules})
	}
	return out, nil
}

func exportCustomEntities(ctx context.Context, client *openbao.Client) ([]ExportedEntity, error) {
	sec, err := client.Logical().ListWithContext(ctx, "identity/entity/name")
	if err != nil || sec == nil || sec.Data == nil {
		return nil, err
	}
	rawKeys, ok := sec.Data["keys"].([]any)
	if !ok {
		return nil, nil
	}
	var names []string
	for _, rk := range rawKeys {
		if s, ok := rk.(string); ok && s != "" && s != "scrt-owner" {
			names = append(names, s)
		}
	}
	sort.Strings(names)

	var out []ExportedEntity
	for _, name := range names {
		ent, err := client.Logical().ReadWithContext(ctx, "identity/entity/name/"+name)
		if err != nil || ent == nil || ent.Data == nil {
			continue
		}
		item := ExportedEntity{Name: name}
		if meta, ok := ent.Data["metadata"].(map[string]any); ok && len(meta) > 0 {
			item.Metadata = toStringMap(meta)
		}
		out = append(out, item)
	}
	return out, nil
}

func restoreEntities(ctx context.Context, client *openbao.Client, entities []ExportedEntity) error {
	auths, err := client.Sys().ListAuthWithContext(ctx)
	if err != nil {
		return err
	}
	tokMount := auths["token/"]
	var mountAccessor string
	if tokMount != nil {
		mountAccessor = tokMount.Accessor
	}

	for _, e := range entities {
		payload := map[string]any{"name": e.Name}
		if len(e.Metadata) > 0 {
			payload["metadata"] = e.Metadata
		}
		sec, err := client.Logical().ReadWithContext(ctx, "identity/entity/name/"+e.Name)
		if err != nil {
			return err
		}
		var entityID string
		var hasAlias bool
		if sec != nil && sec.Data != nil {
			entityID, _ = sec.Data["id"].(string)
			if aliases, ok := sec.Data["aliases"].([]any); ok {
				for _, raw := range aliases {
					if am, ok := raw.(map[string]any); ok {
						if ma, _ := am["mount_accessor"].(string); ma == mountAccessor {
							if an, _ := am["name"].(string); strings.EqualFold(an, e.Name) {
								hasAlias = true
							}
						}
					}
				}
			}
			if len(e.Metadata) > 0 {
				_, _ = client.Logical().WriteWithContext(ctx, "identity/entity/name/"+e.Name, payload)
			}
		} else {
			created, err := client.Logical().WriteWithContext(ctx, "identity/entity", payload)
			if err != nil {
				return err
			}
			if created != nil && created.Data != nil {
				entityID, _ = created.Data["id"].(string)
			}
			if entityID == "" {
				reread, err := client.Logical().ReadWithContext(ctx, "identity/entity/name/"+e.Name)
				if err == nil && reread != nil && reread.Data != nil {
					entityID, _ = reread.Data["id"].(string)
				}
			}
		}
		if !hasAlias && entityID != "" && mountAccessor != "" {
			_, err := client.Logical().WriteWithContext(ctx, "identity/entity-alias", map[string]any{
				"name":           e.Name,
				"canonical_id":   entityID,
				"mount_accessor": mountAccessor,
			})
			if err != nil && !strings.Contains(strings.ToLower(err.Error()), "already in use") {
				return err
			}
		}
	}
	return nil
}

func newBaoClient(addr, token string) (*openbao.Client, error) {
	if strings.TrimSpace(addr) == "" {
		return nil, errors.New("openbao address is required")
	}
	if strings.TrimSpace(token) == "" {
		return nil, errors.New("openbao token is required")
	}
	cfg := openbao.DefaultConfig()
	cfg.Address = addr
	c, err := openbao.NewClient(cfg)
	if err != nil {
		return nil, err
	}
	c.SetToken(strings.TrimSpace(token))
	return c, nil
}

func asInt(v any) int {
	switch n := v.(type) {
	case int:
		return n
	case int64:
		return int(n)
	case float64:
		return int(n)
	case json.Number:
		i, _ := n.Int64()
		return int(i)
	default:
		return 0
	}
}

func toStringMap(m map[string]any) map[string]string {
	out := make(map[string]string, len(m))
	for k, v := range m {
		if s, ok := v.(string); ok {
			out[k] = s
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}
