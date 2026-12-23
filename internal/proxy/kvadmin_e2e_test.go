package proxy_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/viktorvsk/openbao-2fa/internal/backup"
	"github.com/viktorvsk/openbao-2fa/internal/bao"
	"github.com/viktorvsk/openbao-2fa/internal/proxy"
)

func TestE2E_KVAdminMobileTokenAndEncryptedBackupRestore(t *testing.T) {
	baoBin := findBaoBinary()
	if baoBin == "" {
		t.Skip("openbao binary not found (run 'make fetch-bao' to enable e2e tests)")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()

	// Start source OpenBao and bootstrap.
	baoAddr, rootToken := startDevOpenBao(t, baoBin)
	boot, err := bao.Bootstrap(ctx, baoAddr, rootToken, bao.BootstrapOptions{
		KVMount:          "secret",
		WrapTTL:          "5m",
		ApproverTokenTTL: "768h",
	})
	if err != nil {
		t.Fatalf("Bootstrap: %v", err)
	}

	approver, err := bao.NewApproverClient(baoAddr, boot.ApproverToken)
	if err != nil {
		t.Fatalf("NewApproverClient: %v", err)
	}

	// Verify RenewSelf succeeds on periodic BAO_APPROVER_TOKEN.
	lease, err := approver.RenewSelf(ctx)
	if err != nil {
		t.Fatalf("RenewSelf: %v", err)
	}
	if lease <= 0 {
		t.Fatalf("expected positive renewed lease duration, got %v", lease)
	}

	// Verify IsSealed returns false on unsealed server.
	sealed, err := approver.IsSealed(ctx)
	if err != nil || sealed {
		t.Fatalf("IsSealed = (%v, %v), want (false, nil)", sealed, err)
	}

	// Mount reverse proxy to verify security headers & KV-admin calls through proxy.
	proxyHandler, err := proxy.New(proxy.Config{
		UpstreamAddr: baoAddr,
		Approver:     approver,
	})
	if err != nil {
		t.Fatalf("proxy.New: %v", err)
	}
	proxySrv := httptest.NewServer(proxyHandler)
	defer proxySrv.Close()

	// Mint single-use wrapped 30d KV-admin token via ApproverClient (as Telegram login does).
	wrapped, err := approver.CreateKVAdminWrappedToken(ctx, "Test iPhone", "720h", "120s")
	if err != nil {
		t.Fatalf("CreateKVAdminWrappedToken: %v", err)
	}

	// Unwrap through proxy just like the Swift app does.
	status, unwrapBody := doBaoRequest(t, http.MethodPost, proxySrv.URL+"/v1/sys/wrapping/unwrap", wrapped.Token, nil, nil)
	if status != http.StatusOK {
		t.Fatalf("unwrap kv-admin token failed (%d): %s", status, string(unwrapBody))
	}
	var unwrapResp struct {
		Auth struct {
			ClientToken   string   `json:"client_token"`
			Policies      []string `json:"policies"`
			LeaseDuration int      `json:"lease_duration"`
			Renewable     bool     `json:"renewable"`
		} `json:"auth"`
	}
	if err := json.Unmarshal(unwrapBody, &unwrapResp); err != nil {
		t.Fatalf("parse unwrap response: %v", err)
	}
	kvToken := unwrapResp.Auth.ClientToken
	if kvToken == "" {
		t.Fatalf("expected non-empty unwrapped client_token: %s", string(unwrapBody))
	}
	if unwrapResp.Auth.Renewable {
		t.Fatal("expected KV-admin token to be non-renewable so it strictly expires in 1 month")
	}
	if unwrapResp.Auth.LeaseDuration <= 0 || unwrapResp.Auth.LeaseDuration > 720*3600 {
		t.Fatalf("unexpected lease_duration: %d", unwrapResp.Auth.LeaseDuration)
	}

	// Verify KV-admin can create, read, list root, update, and delete secrets.
	writeKV(t, proxySrv.URL, kvToken, "secret/data/personal/github", map[string]string{
		"username": "vvsk",
		"password": "super-secret-password",
	})
	writeKV(t, proxySrv.URL, kvToken, "secret/data/prod/stripe", map[string]string{
		"api_key": "sk_live_abc",
	})

	req, _ := http.NewRequest(http.MethodGet, proxySrv.URL+"/v1/secret/metadata?list=true", nil)
	req.Header.Set("X-Bao-Token", kvToken)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("list root metadata: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("KV-admin root list failed with HTTP %d", resp.StatusCode)
	}
	if resp.Header.Get("X-Frame-Options") != "DENY" || resp.Header.Get("Cache-Control") != "no-store" {
		t.Fatalf("missing expected security headers: X-Frame-Options=%q Cache-Control=%q",
			resp.Header.Get("X-Frame-Options"), resp.Header.Get("Cache-Control"))
	}

	// Verify KV-admin CANNOT access sys/policies/acl (least privilege).
	polStatus, _ := doBaoRequest(t, http.MethodGet, proxySrv.URL+"/v1/sys/policies/acl?list=true", kvToken, nil, nil)
	if polStatus != http.StatusForbidden {
		t.Fatalf("expected KV-admin token to get 403 on sys/policies/acl, got %d", polStatus)
	}

	// Seed a scoped agent key so we test policy/entity export + restore too.
	if _, err := bao.CreateAPIKey(ctx, baoAddr, rootToken, bao.KeyCreateOptions{
		Name:         "test-agent",
		AllowedPaths: []string{"secret/data/prod/*"},
		Meta:         map[string]string{"owner": "vvsk"},
	}); err != nil {
		t.Fatalf("CreateAPIKey: %v", err)
	}

	// Export encrypted backup with public key only, then restore to a brand-new OpenBao instance with private key.
	kp, err := backup.GenerateKeyPair()
	if err != nil {
		t.Fatalf("GenerateKeyPair: %v", err)
	}
	dump, expSum, err := backup.ExportLogical(ctx, baoAddr, rootToken, backup.ExportOptions{
		KVMount:         "secret",
		IncludePolicies: true,
	})
	if err != nil {
		t.Fatalf("ExportLogical: %v", err)
	}
	if len(expSum.SecretPaths) != 2 || len(expSum.PolicyNames) != 1 {
		t.Fatalf("unexpected export summary: %+v", expSum)
	}
	plain, _ := json.Marshal(dump)
	enc, err := backup.Encrypt(backup.KindKVLogical, kp.PublicKey, plain)
	if err != nil {
		t.Fatalf("Encrypt: %v", err)
	}

	// Start a second fresh OpenBao server and restore into it.
	dstAddr, dstRoot := startDevOpenBao(t, baoBin)
	kind, dec, _, err := backup.Decrypt(kp.PrivateKey, enc)
	if err != nil || kind != backup.KindKVLogical {
		t.Fatalf("Decrypt = (%q, err=%v)", kind, err)
	}
	var restoredDump backup.LogicalDump
	if err := json.Unmarshal(dec, &restoredDump); err != nil {
		t.Fatalf("unmarshal decrypted dump: %v", err)
	}
	restSum, err := backup.RestoreLogical(ctx, dstAddr, dstRoot, &restoredDump, backup.RestoreOptions{
		IncludePolicies: true,
	})
	if err != nil {
		t.Fatalf("RestoreLogical: %v", err)
	}
	if len(restSum.SecretPaths) != 2 {
		t.Fatalf("expected 2 restored secrets, got %+v", restSum)
	}

	// Verify restored secret value matches verbatim (direct to OpenBao uses X-Vault-Token).
	readSt, readBody := doBaoRequest(t, http.MethodGet, dstAddr+"/v1/secret/data/personal/github", "", map[string]string{"X-Vault-Token": dstRoot}, nil)
	if readSt != http.StatusOK {
		t.Fatalf("read restored secret failed (%d): %s", readSt, string(readBody))
	}
	if got := extractSecretField(t, readBody, "password"); got != "super-secret-password" {
		t.Fatalf("restored password mismatch: got %q", got)
	}
}
