package unwrap_test

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os/exec"
	"strings"
	"testing"

	"github.com/viktorvsk/openbao-2fa/internal/unwrap"
)

func TestHandler_ShellSafetyAndFormats(t *testing.T) {
	trickySecret := "p@ss'w0rd $(echo INJECTED) `id` $HOME\nline2"

	fakeBao := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/sys/wrapping/unwrap" || r.Method != http.MethodPost {
			http.NotFound(w, r)
			return
		}
		if r.Header.Get("X-Vault-Token") != "wrap-tok-1" {
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"errors":["invalid wrapping token"]}`))
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"data": map[string]any{
				"data": map[string]any{
					"api-key": trickySecret,
				},
				"metadata": map[string]any{"version": 1},
			},
		})
	}))
	defer fakeBao.Close()

	unwrapSrv := httptest.NewServer(unwrap.NewHandler(fakeBao.URL))
	defer unwrapSrv.Close()

	// 1. Verify /unwrap/sh?as=STRIPE_KEY executes in real /bin/sh with zero command expansion
	// and exact byte-for-byte fidelity.
	req, _ := http.NewRequest(http.MethodPost, unwrapSrv.URL+"/unwrap/sh?as=STRIPE_KEY", nil)
	req.Header.Set("X-Bao-Token", "wrap-tok-1")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("POST /unwrap/sh: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200, got %d", resp.StatusCode)
	}
	var shBuf strings.Builder
	buf := make([]byte, 4096)
	for {
		n, rErr := resp.Body.Read(buf)
		if n > 0 {
			shBuf.Write(buf[:n])
		}
		if rErr != nil {
			break
		}
	}

	cmd := exec.Command("/bin/sh", "-c", shBuf.String()+`printf '%s' "$STRIPE_KEY"`)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("executing /unwrap/sh output in /bin/sh failed: %v\nscript:\n%s\nout:\n%s", err, shBuf.String(), string(out))
	}
	if string(out) != trickySecret {
		t.Fatalf("round-trip env var mismatch:\ngot:  %q\nwant: %q", string(out), trickySecret)
	}

	// 2. Verify /unwrap/raw returns exact raw bytes without trailing newline.
	reqRaw, _ := http.NewRequest(http.MethodPost, unwrapSrv.URL+"/unwrap/raw", nil)
	reqRaw.Header.Set("Authorization", "Bearer wrap-tok-1")
	respRaw, err := http.DefaultClient.Do(reqRaw)
	if err != nil {
		t.Fatalf("POST /unwrap/raw: %v", err)
	}
	defer respRaw.Body.Close()
	rawBytes := make([]byte, 0, 128)
	for {
		n, rErr := respRaw.Body.Read(buf)
		if n > 0 {
			rawBytes = append(rawBytes, buf[:n]...)
		}
		if rErr != nil {
			break
		}
	}
	if string(rawBytes) != trickySecret {
		t.Fatalf("raw output mismatch: got %q want %q", string(rawBytes), trickySecret)
	}
}
