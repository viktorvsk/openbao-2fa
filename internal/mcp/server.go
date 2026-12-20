package mcp

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"net"
	"net/http"
	"net/url"
	"path"
	"strings"
	"time"

	"github.com/viktorvsk/openbao-2fa/internal/approval"
	"github.com/viktorvsk/openbao-2fa/internal/bao"
	"github.com/viktorvsk/openbao-2fa/internal/unwrap"
)

const (
	defaultProtocolVersion = "2025-03-26"
	defaultWrapTTL         = "90s"
	defaultApprovalWait    = 2 * time.Minute
)

var supportedProtocolVersions = map[string]bool{
	"2025-11-25": true,
	"2025-06-18": true,
	"2025-03-26": true,
	"2024-11-05": true,
}

// Config configures the server-side Streamable HTTP MCP endpoint.
type Config struct {
	UpstreamAddr string
	PublicURL    string // Optional explicit public base URL (inferred from request headers if empty)
	KVMount      string // Defaults to "secret"
	Approver     *bao.ApproverClient
	Strategy     approval.Strategy
	Broker       *approval.Broker
	ApprovalWait time.Duration // Max wait for human 2FA inside a single tool call (default 2m)
	WrapTTL      string        // Single-use wrap token TTL for in-scope secrets (default "90s")
	Logger       *slog.Logger
}

// Server implements a stateless Streamable HTTP MCP server exposing secret_list and secret_prepare.
type Server struct {
	cfg        Config
	upstream   string
	kvMount    string
	httpClient *http.Client
	logger     *slog.Logger
}

// NewServer constructs an MCP Server handler.
func NewServer(cfg Config) *Server {
	kvMount := strings.Trim(cfg.KVMount, "/")
	if kvMount == "" {
		kvMount = "secret"
	}
	if cfg.ApprovalWait <= 0 {
		cfg.ApprovalWait = defaultApprovalWait
	}
	if cfg.WrapTTL == "" {
		cfg.WrapTTL = defaultWrapTTL
	}
	logger := cfg.Logger
	if logger == nil {
		logger = slog.Default()
	}
	return &Server{
		cfg:        cfg,
		upstream:   strings.TrimRight(cfg.UpstreamAddr, "/"),
		kvMount:    kvMount,
		httpClient: &http.Client{Timeout: 15 * time.Second},
		logger:     logger,
	}
}

type rpcRequest struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

type rpcResponse struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Result  any             `json:"result,omitempty"`
	Error   *rpcError       `json:"error,omitempty"`
}

type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")

	switch r.Method {
	case http.MethodGet:
		w.Header().Set("Allow", "POST, DELETE")
		http.Error(w, "stateless Streamable HTTP MCP endpoint: use POST", http.StatusMethodNotAllowed)
		return
	case http.MethodDelete:
		w.WriteHeader(http.StatusNoContent)
		return
	case http.MethodPost:
	default:
		w.Header().Set("Allow", "POST, DELETE")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	raw, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	if err != nil {
		writeRPCError(w, json.RawMessage("null"), -32700, "failed to read request body")
		return
	}
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		writeRPCError(w, json.RawMessage("null"), -32700, "empty JSON-RPC payload")
		return
	}

	if trimmed[0] == '[' {
		var batch []rpcRequest
		if err := json.Unmarshal(trimmed, &batch); err != nil || len(batch) == 0 {
			writeRPCError(w, json.RawMessage("null"), -32700, "invalid JSON-RPC batch")
			return
		}
		var responses []rpcResponse
		for _, item := range batch {
			if resp, hasResp, sessionHeader := s.handleMessage(r, item); hasResp {
				if sessionHeader != "" {
					w.Header().Set("Mcp-Session-Id", sessionHeader)
				}
				responses = append(responses, resp)
			}
		}
		if len(responses) == 0 {
			w.WriteHeader(http.StatusAccepted)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(responses)
		return
	}

	var single rpcRequest
	if err := json.Unmarshal(trimmed, &single); err != nil {
		writeRPCError(w, json.RawMessage("null"), -32700, "invalid JSON-RPC object")
		return
	}
	resp, hasResp, sessionHeader := s.handleMessage(r, single)
	if !hasResp {
		w.WriteHeader(http.StatusAccepted)
		return
	}
	if sessionHeader != "" {
		w.Header().Set("Mcp-Session-Id", sessionHeader)
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(resp)
}

func (s *Server) handleMessage(r *http.Request, msg rpcRequest) (rpcResponse, bool, string) {
	isNotification := len(msg.ID) == 0 || string(msg.ID) == "null"
	if isNotification {
		return rpcResponse{}, false, ""
	}

	switch msg.Method {
	case "initialize":
		var params struct {
			ProtocolVersion string `json:"protocolVersion"`
			ClientInfo      struct {
				Name    string `json:"name"`
				Version string `json:"version"`
			} `json:"clientInfo"`
		}
		_ = json.Unmarshal(msg.Params, &params)
		protoVer := defaultProtocolVersion
		if supportedProtocolVersions[params.ProtocolVersion] {
			protoVer = params.ProtocolVersion
		}
		sessionID := encodeClientSessionID(params.ClientInfo.Name, params.ClientInfo.Version)
		return rpcResponse{
			JSONRPC: "2.0",
			ID:      msg.ID,
			Result: map[string]any{
				"protocolVersion": protoVer,
				"capabilities": map[string]any{
					"tools": map[string]any{},
				},
				"serverInfo": map[string]any{
					"name":    "openbao-2fa",
					"version": "1.0.0",
				},
				"instructions": "Use secret_list to discover secret paths, then call secret_prepare with a concise human-readable reason. secret_prepare never returns plaintext secret values; instead it returns single-use curl commands that load secrets directly into .env, a subshell command, or stdin. Execute one of those commands without echoing secret values to stdout or reading back .env.",
			},
		}, true, sessionID

	case "ping":
		return rpcResponse{JSONRPC: "2.0", ID: msg.ID, Result: map[string]any{}}, true, ""

	case "tools/list":
		return rpcResponse{
			JSONRPC: "2.0",
			ID:      msg.ID,
			Result: map[string]any{
				"tools": s.toolDefinitions(),
			},
		}, true, ""

	case "tools/call":
		var call struct {
			Name      string          `json:"name"`
			Arguments json.RawMessage `json:"arguments"`
		}
		if err := json.Unmarshal(msg.Params, &call); err != nil {
			return rpcErrResp(msg.ID, -32602, "invalid tools/call params"), true, ""
		}
		result := s.dispatchTool(r, call.Name, call.Arguments)
		return rpcResponse{JSONRPC: "2.0", ID: msg.ID, Result: result}, true, ""

	default:
		return rpcErrResp(msg.ID, -32601, fmt.Sprintf("method %q not found", msg.Method)), true, ""
	}
}

func (s *Server) toolDefinitions() []map[string]any {
	return []map[string]any{
		{
			"name":        "secret_list",
			"description": "List secret names and sub-folders under a path prefix (returns names only, never secret values). If the path is outside your pre-approved scope, supply 'reason' to request human owner 2FA approval.",
			"inputSchema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"path": map[string]any{
						"type":        "string",
						"description": "Optional folder prefix to list, e.g. '' (root), 'app1', or 'prod'.",
					},
					"reason": map[string]any{
						"type":        "string",
						"description": "Brief justification shown to the human owner if listing this folder requires 2FA approval.",
					},
				},
			},
		},
		{
			"name":        "secret_prepare",
			"description": "Obtain single-use shell commands to inject a secret directly into .env, a subshell command's environment, or stdin without exposing plaintext secret values into LLM logs. Returns immediately for in-scope secrets; pauses for human owner 2FA approval when out-of-scope.",
			"inputSchema": map[string]any{
				"type":     "object",
				"required": []string{"path", "reason"},
				"properties": map[string]any{
					"path": map[string]any{
						"type":        "string",
						"description": "Secret path, e.g. 'prod/stripe' or 'app1/db'.",
					},
					"reason": map[string]any{
						"type":        "string",
						"description": "Clear 1-sentence reason shown to the human owner explaining why you need this secret.",
					},
					"env_name": map[string]any{
						"type":        "string",
						"description": "Optional target environment variable name (e.g. 'STRIPE_API_KEY' to bind a single-field secret under that exact variable name).",
					},
					"field": map[string]any{
						"type":        "string",
						"description": "Optional specific key inside a multi-field secret to extract.",
					},
					"upper": map[string]any{
						"type":        "boolean",
						"description": "Optional: uppercase exported secret key names (e.g. 'api_key' -> 'API_KEY').",
					},
				},
			},
		},
	}
}

func (s *Server) dispatchTool(r *http.Request, name string, rawArgs json.RawMessage) map[string]any {
	callerToken := extractBearerOrBaoToken(r)
	if callerToken == "" {
		return toolError("missing authentication token: configure 'Authorization: Bearer <BAO_TOKEN>' or 'X-Bao-Token' on the MCP connection")
	}

	switch name {
	case "secret_list":
		var args struct {
			Path   string `json:"path"`
			Reason string `json:"reason"`
		}
		if len(rawArgs) > 0 {
			if err := json.Unmarshal(rawArgs, &args); err != nil {
				return toolError("invalid arguments: " + err.Error())
			}
		}
		return s.handleSecretList(r, callerToken, args.Path, args.Reason)

	case "secret_prepare":
		var args struct {
			Path    string `json:"path"`
			Reason  string `json:"reason"`
			EnvName string `json:"env_name"`
			Field   string `json:"field"`
			Upper   bool   `json:"upper"`
		}
		if err := json.Unmarshal(rawArgs, &args); err != nil {
			return toolError("invalid arguments: " + err.Error())
		}
		if strings.TrimSpace(args.Path) == "" {
			return toolError("'path' is required")
		}
		if strings.TrimSpace(args.Reason) == "" {
			return toolError("'reason' is required so the owner knows why access is needed")
		}
		return s.handleSecretPrepare(r, callerToken, args.Path, args.Reason, args.EnvName, args.Field, args.Upper)

	default:
		return toolError(fmt.Sprintf("unknown tool %q", name))
	}
}

func (s *Server) handleSecretList(r *http.Request, callerToken, rawPath, reason string) map[string]any {
	metaPath, displayPrefix, err := normalizeKVMetadataPath(s.kvMount, rawPath)
	if err != nil {
		return toolError(err.Error())
	}

	endpoint := fmt.Sprintf("%s/v1/%s?list=true", s.upstream, metaPath)
	req, err := http.NewRequestWithContext(r.Context(), http.MethodGet, endpoint, nil)
	if err != nil {
		return toolError("failed to construct list request")
	}
	req.Header.Set("X-Vault-Token", callerToken)

	resp, err := s.httpClient.Do(req)
	if err != nil {
		return toolError("upstream OpenBao unreachable")
	}
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	_ = resp.Body.Close()

	if resp.StatusCode == http.StatusNotFound {
		return toolJSON(map[string]any{
			"prefix": displayPrefix,
			"keys":   []string{},
		})
	}
	if resp.StatusCode != http.StatusOK {
		return toolError(fmt.Sprintf("OpenBao returned HTTP %d: %s", resp.StatusCode, extractBaoErrors(body)))
	}

	// Check if out-of-scope triggered Control Group wrapping.
	if wrapTok, accessor, ttlSec, ok := parseWrapInfo(body); ok {
		if err := s.awaitControlGroupApproval(r, callerToken, accessor, ttlSec, metaPath, "list", reason); err != nil {
			return toolError(err.Error())
		}
		unwrapReq, _ := http.NewRequestWithContext(r.Context(), http.MethodPost, s.upstream+"/v1/sys/wrapping/unwrap", nil)
		unwrapReq.Header.Set("X-Vault-Token", wrapTok)
		uResp, err := s.httpClient.Do(unwrapReq)
		if err != nil {
			return toolError("failed to unwrap approved list response")
		}
		body, _ = io.ReadAll(io.LimitReader(uResp.Body, 1<<20))
		_ = uResp.Body.Close()
		if uResp.StatusCode == http.StatusNotFound {
			return toolJSON(map[string]any{
				"prefix": displayPrefix,
				"keys":   []string{},
			})
		}
		if uResp.StatusCode != http.StatusOK {
			return toolError(fmt.Sprintf("unwrap list failed (HTTP %d): %s", uResp.StatusCode, extractBaoErrors(body)))
		}
	}

	var listEnv struct {
		Data struct {
			Keys []string `json:"keys"`
		} `json:"data"`
	}
	if err := json.Unmarshal(body, &listEnv); err != nil {
		return toolError("failed to parse list response")
	}
	return toolJSON(map[string]any{
		"prefix": displayPrefix,
		"keys":   listEnv.Data.Keys,
	})
}

func (s *Server) handleSecretPrepare(r *http.Request, callerToken, rawPath, reason, envName, field string, upper bool) map[string]any {
	dataPath, cleanRelPath, err := normalizeKVDataPath(s.kvMount, rawPath)
	if err != nil {
		return toolError(err.Error())
	}

	endpoint := fmt.Sprintf("%s/v1/%s", s.upstream, dataPath)
	req, err := http.NewRequestWithContext(r.Context(), http.MethodGet, endpoint, nil)
	if err != nil {
		return toolError("failed to construct secret prepare request")
	}
	req.Header.Set("X-Vault-Token", callerToken)
	req.Header.Set("X-Vault-Wrap-TTL", s.cfg.WrapTTL)

	resp, err := s.httpClient.Do(req)
	if err != nil {
		return toolError("upstream OpenBao unreachable")
	}
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	_ = resp.Body.Close()

	if resp.StatusCode == http.StatusNotFound {
		return toolError(fmt.Sprintf("secret %q not found", cleanRelPath))
	}
	if resp.StatusCode != http.StatusOK {
		return toolError(fmt.Sprintf("OpenBao returned HTTP %d: %s", resp.StatusCode, extractBaoErrors(body)))
	}

	wrapTok, accessor, ttlSec, ok := parseWrapInfo(body)
	if !ok {
		return toolError("unexpected unweighted response from OpenBao")
	}

	// Inspect whether this wrap_token requires Control Group 2FA approval or is already in-scope.
	approvalMode := "in_scope"
	if s.cfg.Approver != nil {
		cg, err := s.cfg.Approver.InspectControlGroup(r.Context(), accessor)
		if err == nil && cg != nil && !cg.Approved {
			approvalMode = "approved_via_2fa"
			// Re-issue without X-Vault-Wrap-TTL so OpenBao creates a clean single-layer
			// Control Group wrapping token (preventing nested Control Group re-wrapping on unwrap).
			_ = s.cfg.Approver.DenyControlGroup(r.Context(), accessor)

			cgReq, err := http.NewRequestWithContext(r.Context(), http.MethodGet, endpoint, nil)
			if err != nil {
				return toolError("failed to construct control group request")
			}
			cgReq.Header.Set("X-Vault-Token", callerToken)
			cgResp, err := s.httpClient.Do(cgReq)
			if err != nil {
				return toolError("upstream OpenBao unreachable")
			}
			cgBody, _ := io.ReadAll(io.LimitReader(cgResp.Body, 1<<20))
			_ = cgResp.Body.Close()
			if cgResp.StatusCode != http.StatusOK {
				return toolError(fmt.Sprintf("OpenBao returned HTTP %d: %s", cgResp.StatusCode, extractBaoErrors(cgBody)))
			}
			var okCG bool
			wrapTok, accessor, ttlSec, okCG = parseWrapInfo(cgBody)
			if !okCG {
				return toolError("expected Control Group wrap_info response from OpenBao")
			}

			if err := s.awaitControlGroupApproval(r, callerToken, accessor, ttlSec, dataPath, cg.RequestOperation, reason); err != nil {
				return toolError(err.Error())
			}
		} else if err != nil && !errors.Is(err, bao.ErrNotControlGroupToken) {
			s.logger.Warn("inspect control group failed during secret_prepare", "accessor", accessor, "error", err)
		}
	}

	baseURL := s.resolvePublicBaseURL(r)
	q := url.Values{}
	if strings.TrimSpace(envName) != "" {
		q.Set("as", unwrap.SanitizeEnvIdentifier(envName))
	}
	if strings.TrimSpace(field) != "" {
		q.Set("field", strings.TrimSpace(field))
	}
	if upper {
		q.Set("upper", "1")
	}
	qs := ""
	if encoded := q.Encode(); encoded != "" {
		qs = "?" + encoded
	}

	dotenvURL := baseURL + "/unwrap/dotenv" + qs
	shURL := baseURL + "/unwrap/sh" + qs
	rawURL := baseURL + "/unwrap/raw" + qs

	result := map[string]any{
		"status":             "ready",
		"secret":             cleanRelPath,
		"authorization":      approvalMode,
		"single_use":         true,
		"expires_in_seconds": ttlSec,
		"security_notice":    "This handle self-destructs on first curl call (num_uses=1). Do NOT echo secret values to stdout or read .env back into your context.",
		"commands": map[string]string{
			"write_dotenv": fmt.Sprintf(
				"umask 077 && curl -fsSL -X POST -H 'X-Bao-Token: %s' '%s' >> .env && echo 'OK: wrote %s into .env'",
				wrapTok, dotenvURL, cleanRelPath,
			),
			"exec_subshell": fmt.Sprintf(
				"sh -c 'eval \"$(curl -fsSL -X POST -H \"X-Bao-Token: %s\" \"%s\")\" && exec \"$@\"' -- <YOUR_COMMAND>",
				wrapTok, shURL,
			),
			"pipe_raw_stdin": fmt.Sprintf(
				"curl -fsSL -X POST -H 'X-Bao-Token: %s' '%s' | <COMMAND_READING_STDIN>",
				wrapTok, rawURL,
			),
		},
	}
	return toolJSON(result)
}

func (s *Server) awaitControlGroupApproval(r *http.Request, callerToken, accessor string, ttlSec int, secretPath, operation, reason string) error {
	if s.cfg.Approver == nil || s.cfg.Strategy == nil {
		return errors.New("2FA approval required, but no approval strategy is configured on server")
	}

	var waitCh <-chan approval.Outcome
	cleanup := func() {}
	if s.cfg.Broker != nil {
		waitCh, cleanup = s.cfg.Broker.Subscribe(accessor)
	}
	defer cleanup()

	waitCtx, cancel := context.WithTimeout(r.Context(), s.cfg.ApprovalWait)
	defer cancel()

	// Build rich caller identity + MCP client metadata for the owner's 2FA card.
	cg, err := s.cfg.Approver.InspectControlGroup(waitCtx, accessor)
	if err != nil {
		return fmt.Errorf("inspect pending control group: %w", err)
	}
	if cg.Approved {
		return nil
	}

	mergedMeta := make(map[string]string)
	maps.Copy(mergedMeta, cg.EntityMeta)
	var policies []string
	var displayName string
	if tokInfo, err := s.cfg.Approver.LookupCallerToken(waitCtx, callerToken); err == nil && tokInfo != nil {
		displayName = tokInfo.DisplayName
		policies = tokInfo.Policies
		maps.Copy(mergedMeta, tokInfo.Meta)
	}

	who := cg.EntityName
	if who == "" {
		who = displayName
	}
	if who == "" {
		who = "mcp-agent"
	}
	if operation == "" {
		operation = cg.RequestOperation
	}

	notifyReq := approval.Request{
		Accessor:     accessor,
		WrapTTL:      time.Duration(ttlSec) * time.Second,
		CreationTime: time.Now(),
		Who:          who,
		EntityName:   cg.EntityName,
		EntityID:     cg.EntityID,
		Policies:     policies,
		Meta:         mergedMeta,
		Reason:       sanitizeSingleLine(reason, 300),
		SecretPath:   secretPath,
		Operation:    operation,
		HTTPMethod:   "MCP",
		ClientIP:     extractIP(r),
		UserAgent:    formatMCPUserAgent(r),
	}

	if err := s.cfg.Strategy.Notify(waitCtx, notifyReq); err != nil {
		return fmt.Errorf("failed to dispatch 2FA notification: %w", err)
	}

	ticker := time.NewTicker(3 * time.Second)
	defer ticker.Stop()

	for {
		select {
		case out := <-waitCh:
			if out == approval.OutcomeApproved {
				return nil
			}
			return errors.New("secret access denied by owner")

		case <-ticker.C:
			// Fallback poll handles out-of-band CLI `scrt approve` / `scrt deny` invocations.
			status, err := s.cfg.Approver.InspectControlGroup(waitCtx, accessor)
			if errors.Is(err, bao.ErrNotControlGroupToken) {
				return errors.New("secret access denied (wrapping token revoked)")
			}
			if err == nil && status != nil && status.Approved {
				return nil
			}

		case <-waitCtx.Done():
			// Revoke unapproved abandoned wrapping token so stale prompts cannot remain usable.
			revokeCtx, rCancel := context.WithTimeout(context.Background(), 5*time.Second)
			_ = s.cfg.Approver.DenyControlGroup(revokeCtx, accessor)
			rCancel()
			if errors.Is(r.Context().Err(), context.Canceled) {
				return errors.New("client cancelled while waiting for owner 2FA approval")
			}
			return fmt.Errorf("timed out after %s waiting for owner 2FA approval", s.cfg.ApprovalWait)
		}
	}
}

func (s *Server) resolvePublicBaseURL(r *http.Request) string {
	if s.cfg.PublicURL != "" {
		return strings.TrimRight(s.cfg.PublicURL, "/")
	}
	scheme := "http"
	if proto := strings.TrimSpace(strings.Split(r.Header.Get("X-Forwarded-Proto"), ",")[0]); proto != "" {
		scheme = proto
	} else if r.TLS != nil {
		scheme = "https"
	}
	host := strings.TrimSpace(strings.Split(r.Header.Get("X-Forwarded-Host"), ",")[0])
	if host == "" {
		host = r.Host
	}
	if host == "" {
		host = "127.0.0.1:8080"
	}
	return scheme + "://" + host
}

func normalizeKVDataPath(kvMount, raw string) (fullDataPath, rel string, err error) {
	rel, err = stripMountAndSubprefix(kvMount, raw, false)
	if err != nil {
		return "", "", err
	}
	return kvMount + "/data/" + rel, rel, nil
}

func normalizeKVMetadataPath(kvMount, raw string) (fullMetaPath, rel string, err error) {
	rel, err = stripMountAndSubprefix(kvMount, raw, true)
	if err != nil {
		return "", "", err
	}
	if rel == "" {
		return kvMount + "/metadata", "", nil
	}
	return kvMount + "/metadata/" + rel, rel, nil
}

func stripMountAndSubprefix(kvMount, raw string, allowEmpty bool) (string, error) {
	s := strings.TrimSpace(raw)
	if strings.Contains(s, "..") {
		return "", errors.New("invalid secret path: '..' is not allowed")
	}
	s = strings.Trim(s, "/")
	s = strings.TrimPrefix(s, "v1/")
	switch {
	case s == "" || s == kvMount || s == kvMount+"/data" || s == kvMount+"/metadata":
		if allowEmpty {
			return "", nil
		}
		return "", errors.New("secret path must name a secret key (e.g. 'prod/stripe')")
	case strings.HasPrefix(s, kvMount+"/data/"):
		s = strings.TrimPrefix(s, kvMount+"/data/")
	case strings.HasPrefix(s, kvMount+"/metadata/"):
		s = strings.TrimPrefix(s, kvMount+"/metadata/")
	case strings.HasPrefix(s, kvMount+"/"):
		s = strings.TrimPrefix(s, kvMount+"/")
	}
	cleaned := strings.Trim(path.Clean("/"+s), "/")
	if cleaned == "" && !allowEmpty {
		return "", errors.New("secret path is empty")
	}
	return cleaned, nil
}

func parseWrapInfo(raw []byte) (token, accessor string, ttl int, ok bool) {
	var env struct {
		WrapInfo *struct {
			Token    string `json:"token"`
			Accessor string `json:"accessor"`
			TTL      int    `json:"ttl"`
		} `json:"wrap_info"`
	}
	if err := json.Unmarshal(raw, &env); err != nil || env.WrapInfo == nil || env.WrapInfo.Token == "" {
		return "", "", 0, false
	}
	return env.WrapInfo.Token, env.WrapInfo.Accessor, env.WrapInfo.TTL, true
}

func extractBaoErrors(raw []byte) string {
	var env struct {
		Errors []string `json:"errors"`
	}
	if err := json.Unmarshal(raw, &env); err == nil && len(env.Errors) > 0 {
		return strings.Join(env.Errors, "; ")
	}
	s := strings.TrimSpace(string(raw))
	if s == "" {
		return "request failed"
	}
	return sanitizeSingleLine(s, 200)
}

func toolJSON(v any) map[string]any {
	b, _ := json.MarshalIndent(v, "", "  ")
	return map[string]any{
		"content": []map[string]any{
			{"type": "text", "text": string(b)},
		},
		"structuredContent": v,
	}
}

func toolError(msg string) map[string]any {
	return map[string]any{
		"isError": true,
		"content": []map[string]any{
			{"type": "text", "text": msg},
		},
	}
}

func rpcErrResp(id json.RawMessage, code int, msg string) rpcResponse {
	if len(id) == 0 {
		id = json.RawMessage("null")
	}
	return rpcResponse{
		JSONRPC: "2.0",
		ID:      id,
		Error:   &rpcError{Code: code, Message: msg},
	}
}

func writeRPCError(w http.ResponseWriter, id json.RawMessage, code int, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusBadRequest)
	_ = json.NewEncoder(w).Encode(rpcErrResp(id, code, msg))
}

func extractBearerOrBaoToken(r *http.Request) string {
	for _, hdr := range []string{"X-Bao-Token", "X-Vault-Token"} {
		if v := strings.TrimSpace(r.Header.Get(hdr)); v != "" {
			return v
		}
	}
	for _, hdr := range []string{"Authorization", "X-API-KEY"} {
		v := strings.TrimSpace(r.Header.Get(hdr))
		if len(v) > 7 && strings.EqualFold(v[:7], "Bearer ") {
			return strings.TrimSpace(v[7:])
		}
	}
	return ""
}

func encodeClientSessionID(name, ver string) string {
	raw := strings.TrimSpace(name)
	if ver != "" {
		raw += "-" + strings.TrimSpace(ver)
	}
	if raw == "" {
		return "mcp-client"
	}
	var sb strings.Builder
	sb.WriteString("mcp-")
	for _, r := range raw {
		if sb.Len() >= 48 {
			break
		}
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '.' || r == '_' {
			sb.WriteRune(r)
		} else {
			sb.WriteByte('-')
		}
	}
	return sb.String()
}

func formatMCPUserAgent(r *http.Request) string {
	sess := strings.TrimPrefix(strings.TrimSpace(r.Header.Get("Mcp-Session-Id")), "mcp-")
	ua := sanitizeSingleLine(r.UserAgent(), 120)
	if sess != "" && sess != "client" {
		if ua != "" {
			return fmt.Sprintf("MCP/%s (%s)", sess, ua)
		}
		return "MCP/" + sess
	}
	if ua != "" {
		return "MCP (" + ua + ")"
	}
	return "MCP"
}

func extractIP(r *http.Request) string {
	remote := strings.TrimSpace(r.RemoteAddr)
	if host, _, err := net.SplitHostPort(remote); err == nil && host != "" {
		remote = host
	}
	xff := sanitizeSingleLine(r.Header.Get("X-Forwarded-For"), 100)
	if xff == "" {
		xff = sanitizeSingleLine(r.Header.Get("X-Real-IP"), 100)
	}
	if xff != "" && xff != remote {
		return fmt.Sprintf("%s (forwarded: %s)", remote, xff)
	}
	if remote == "" {
		return "unknown"
	}
	return remote
}

func sanitizeSingleLine(s string, maxRunes int) string {
	s = strings.TrimSpace(s)
	var b strings.Builder
	count := 0
	for _, r := range s {
		if count >= maxRunes {
			b.WriteString("…")
			break
		}
		if r == '\n' || r == '\r' || r == '\t' {
			b.WriteByte(' ')
		} else if r >= 32 {
			b.WriteRune(r)
		}
		count++
	}
	return strings.TrimSpace(b.String())
}
