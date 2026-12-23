package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/viktorvsk/openbao-2fa/internal/approval"
	logstrategy "github.com/viktorvsk/openbao-2fa/internal/approval/log"
	"github.com/viktorvsk/openbao-2fa/internal/approval/telegram"
	"github.com/viktorvsk/openbao-2fa/internal/bao"
	"github.com/viktorvsk/openbao-2fa/internal/mcp"
	"github.com/viktorvsk/openbao-2fa/internal/mobileauth"
	"github.com/viktorvsk/openbao-2fa/internal/proxy"
	"github.com/viktorvsk/openbao-2fa/internal/unwrap"
)

func main() {
	loadDotEnv(".env")
	logger := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelInfo}))
	slog.SetDefault(logger)

	if len(os.Args) < 2 {
		printUsage()
		os.Exit(1)
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	var err error
	switch os.Args[1] {
	case "serve":
		err = runServe(ctx, logger, os.Args[2:])
	case "bootstrap":
		err = runBootstrap(ctx, os.Args[2:])
	case "key":
		err = runKey(ctx, os.Args[2:])
	case "approve":
		err = runDecision(ctx, true, os.Args[2:])
	case "deny":
		err = runDecision(ctx, false, os.Args[2:])
	case "telegram-whoami":
		err = runTelegramWhoAmI(ctx, os.Args[2:])
	case "backup":
		err = runBackup(ctx, os.Args[2:])
	case "-h", "--help", "help":
		printUsage()
		return
	default:
		fmt.Fprintf(os.Stderr, "unknown command %q\n\n", os.Args[1])
		printUsage()
		os.Exit(1)
	}

	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(1)
	}
}

func printUsage() {
	fmt.Fprint(os.Stderr, `scrt — thin stateless OpenBao wrapper with Telegram 2FA (via native Control Groups)

Usage:
  scrt serve            Start the HTTP reverse proxy and Telegram 2FA bot
  scrt bootstrap        Configure OpenBao Control Group policies & mint BAO_APPROVER_TOKEN
  scrt key create       Mint a Super Admin or Scoped API key (OpenBao token + Identity Entity)
  scrt approve <acc>    Approve a pending Control Group request from CLI
  scrt deny <acc>       Deny & revoke a pending Control Group request from CLI
  scrt backup <cmd>     Asymmetric encrypted backup & restore (keygen/export/restore/snapshot)
  scrt telegram-whoami  Print your TELEGRAM_CHAT_ID when you message your bot
`)
}

// registeredProviders lists all pluggable 2FA approval strategies.
// Adding a future strategy (Slack, Discord, Webhook, Email, etc.) only requires
// implementing approval.Provider + approval.Strategy and adding it here.
func registeredProviders() []approval.Provider {
	return []approval.Provider{
		telegram.NewProvider(),
	}
}

func runServe(ctx context.Context, logger *slog.Logger, args []string) error {
	fs := flag.NewFlagSet("serve", flag.ContinueOnError)
	listenAddr := fs.String("listen", envOrDefault("SCRT_LISTEN_ADDR", ":8080"), "HTTP listen address")
	baoAddr := fs.String("bao-addr", envOrDefault("BAO_ADDR", "http://127.0.0.1:8200"), "Upstream OpenBao server URL")
	publicURL := fs.String("public-url", os.Getenv("SCRT_PUBLIC_URL"), "Optional public base URL for MCP unwrap commands (auto-detected from request headers when empty)")
	approverToken := fs.String("approver-token", os.Getenv("BAO_APPROVER_TOKEN"), "Owner approver token from 'scrt bootstrap'")
	bootstrapAdminToken := fs.String("bootstrap-admin-token", firstNonEmpty(os.Getenv("BAO_BOOTSTRAP_ADMIN_TOKEN"), os.Getenv("BAO_DEV_ROOT_TOKEN_ID")), "Optional admin/root token to auto-bootstrap OpenBao on startup when BAO_APPROVER_TOKEN is unset")
	bootstrapKVMount := fs.String("bootstrap-kv-mount", envOrDefault("BAO_KV_MOUNT", "secret"), "KV v2 mount path when auto-bootstrapping")
	bootstrapWrapTTL := fs.String("bootstrap-wrap-ttl", envOrDefault("BAO_CG_WRAP_TTL", "10m"), "Control Group wrap TTL when auto-bootstrapping")
	mobileTokenTTL := fs.String("mobile-token-ttl", envOrDefault("SCRT_MOBILE_TOKEN_TTL", bao.DefaultKVAdminTTL), "TTL for Telegram-approved mobile KV-admin tokens (default 720h / 30 days)")
	requireReason := fs.Bool("require-reason", envBool("SCRT_REQUIRE_REASON"), "Reject out-of-scope requests missing X-Reason header")

	providers := registeredProviders()
	for _, p := range providers {
		p.BindFlags(fs)
	}
	if err := fs.Parse(args); err != nil {
		return err
	}

	resolvedApproverToken := strings.TrimSpace(*approverToken)
	if resolvedApproverToken == "" && strings.TrimSpace(*bootstrapAdminToken) != "" {
		logger.Info("checking upstream OpenBao health for auto-bootstrap", "bao_addr", *baoAddr)
		if err := waitForOpenBaoHealth(ctx, *baoAddr, 10*time.Second); err != nil {
			logger.Warn("upstream OpenBao is not unsealed/ready for auto-bootstrap; continuing in setup/proxy-only mode", "error", err)
		} else {
			res, err := bao.Bootstrap(ctx, *baoAddr, strings.TrimSpace(*bootstrapAdminToken), bao.BootstrapOptions{
				KVMount:          *bootstrapKVMount,
				WrapTTL:          *bootstrapWrapTTL,
				ApproverTokenTTL: "768h",
			})
			if err != nil {
				logger.Warn("auto-bootstrap failed; continuing in setup/proxy-only mode", "error", err)
			} else {
				resolvedApproverToken = res.ApproverToken
				logger.Info("auto-bootstrapped OpenBao Control Groups",
					"owner_entity_id", res.OwnerEntityID,
					"owners_group_id", res.OwnersGroupID,
					"fallback_policy", res.FallbackPolicy,
				)
			}
		}
	}
	var approver *bao.ApproverClient
	if resolvedApproverToken == "" {
		logger.Warn("BAO_APPROVER_TOKEN is unset; running in setup/proxy-only mode (2FA approvals and Telegram login disabled until BAO_APPROVER_TOKEN is configured)")
	} else {
		var err error
		approver, err = bao.NewApproverClient(*baoAddr, resolvedApproverToken)
		if err != nil {
			return err
		}
	}

	activeStrategies := []approval.Strategy{
		logstrategy.New(logger),
	}
	var enabledRemote []string
	var tgStrategy *telegram.Strategy
	for _, p := range providers {
		st, enabled, err := p.Build(logger)
		if err != nil {
			return fmt.Errorf("configure %s strategy: %w", p.Name(), err)
		}
		if enabled {
			activeStrategies = append(activeStrategies, st)
			enabledRemote = append(enabledRemote, st.Name())
			if tg, ok := st.(*telegram.Strategy); ok {
				tgStrategy = tg
			}
		}
	}
	if len(enabledRemote) == 0 {
		logger.Warn("no remote 2FA strategy configured; running in local log-only mode (use 'scrt approve <accessor>' / 'scrt deny <accessor>')")
	} else {
		logger.Info("enabled approval strategies", "strategies", strings.Join(enabledRemote, ","))
	}

	composite := approval.NewMulti(logger, activeStrategies...)
	broker := approval.NewBroker()

	var loginNotifier mobileauth.Notifier
	var loginMinter mobileauth.TokenMinter
	if approver != nil {
		loginMinter = baoMinterAdapter{client: approver}
	}
	if tgStrategy != nil && approver != nil {
		loginNotifier = tgStrategy
	}
	mobileAuthMgr := mobileauth.New(mobileauth.Config{
		Minter:    loginMinter,
		Notifier:  loginNotifier,
		PublicURL: *publicURL,
		TokenTTL:  *mobileTokenTTL,
		Logger:    logger,
	})
	if tgStrategy != nil && approver != nil {
		tgStrategy.SetLoginHandler(telegram.LoginHandler{
			Approve:          mobileAuthMgr.Approve,
			Deny:             mobileAuthMgr.Deny,
			IssueDirectLogin: mobileAuthMgr.IssueDirectLogin,
			TokenTTL:         mobileAuthMgr.TokenTTL(),
		})
	}

	proxyHandler, err := proxy.New(proxy.Config{
		UpstreamAddr:  *baoAddr,
		Approver:      approver,
		Strategy:      composite,
		Logger:        logger,
		RequireReason: *requireReason,
	})
	if err != nil {
		return err
	}

	mcpHandler := mcp.NewServer(mcp.Config{
		UpstreamAddr: *baoAddr,
		PublicURL:    *publicURL,
		KVMount:      *bootstrapKVMount,
		Approver:     approver,
		Strategy:     composite,
		Broker:       broker,
		Logger:       logger,
	})
	unwrapHandler := unwrap.NewHandler(*baoAddr)

	mux := http.NewServeMux()
	mobileAuthMgr.RegisterRoutes(mux)
	mux.Handle("/mcp", mcpHandler)
	mux.Handle("/mcp/", mcpHandler)
	mux.Handle("/unwrap/", unwrapHandler)
	mux.Handle("/", proxyHandler)

	if approver != nil {
		go runApproverRenewer(ctx, approver, logger)

		go func() {
			_ = composite.Run(ctx, broker.WrapHandler(approval.DecisionHandler{
				Approve: approver.AuthorizeControlGroup,
				Deny:    approver.DenyControlGroup,
			}))
		}()
	}

	srv := &http.Server{
		Addr:              *listenAddr,
		Handler:           mux,
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       120 * time.Second,
	}

	errCh := make(chan error, 1)
	go func() {
		logger.Info("scrt proxy listening", "listen", *listenAddr, "upstream_openbao", *baoAddr)
		if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- err
		}
		close(errCh)
	}()

	select {
	case <-ctx.Done():
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		return srv.Shutdown(shutdownCtx)
	case err := <-errCh:
		return err
	}
}

func runBootstrap(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("bootstrap", flag.ContinueOnError)
	baoAddr := fs.String("bao-addr", envOrDefault("BAO_ADDR", "http://127.0.0.1:8200"), "OpenBao server URL")
	adminToken := fs.String("admin-token", firstNonEmpty(os.Getenv("BAO_ADMIN_TOKEN"), os.Getenv("BAO_TOKEN")), "OpenBao root/admin token")
	kvMount := fs.String("kv-mount", "secret", "KV v2 mount path protected by Control Group fallback")
	wrapTTL := fs.String("wrap-ttl", "10m", "TTL for pending Control Group approval requests")
	approverTTL := fs.String("approver-period", "768h", "Renewal period for minted BAO_APPROVER_TOKEN")
	if err := fs.Parse(args); err != nil {
		return err
	}

	res, err := bao.Bootstrap(ctx, *baoAddr, *adminToken, bao.BootstrapOptions{
		KVMount:          *kvMount,
		WrapTTL:          *wrapTTL,
		ApproverTokenTTL: *approverTTL,
	})
	if err != nil {
		return err
	}

	fmt.Printf("✅ OpenBao Control Groups bootstrapped successfully!\n")
	fmt.Printf("   Owner Entity ID : %s (%s)\n", res.OwnerEntityID, bao.OwnerEntityName)
	fmt.Printf("   Owners Group ID : %s (%s)\n", res.OwnersGroupID, bao.OwnersGroupName)
	fmt.Printf("   Fallback Policy : %s\n\n", res.FallbackPolicy)
	fmt.Printf("# Export this least-privilege token for 'scrt serve' (it cannot read secrets itself):\n")
	fmt.Printf("export BAO_APPROVER_TOKEN=%s\n", res.ApproverToken)
	return nil
}

type multiFlag []string

func (m *multiFlag) String() string { return strings.Join(*m, ",") }
func (m *multiFlag) Set(v string) error {
	*m = append(*m, v)
	return nil
}

func runKey(ctx context.Context, args []string) error {
	if len(args) == 0 || args[0] != "create" {
		return errors.New("usage: scrt key create --name <caller-name> [--super-admin | --allow <path>...]")
	}

	fs := flag.NewFlagSet("key create", flag.ContinueOnError)
	baoAddr := fs.String("bao-addr", envOrDefault("BAO_ADDR", "http://127.0.0.1:8200"), "OpenBao server URL")
	adminToken := fs.String("admin-token", firstNonEmpty(os.Getenv("BAO_ADMIN_TOKEN"), os.Getenv("BAO_TOKEN")), "OpenBao root/admin token")
	name := fs.String("name", "", "Caller name shown in Telegram (e.g. 'billing-service')")
	superAdmin := fs.Bool("super-admin", false, "Grant full unrestricted Super Admin access")
	kvAdmin := fs.Bool("kv-admin", false, "Grant KV v2 admin access only (default 720h / 30d non-renewable TTL)")
	capsRaw := fs.String("capabilities", "read,list", "Comma-separated capabilities on --allow paths")
	ttl := fs.String("ttl", "", "Optional token TTL (e.g. '720h')")

	var allowed multiFlag
	var metaPairs multiFlag
	fs.Var(&allowed, "allow", "Direct-access OpenBao path (repeatable, e.g. 'secret/data/app1/*')")
	fs.Var(&metaPairs, "meta", "Custom caller metadata key=value shown in Telegram (repeatable)")

	if err := fs.Parse(args[1:]); err != nil {
		return err
	}

	for _, p := range allowed {
		clean := strings.TrimPrefix(p, "/")
		if strings.HasPrefix(clean, "secret/") && !strings.HasPrefix(clean, "secret/data/") && !strings.HasPrefix(clean, "secret/metadata/") {
			fmt.Fprintf(os.Stderr, "hint: %q looks like a KV v1 path; for KV v2 mounts remember '/data/', e.g. %q\n",
				p, "secret/data/"+strings.TrimPrefix(clean, "secret/"))
		}
	}

	meta := make(map[string]string, len(metaPairs))
	for _, pair := range metaPairs {
		k, v, ok := strings.Cut(pair, "=")
		if !ok || strings.TrimSpace(k) == "" {
			return fmt.Errorf("invalid --meta %q (expected key=value)", pair)
		}
		meta[strings.TrimSpace(k)] = strings.TrimSpace(v)
	}

	var caps []string
	for _, c := range strings.Split(*capsRaw, ",") {
		if trimmed := strings.TrimSpace(c); trimmed != "" {
			caps = append(caps, trimmed)
		}
	}

	res, err := bao.CreateAPIKey(ctx, *baoAddr, *adminToken, bao.KeyCreateOptions{
		Name:         *name,
		SuperAdmin:   *superAdmin,
		KVAdmin:      *kvAdmin,
		AllowedPaths: allowed,
		Capabilities: caps,
		TTL:          *ttl,
		Meta:         meta,
	})
	if err != nil {
		return err
	}

	mode := "Scoped + Telegram 2FA fallback"
	switch {
	case *superAdmin:
		mode = "Super Admin (unrestricted)"
	case *kvAdmin:
		mode = "KV Admin (secrets only, non-renewable)"
	}
	fmt.Printf("✅ Created OpenBao API key (%s)\n", mode)
	fmt.Printf("   Entity ID : %s\n", res.EntityID)
	fmt.Printf("   Policies  : %s\n", strings.Join(res.Policies, ", "))
	fmt.Printf("   Accessor  : %s\n", res.Accessor)
	fmt.Printf("   Token     : %s\n", res.Token)
	return nil
}

func runDecision(ctx context.Context, approve bool, args []string) error {
	fs := flag.NewFlagSet("decision", flag.ContinueOnError)
	baoAddr := fs.String("bao-addr", envOrDefault("BAO_ADDR", "http://127.0.0.1:8200"), "OpenBao server URL")
	approverToken := fs.String("approver-token", os.Getenv("BAO_APPROVER_TOKEN"), "Owner approver token")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 1 {
		verb := "approve"
		if !approve {
			verb = "deny"
		}
		return fmt.Errorf("usage: scrt %s <wrapping-accessor>", verb)
	}
	accessor := strings.TrimSpace(fs.Arg(0))

	client, err := bao.NewApproverClient(*baoAddr, *approverToken)
	if err != nil {
		return err
	}

	if approve {
		ok, err := client.AuthorizeControlGroup(ctx, accessor)
		if err != nil {
			return err
		}
		fmt.Printf("✅ Authorized accessor %s (approved=%v)\n", accessor, ok)
		return nil
	}
	if err := client.DenyControlGroup(ctx, accessor); err != nil {
		return err
	}
	fmt.Printf("❌ Denied & revoked accessor %s\n", accessor)
	return nil
}

func runTelegramWhoAmI(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("telegram-whoami", flag.ContinueOnError)
	tgToken := fs.String("telegram-token", os.Getenv("TELEGRAM_BOT_TOKEN"), "Telegram Bot API token")
	saveEnv := fs.Bool("save-env", true, "Save TELEGRAM_CHAT_ID and TELEGRAM_ALLOWED_USER_IDS into .env if .env exists")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if strings.TrimSpace(*tgToken) == "" {
		return errors.New("TELEGRAM_BOT_TOKEN (--telegram-token or .env) is required")
	}
	me, err := telegram.VerifyBot(ctx, *tgToken, "")
	if err != nil {
		return fmt.Errorf("verify bot token via getMe: %w", err)
	}
	fmt.Fprintf(os.Stderr, "✅ Verified Telegram bot @%s (%s)\n", me.Username, me.Name)
	fmt.Fprintf(os.Stderr, "👉 Send any message (e.g. 'hi') to @%s in Telegram now (Ctrl+C to cancel)...\n", me.Username)

	chatID, userID, username, err := telegram.DiscoverChat(ctx, *tgToken, "")
	if err != nil {
		return err
	}
	fmt.Printf("\n✅ Linked Telegram user @%s!\n", username)
	fmt.Printf("export TELEGRAM_CHAT_ID=%d\n", chatID)
	fmt.Printf("export TELEGRAM_ALLOWED_USER_IDS=%d\n", userID)

	if *saveEnv {
		if _, statErr := os.Stat(".env"); statErr == nil {
			if err := upsertDotEnv(".env", map[string]string{
				"TELEGRAM_CHAT_ID":          strconv.FormatInt(chatID, 10),
				"TELEGRAM_ALLOWED_USER_IDS": strconv.FormatInt(userID, 10),
			}); err == nil {
				fmt.Println("✅ Saved TELEGRAM_CHAT_ID and TELEGRAM_ALLOWED_USER_IDS to .env")
			}
		}
	}
	return nil
}

func loadDotEnv(path string) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return
	}
	for _, line := range strings.Split(string(raw), "\n") {
		s := strings.TrimSpace(line)
		if s == "" || strings.HasPrefix(s, "#") {
			continue
		}
		s = strings.TrimPrefix(s, "export ")
		k, v, ok := strings.Cut(s, "=")
		if !ok {
			continue
		}
		k = strings.TrimSpace(k)
		v = strings.Trim(strings.TrimSpace(v), `"'`)
		if k != "" && os.Getenv(k) == "" {
			_ = os.Setenv(k, v)
		}
	}
}

func upsertDotEnv(path string, updates map[string]string) error {
	raw, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	lines := strings.Split(strings.TrimRight(string(raw), "\n"), "\n")
	seen := make(map[string]bool, len(updates))
	for i, line := range lines {
		trimmed := strings.TrimPrefix(strings.TrimSpace(line), "export ")
		k, _, ok := strings.Cut(trimmed, "=")
		k = strings.TrimSpace(k)
		if ok && updates[k] != "" {
			lines[i] = fmt.Sprintf("%s=%s", k, updates[k])
			seen[k] = true
		}
	}
	for k, v := range updates {
		if !seen[k] {
			lines = append(lines, fmt.Sprintf("%s=%s", k, v))
		}
	}
	if err := os.WriteFile(path, []byte(strings.Join(lines, "\n")+"\n"), 0o600); err != nil {
		return err
	}
	return os.Chmod(path, 0o600)
}

func waitForOpenBaoHealth(ctx context.Context, baoAddr string, timeout time.Duration) error {
	healthURL := strings.TrimRight(baoAddr, "/") + "/v1/sys/health"
	client := &http.Client{Timeout: 3 * time.Second}
	deadline := time.Now().Add(timeout)

	for {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, healthURL, nil)
		if err != nil {
			return err
		}
		if resp, err := client.Do(req); err == nil {
			_ = resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				return nil
			}
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("OpenBao at %s did not report healthy within %s", healthURL, timeout)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(500 * time.Millisecond):
		}
	}
}

func envOrDefault(key, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return fallback
}

func envBool(key string) bool {
	v := strings.TrimSpace(strings.ToLower(os.Getenv(key)))
	return v == "1" || v == "true" || v == "yes"
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return v
		}
	}
	return ""
}

type baoMinterAdapter struct {
	client *bao.ApproverClient
}

func (a baoMinterAdapter) IsSealed(ctx context.Context) (bool, error) {
	return a.client.IsSealed(ctx)
}

func (a baoMinterAdapter) CreateKVAdminWrappedToken(ctx context.Context, deviceName, tokenTTL, wrapTTL string) (*mobileauth.WrappedToken, error) {
	w, err := a.client.CreateKVAdminWrappedToken(ctx, deviceName, tokenTTL, wrapTTL)
	if err != nil {
		return nil, err
	}
	return &mobileauth.WrappedToken{
		Token:    w.Token,
		Accessor: w.Accessor,
		TTL:      w.TTL,
	}, nil
}

// runApproverRenewer periodically renews the periodic BAO_APPROVER_TOKEN so long-running
// deployments never silently lose Telegram approval / login minting access after 32 days.
func runApproverRenewer(ctx context.Context, approver *bao.ApproverClient, logger *slog.Logger) {
	if approver == nil {
		return
	}
	nextWait := 1 * time.Minute
	for {
		timer := time.NewTimer(nextWait)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
		}

		renewCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
		lease, err := approver.RenewSelf(renewCtx)
		cancel()
		if err != nil {
			// OpenBao may be sealed or temporarily restarting; retry soon without crashing.
			logger.Warn("approver token renew-self failed (will retry)", "error", err)
			nextWait = 5 * time.Minute
			continue
		}
		logger.Info("renewed BAO_APPROVER_TOKEN", "lease_duration", lease.String())
		nextWait = 12 * time.Hour
	}
}
