// Command toolgate is a Zero-Trust MCP Security Firewall & Human-in-the-Loop Gateway.
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/muhammaddani/toolgate/internal/api"
	"github.com/muhammaddani/toolgate/internal/audit"
	"github.com/muhammaddani/toolgate/internal/hitl"
	"github.com/muhammaddani/toolgate/internal/mcp"
	"github.com/muhammaddani/toolgate/internal/pinning"
	"github.com/muhammaddani/toolgate/internal/policy"
)

const version = mcp.Version

const starterPolicy = `version: 1
mode: enforce
fail_closed: true
default_action: deny

pinning:
  enabled: true
  lockfile: ./toolgate.lock.json
  on_mismatch: block
  block_poisoned_descriptions: true

dlp:
  enabled: true
  check_entropy: true
  entropy_threshold: 4.5
  on_request_secret: block
  on_response_secret: redact

injection_guard:
  enabled: true
  on_response_injection: quarantine

rate_limits:
  default:
    requests_per_minute: 30

hitl:
  default_ttl_seconds: 60

rules:
  - id: block-credential-files
    tool: "fs_*"
    match_args:
      path: '(?i)(\.env|id_rsa|secrets?|/etc/passwd)'
    action: deny
    risk: critical
    reason: "Access to credential files is forbidden."

  - id: approve-sql-mutations
    tool: "db_query"
    match_args:
      sql: '(?i)^\s*(DELETE|UPDATE|INSERT|DROP|ALTER)\b'
    action: require_approval
    approval_ttl_seconds: 90
    risk: high
    reason: "Database mutations require human approval."

  - id: allow-sql-select
    tool: "db_query"
    match_args:
      sql: '(?i)^\s*SELECT\b[^;]*;?\s*$'
    action: allow
    risk: low
    reason: "Read-only SELECT queries are permitted."
`

func main() {
	if len(os.Args) < 2 {
		printUsage()
		os.Exit(2)
	}

	switch os.Args[1] {
	case "version", "--version", "-v":
		fmt.Printf("toolgate %s\n", version)
	case "init":
		os.Exit(cmdInit(os.Args[2:]))
	case "pin":
		os.Exit(cmdPin(os.Args[2:]))
	case "proxy":
		os.Exit(cmdProxy(os.Args[2:]))
	case "serve":
		os.Exit(cmdServe(os.Args[2:]))
	case "policy":
		os.Exit(cmdPolicy(os.Args[2:]))
	case "audit":
		os.Exit(cmdAudit(os.Args[2:]))
	case "mcp":
		os.Exit(cmdMCP(os.Args[2:]))
	case "help", "-h", "--help":
		printUsage()
	default:
		fmt.Fprintf(os.Stderr, "unknown command %q\n\n", os.Args[1])
		printUsage()
		os.Exit(2)
	}
}

func printUsage() {
	fmt.Println(`toolgate — Zero-Trust MCP Security Firewall & HITL Gateway

Usage:
  toolgate version
  toolgate init [-o toolgate.yaml] [-f]
  toolgate pin [--policy toolgate.yaml] [--lock toolgate.lock.json] [-- <upstream-cmd> [args...]]
  toolgate proxy [--policy toolgate.yaml] [--audit toolgate-audit.db] [--dashboard 127.0.0.1:8787] [--api-token TOKEN] [-- <upstream-cmd> [args...]]
  toolgate serve [--policy toolgate.yaml] [--audit toolgate-audit.db] [--listen 127.0.0.1:8787] [--api-token TOKEN] [--mcp-token TOKEN] [-- <upstream-cmd> [args...]]
  toolgate policy test --policy toolgate.yaml --tool <name> [--args '{"k":"v"}']
  toolgate audit verify [--audit toolgate-audit.db] [--checkpoint saved.json]
  toolgate mcp [--policy toolgate.yaml] [--audit toolgate-audit.db]`)
}

func cmdInit(args []string) int {
	fs := flag.NewFlagSet("init", flag.ContinueOnError)
	outPath := fs.String("o", "toolgate.yaml", "Output path for starter policy file")
	force := fs.Bool("f", false, "Overwrite existing file")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if _, err := os.Stat(*outPath); err == nil && !*force {
		fmt.Fprintf(os.Stderr, "file already exists: %s (use -f to overwrite)\n", *outPath)
		return 2
	}
	if err := os.WriteFile(*outPath, []byte(starterPolicy), 0o600); err != nil {
		fmt.Fprintf(os.Stderr, "failed to write %s: %v\n", *outPath, err)
		return 1
	}
	fmt.Printf("Created starter policy: %s\n", *outPath)
	return 0
}

func cmdPin(args []string) int {
	fs := flag.NewFlagSet("pin", flag.ContinueOnError)
	policyPath := fs.String("policy", "", "Optional toolgate.yaml with multi-server 'servers:' section")
	lockPath := fs.String("lock", "toolgate.lock.json", "Lockfile output path")
	allowPoisoned := fs.Bool("allow-poisoned", false, "Allow pinning even if poisoning heuristics trigger")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	cmdArgs := fs.Args()

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	var upstream mcp.Upstream
	var err error
	if len(cmdArgs) > 0 {
		upstream, err = mcp.NewStdioUpstream(ctx, cmdArgs[0], cmdArgs[1:]...)
	} else if *policyPath != "" {
		engine, loadErr := policy.LoadFile(*policyPath)
		if loadErr != nil {
			fmt.Fprintf(os.Stderr, "failed to load policy: %v\n", loadErr)
			return 1
		}
		if len(engine.Config().Servers) == 0 {
			fmt.Fprintln(os.Stderr, "no servers configured in policy and no upstream command provided")
			return 2
		}
		upstream, err = mcp.NewMultiUpstreamFromConfig(ctx, engine.Config().Servers)
	} else {
		fmt.Fprintln(os.Stderr, "provide either --policy <toolgate.yaml> (with servers) or -- <cmd> [args...]")
		return 2
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "failed to start upstream: %v\n", err)
		return 1
	}
	defer upstream.Close()

	tools, err := mcp.FetchTools(ctx, upstream)
	if err != nil {
		fmt.Fprintf(os.Stderr, "failed to inspect upstream tools: %v\n", err)
		return 1
	}

	if !*allowPoisoned {
		issues := pinning.Verify(nil, tools, true)
		if len(issues) > 0 {
			fmt.Fprintln(os.Stderr, "Refusing to pin: potential tool poisoning detected!")
			for _, issue := range issues {
				fmt.Fprintf(os.Stderr, "  - [%s] %s\n", issue.ToolName, issue.Detail)
			}
			return 1
		}
	}

	lf, err := pinning.BuildLockfile(tools)
	if err != nil {
		fmt.Fprintf(os.Stderr, "failed to build lockfile: %v\n", err)
		return 1
	}
	if err := pinning.SaveLockfile(*lockPath, lf); err != nil {
		fmt.Fprintf(os.Stderr, "failed to save lockfile: %v\n", err)
		return 1
	}
	fmt.Printf("Pinned %d MCP tool(s) to %s\n", len(lf.Tools), *lockPath)
	return 0
}

func cmdProxy(args []string) int {
	fs := flag.NewFlagSet("proxy", flag.ContinueOnError)
	policyPath := fs.String("policy", "toolgate.yaml", "Path to toolgate.yaml policy")
	auditPath := fs.String("audit", "toolgate-audit.db", "Path to SQLite audit database")
	dashboardAddr := fs.String("dashboard", "127.0.0.1:8787", "Address for embedded HITL dashboard (empty to disable)")
	apiToken := fs.String("api-token", os.Getenv("TOOLGATE_API_TOKEN"), "Optional Bearer token to protect dashboard API")
	agentID := fs.String("agent", "local-agent", "Default agent identifier")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	cmdArgs := fs.Args()

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	*apiToken = strings.TrimSpace(*apiToken)
	if *dashboardAddr != "" {
		if err := checkExposure(*dashboardAddr, *apiToken); err != nil {
			fmt.Fprintf(os.Stderr, "toolgate startup failed (fail-closed): %v\n", err)
			return 1
		}
	}

	fw, srv, cleanup, err := buildRuntime(ctx, *policyPath, *auditPath, *apiToken, cmdArgs)
	if err != nil {
		fmt.Fprintf(os.Stderr, "toolgate startup failed (fail-closed): %v\n", err)
		return 1
	}
	defer cleanup()

	if *dashboardAddr != "" {
		httpSrv := &http.Server{Addr: *dashboardAddr, Handler: api.Protect(srv, *apiToken == ""), ReadHeaderTimeout: 10 * time.Second, IdleTimeout: 2 * time.Minute}
		go func() {
			fmt.Fprintf(os.Stderr, "toolgate HITL dashboard listening at http://%s\n", *dashboardAddr)
			if err := httpSrv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
				fmt.Fprintf(os.Stderr, "dashboard server error: %v\n", err)
			}
		}()
		defer httpSrv.Close()
	}

	if err := fw.ServeStdio(ctx, os.Stdin, os.Stdout, *agentID); err != nil && err != context.Canceled {
		fmt.Fprintf(os.Stderr, "stdio proxy error: %v\n", err)
		return 1
	}
	return 0
}

func cmdServe(args []string) int {
	fs := flag.NewFlagSet("serve", flag.ContinueOnError)
	policyPath := fs.String("policy", "toolgate.yaml", "Path to toolgate.yaml policy")
	auditPath := fs.String("audit", "toolgate-audit.db", "Path to SQLite audit database")
	listenAddr := fs.String("listen", "127.0.0.1:8787", "Address for Streamable HTTP MCP (/mcp) + Dashboard (/)")
	apiToken := fs.String("api-token", os.Getenv("TOOLGATE_API_TOKEN"), "Optional Bearer token to protect dashboard API")
	mcpToken := fs.String("mcp-token", os.Getenv("TOOLGATE_MCP_TOKEN"), "Bearer token agents must send to /mcp (must differ from --api-token)")
	agentID := fs.String("agent", "http-agent", "Default agent identifier")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	cmdArgs := fs.Args()

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	*apiToken, *mcpToken = strings.TrimSpace(*apiToken), strings.TrimSpace(*mcpToken)
	if err := checkServeAuth(*listenAddr, *apiToken, *mcpToken); err != nil {
		fmt.Fprintf(os.Stderr, "toolgate startup failed (fail-closed): %v\n", err)
		return 1
	}

	fw, apiSrv, cleanup, err := buildRuntime(ctx, *policyPath, *auditPath, *apiToken, cmdArgs)
	if err != nil {
		fmt.Fprintf(os.Stderr, "toolgate startup failed (fail-closed): %v\n", err)
		return 1
	}
	defer cleanup()

	mux := http.NewServeMux()
	mux.Handle("/mcp", api.RequireBearer(*mcpToken, fw.HTTPHandler(*agentID)))
	mux.Handle("/", apiSrv)

	httpSrv := &http.Server{Addr: *listenAddr, Handler: api.Protect(mux, *apiToken == "" || *mcpToken == ""), ReadHeaderTimeout: 10 * time.Second, IdleTimeout: 2 * time.Minute}
	go func() {
		<-ctx.Done()
		_ = httpSrv.Close()
	}()

	fmt.Fprintf(os.Stderr, "toolgate HTTP MCP proxy (/mcp) & HITL dashboard (/) listening at http://%s\n", *listenAddr)
	if err := httpSrv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
		fmt.Fprintf(os.Stderr, "server error: %v\n", err)
		return 1
	}
	return 0
}

// checkExposure refuses to serve the approval dashboard beyond loopback without a token.
func checkExposure(addr, apiToken string) error {
	if apiToken != "" {
		return nil
	}
	if !api.IsLoopbackHost(addr) {
		return fmt.Errorf("%s is reachable from the network: set --api-token or TOOLGATE_API_TOKEN", addr)
	}
	fmt.Fprintln(os.Stderr, "warning: no --api-token set; any local process, including the agent, can approve its own calls")
	return nil
}

// checkServeAuth additionally covers /mcp. The two tokens must differ, otherwise an agent
// could use its own credential to approve its own calls.
func checkServeAuth(addr, apiToken, mcpToken string) error {
	if err := checkExposure(addr, apiToken); err != nil {
		return err
	}
	if mcpToken == "" && !api.IsLoopbackHost(addr) {
		return fmt.Errorf("%s is reachable from the network: set --mcp-token or TOOLGATE_MCP_TOKEN", addr)
	}
	if mcpToken != "" && mcpToken == apiToken {
		return fmt.Errorf("--mcp-token and --api-token must be different")
	}
	return nil
}

func cmdPolicy(args []string) int {
	if len(args) == 0 || args[0] != "test" {
		fmt.Fprintln(os.Stderr, "usage: toolgate policy test --policy toolgate.yaml --tool <name> [--args '{}']")
		return 2
	}
	fs := flag.NewFlagSet("policy test", flag.ContinueOnError)
	policyPath := fs.String("policy", "toolgate.yaml", "Path to toolgate.yaml")
	toolName := fs.String("tool", "", "Tool name to evaluate")
	argsJSON := fs.String("args", "{}", "JSON object of tool arguments")
	if err := fs.Parse(args[1:]); err != nil || *toolName == "" {
		fmt.Fprintln(os.Stderr, "missing required --tool flag")
		return 2
	}

	engine, err := policy.LoadFile(*policyPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "policy error: %v\n", err)
		return 2
	}
	var parsedArgs map[string]any
	if err := json.Unmarshal([]byte(*argsJSON), &parsedArgs); err != nil {
		fmt.Fprintf(os.Stderr, "invalid --args JSON: %v\n", err)
		return 2
	}

	decision := engine.Evaluate(*toolName, parsedArgs)
	out, _ := json.MarshalIndent(decision, "", "  ")
	fmt.Println(string(out))
	if decision.Action == policy.ActionDeny {
		return 1
	}
	return 0
}

func cmdAudit(args []string) int {
	if len(args) == 0 || args[0] != "verify" {
		fmt.Fprintln(os.Stderr, "usage: toolgate audit verify [--audit toolgate-audit.db] [--checkpoint saved.json]")
		return 2
	}
	fs := flag.NewFlagSet("audit verify", flag.ContinueOnError)
	auditPath := fs.String("audit", "toolgate-audit.db", "Path to SQLite audit database (opened read-only)")
	checkpointPath := fs.String("checkpoint", "", "Saved output of an earlier verify; the log must still contain its newest event")
	if err := fs.Parse(args[1:]); err != nil {
		return 2
	}

	var checkpoints []audit.Checkpoint
	if *checkpointPath != "" {
		data, err := os.ReadFile(*checkpointPath)
		if err != nil {
			fmt.Fprintf(os.Stderr, "failed to read checkpoint: %v\n", err)
			return 2
		}
		cp, err := audit.ParseCheckpoint(data)
		if err != nil {
			fmt.Fprintf(os.Stderr, "%v\n", err)
			return 2
		}
		checkpoints = append(checkpoints, cp)
	}

	// Read-only, so a missing log is an error and not a new, empty one.
	store, err := audit.OpenReadOnly(*auditPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "failed to open audit db: %v\n", err)
		return 2
	}
	defer store.Close()

	res, err := store.VerifyChain(checkpoints...)
	if err != nil {
		fmt.Fprintf(os.Stderr, "verification error: %v\n", err)
		return 2
	}
	out, _ := json.MarshalIndent(res, "", "  ")
	fmt.Println(string(out))
	if !res.Valid {
		return 1
	}
	return 0
}

func buildRuntime(
	ctx context.Context,
	policyPath string,
	auditPath string,
	apiToken string,
	upstreamCmd []string,
) (*mcp.Firewall, *api.Server, func(), error) {
	engine, err := policy.LoadFile(policyPath)
	if err != nil {
		return nil, nil, nil, err
	}
	cfg := engine.Config()

	var lf *pinning.Lockfile
	if cfg.Pinning.Enabled && cfg.Pinning.Lockfile != "" {
		lf, err = pinning.LoadLockfile(cfg.Pinning.Lockfile)
		if err != nil && cfg.FailClosed {
			return nil, nil, nil, fmt.Errorf("lockfile required in fail-closed mode: %w", err)
		}
	}

	store, err := audit.Open(auditPath)
	if err != nil {
		return nil, nil, nil, err
	}

	var upstream mcp.Upstream
	if len(upstreamCmd) > 0 {
		upstream, err = mcp.NewStdioUpstream(ctx, upstreamCmd[0], upstreamCmd[1:]...)
	} else if len(cfg.Servers) > 0 {
		upstream, err = mcp.NewMultiUpstreamFromConfig(ctx, cfg.Servers)
	} else {
		_ = store.Close()
		return nil, nil, nil, fmt.Errorf("no upstream servers configured: define 'servers:' in %s or pass '-- <cmd>'", policyPath)
	}
	if err != nil {
		_ = store.Close()
		return nil, nil, nil, err
	}

	upstream = mcp.Adapt(upstream)

	hitlMgr := hitl.NewManager(cfg.HITL.WebhookURL)
	tgToken := cfg.HITL.Telegram.BotToken
	if tgToken == "" {
		tgToken = os.Getenv("TOOLGATE_TELEGRAM_BOT_TOKEN")
	}
	tgChat := cfg.HITL.Telegram.ChatID
	if tgChat == "" {
		tgChat = os.Getenv("TOOLGATE_TELEGRAM_CHAT_ID")
	}
	if tgToken != "" && tgChat != "" {
		tg := hitl.NewTelegramBridge(tgToken, tgChat, hitlMgr)
		tg.Start(ctx)
	}

	fw := mcp.NewFirewall(upstream, engine, lf, hitlMgr, store)
	apiSrv := api.NewServer(engine, store, hitlMgr, apiToken)

	cleanup := func() {
		_ = upstream.Close()
		_ = store.Close()
	}
	return fw, apiSrv, cleanup, nil
}
