package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"syscall"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/muhammaddani/toolgate/internal/introspect"
	"github.com/muhammaddani/toolgate/internal/policy"
)

// cmdMCP serves the read-only introspection tools over stdio.
func cmdMCP(args []string) int {
	fs := flag.NewFlagSet("mcp", flag.ContinueOnError)
	policyPath := fs.String("policy", "toolgate.yaml", "Path to toolgate.yaml policy")
	auditPath := fs.String("audit", "toolgate-audit.db", "Path to SQLite audit database (opened read-only)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	engine, err := policy.LoadFile(*policyPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "failed to load policy: %v\n", err)
		return 1
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	err = introspect.NewServer(engine, *auditPath, version).Run(ctx, &mcp.StdioTransport{})
	if err != nil && !errors.Is(err, context.Canceled) {
		fmt.Fprintf(os.Stderr, "mcp server error: %v\n", err)
		return 1
	}
	return 0
}
