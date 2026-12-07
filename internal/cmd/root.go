// Package cmd builds vigia's command tree.
package cmd

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/signal"

	"github.com/carlmjohnson/versioninfo"
	"github.com/urfave/cli/v3"

	"github.com/elpasaporte/vigia/internal/cmd/check"
)

// Exit codes: 0 when the store passes, 1 when it fails a check, 2 when vigia
// itself cannot run.
const (
	exitFindings = 1
	exitFailure  = 2
)

// Root returns the vigia command.
func Root() *cli.Command {
	return &cli.Command{
		Name:           "vigia",
		Usage:          "guard a gopass password store repository",
		Version:        versioninfo.Short(),
		DefaultCommand: check.Name,
		Commands:       []*cli.Command{check.Command()},
	}
}

// Execute runs vigia with the process arguments and exits with its exit code.
func Execute() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)

	err := Root().Run(ctx, os.Args)

	stop()

	switch {
	case err == nil:
	case errors.Is(err, check.ErrFailed):
		os.Exit(exitFindings)
	default:
		fmt.Fprintln(os.Stderr, "vigia:", err)
		os.Exit(exitFailure)
	}
}
