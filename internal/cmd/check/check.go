// Package check is the command that runs vigia's checks over a store.
package check

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/urfave/cli/v3"

	"github.com/elpasaporte/vigia/internal/domain/finding"
	"github.com/elpasaporte/vigia/internal/domain/guard"
	"github.com/elpasaporte/vigia/internal/domain/pathrule"
	"github.com/elpasaporte/vigia/internal/infra/openpgp"
	"github.com/elpasaporte/vigia/internal/infra/report"
)

// Name is the command's name.
const Name = "check"

// ErrFailed means the store failed a check. The findings are already printed.
var ErrFailed = errors.New("the store failed the checks")

var errFormat = errors.New("unknown format")

const (
	formatAuto   = "auto"
	formatText   = "text"
	formatGitHub = "github"

	defaultExpiryDays = 30
	day               = 24 * time.Hour
	summaryMode       = 0o600
)

// Command returns the check command.
func Command() *cli.Command {
	return &cli.Command{
		Name:  Name,
		Usage: "check a gopass store checkout (the default command)",
		Description: "Checks that every entry is encrypted for every recipient its .gpg-id names, that .gpg-id lines are " +
			"full fingerprints of exported, usable keys, that every age entry has a recipient of the right kind for each " +
			"line of its .age-recipients, that no plaintext file and no private key is in the store. " +
			"It needs no private key. Exit code 0: passed; 1: failed a check; 2: could not run.",
		Flags: []cli.Flag{
			&cli.StringFlag{
				Name:    "store",
				Aliases: []string{"s"},
				Usage:   "the store's root `DIR`",
				Value:   ".",
				Sources: cli.EnvVars("VIGIA_STORE"),
			},
			&cli.StringSliceFlag{
				Name:    "allow",
				Usage:   "also allow plaintext files that match `PATTERN` (repeat it, or separate with commas)",
				Sources: cli.EnvVars("VIGIA_ALLOW"),
			},
			&cli.IntFlag{
				Name:    "expiry-days",
				Usage:   "warn when a recipient's key expires within `DAYS`",
				Value:   defaultExpiryDays,
				Sources: cli.EnvVars("VIGIA_EXPIRY_DAYS"),
			},
			&cli.BoolFlag{
				Name:    "strict",
				Usage:   "fail on warnings too",
				Sources: cli.EnvVars("VIGIA_STRICT"),
			},
			&cli.StringFlag{
				Name:    "format",
				Usage:   "output `FORMAT`: text, github (workflow annotations), or auto (github inside GitHub Actions)",
				Value:   formatAuto,
				Sources: cli.EnvVars("VIGIA_FORMAT"),
				Validator: func(s string) error {
					switch s {
					case formatAuto, formatText, formatGitHub:
						return nil
					default:
						return fmt.Errorf("%w %q", errFormat, s)
					}
				},
			},
			&cli.StringFlag{
				Name:    "summary",
				Usage:   "append a Markdown summary to `FILE` (GitHub Actions sets GITHUB_STEP_SUMMARY)",
				Sources: cli.EnvVars("VIGIA_SUMMARY", "GITHUB_STEP_SUMMARY"),
			},
		},
		Action: run,
	}
}

func run(_ context.Context, cmd *cli.Command) error {
	rules, err := pathrule.New(append(pathrule.Defaults(), cmd.StringSlice("allow")...))
	if err != nil {
		return fmt.Errorf("--allow: %w", err)
	}

	dir := cmd.String("store")

	root, err := os.OpenRoot(dir)
	if err != nil {
		return fmt.Errorf("opening the store: %w", err)
	}

	defer root.Close() //nolint:errcheck // a read-only folder handle; nothing to do when closing it fails

	g := guard.Guard{
		Store:         root.FS(),
		PGP:           openpgp.Reader{},
		Allow:         rules,
		Now:           time.Now(),
		ExpiryWarning: time.Duration(cmd.Int("expiry-days")) * day,
	}

	r, err := g.Run()
	if err != nil {
		return fmt.Errorf("checking %s: %w", dir, err)
	}

	w := report.Writer{Dir: displayDir(dir), Strict: cmd.Bool("strict")}

	if github(cmd.String("format")) {
		err = w.GitHub(cmd.Root().Writer, r)
	} else {
		err = w.Text(cmd.Root().Writer, r)
	}

	if err != nil {
		return fmt.Errorf("output: %w", err)
	}

	if summary := cmd.String("summary"); summary != "" {
		err = appendSummary(summary, w, r)
		if err != nil {
			return err
		}
	}

	if r.Failed(w.Strict) {
		return ErrFailed
	}

	return nil
}

func github(format string) bool {
	if format == formatAuto {
		return os.Getenv("GITHUB_ACTIONS") == "true"
	}

	return format == formatGitHub
}

// displayDir is the store's folder relative to the working directory, which
// GitHub needs to put an annotation on the right file.
func displayDir(dir string) string {
	cwd, err := os.Getwd()
	if err != nil {
		return filepath.ToSlash(dir)
	}

	abs, err := filepath.Abs(dir)
	if err != nil {
		return filepath.ToSlash(dir)
	}

	rel, err := filepath.Rel(cwd, abs)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return filepath.ToSlash(dir)
	}

	return filepath.ToSlash(rel)
}

func appendSummary(name string, w report.Writer, r finding.Report) error {
	f, err := os.OpenFile(filepath.Clean(name), os.O_APPEND|os.O_CREATE|os.O_WRONLY, summaryMode)
	if err != nil {
		return fmt.Errorf("opening the summary: %w", err)
	}

	err = errors.Join(w.Markdown(f, r), f.Close())
	if err != nil {
		return fmt.Errorf("summary: %w", err)
	}

	return nil
}
