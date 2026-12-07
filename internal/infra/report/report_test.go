package report_test

import (
	"strings"
	"testing"

	"github.com/elpasaporte/vigia/internal/domain/finding"
	"github.com/elpasaporte/vigia/internal/infra/report"
)

func sample() finding.Report {
	return finding.Report{
		Files:   3,
		Entries: 1,
		Findings: []finding.Finding{
			{Check: finding.Recipients, Severity: finding.Error, Path: "web/a,b.gpg", Message: "100% wrong\nreally"},
			{Check: finding.GPGID, Severity: finding.Warning, Path: ".gpg-id", Line: 2, Message: "a | b"},
		},
	}
}

func TestGitHub(t *testing.T) {
	t.Parallel()

	var out strings.Builder

	err := (report.Writer{Dir: "store", Strict: false}).GitHub(&out, sample())
	if err != nil {
		t.Fatal(err)
	}

	want := "::error file=store/web/a%2Cb.gpg,title=vigia recipients::100%25 wrong%0Areally\n" +
		"::warning file=store/.gpg-id,line=2,title=vigia gpg-id::a | b\n" +
		"vigia: 3 files checked (1 entry), 1 error, 1 warning.\n"
	if out.String() != want {
		t.Errorf("GitHub wrote\n%s\nwant\n%s", out.String(), want)
	}
}

func TestText(t *testing.T) {
	t.Parallel()

	var out strings.Builder

	err := (report.Writer{Dir: ".", Strict: false}).Text(&out, sample())
	if err != nil {
		t.Fatal(err)
	}

	if !strings.Contains(out.String(), ".gpg-id:2: warning [gpg-id] a | b\n") {
		t.Errorf("Text wrote\n%s", out.String())
	}
}

func TestMarkdown(t *testing.T) {
	t.Parallel()

	var out strings.Builder

	err := (report.Writer{Dir: ".", Strict: false}).Markdown(&out, sample())
	if err != nil {
		t.Fatal(err)
	}

	got := out.String()

	for _, want := range []string{
		"**The store failed the checks.**",
		"| `recipients` | 1 | 0 |",
		"| warning | `gpg-id` | `.gpg-id:2` | a \\| b |",
		"100% wrong really",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("summary lacks %q:\n%s", want, got)
		}
	}
}

func TestMarkdownPassed(t *testing.T) {
	t.Parallel()

	var out strings.Builder

	r := finding.Report{Files: 1, Entries: 1, Findings: nil}

	err := (report.Writer{Dir: ".", Strict: true}).Markdown(&out, r)
	if err != nil {
		t.Fatal(err)
	}

	got := out.String()
	if !strings.Contains(got, "**The store passed the checks.**") || strings.Contains(got, "| Severity |") {
		t.Errorf("summary of a clean store:\n%s", out.String())
	}
}
