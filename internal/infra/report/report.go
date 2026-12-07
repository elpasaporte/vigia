// Package report writes a finding.Report as plain text, as GitHub workflow
// annotations, and as a Markdown job summary.
package report

import (
	"fmt"
	"io"
	"path"
	"strconv"
	"strings"

	"github.com/elpasaporte/vigia/internal/domain/finding"
)

// MaxSummaryRows caps the findings table of the job summary, which GitHub
// limits to 1 MiB.
const MaxSummaryRows = 500

// Writer writes a report. Dir is the store's folder as the reader sees it
// (relative to the working directory, "." for the working directory itself),
// and is put in front of every path, so annotations land on the right file.
type Writer struct {
	Dir    string
	Strict bool
}

// Text writes one line per finding, "path:line: severity [check] message",
// then a closing line with the totals.
func (w Writer) Text(out io.Writer, r finding.Report) error {
	var b strings.Builder

	for _, f := range r.Findings {
		where := w.path(f)
		if f.Line > 0 {
			where += ":" + strconv.Itoa(f.Line)
		}

		fmt.Fprintf(&b, "%s: %s [%s] %s\n", where, f.Severity, f.Check, f.Message)
	}

	b.WriteString(w.totals(r) + "\n")

	_, err := io.WriteString(out, b.String())
	if err != nil {
		return fmt.Errorf("writing the report: %w", err)
	}

	return nil
}

// GitHub writes one workflow command per finding ("::error file=...::..."),
// which GitHub shows as an annotation on the file, then the totals.
func (w Writer) GitHub(out io.Writer, r finding.Report) error {
	var b strings.Builder

	for _, f := range r.Findings {
		props := "file=" + escapeProperty(w.path(f))
		if f.Line > 0 {
			props += ",line=" + strconv.Itoa(f.Line)
		}

		props += ",title=" + escapeProperty("vigia "+string(f.Check))

		fmt.Fprintf(&b, "::%s %s::%s\n", f.Severity, props, escapeData(f.Message))
	}

	b.WriteString(w.totals(r) + "\n")

	_, err := io.WriteString(out, b.String())
	if err != nil {
		return fmt.Errorf("writing the annotations: %w", err)
	}

	return nil
}

// Markdown writes the job summary: the verdict, a table of counts per check,
// and a table of findings.
func (w Writer) Markdown(out io.Writer, r finding.Report) error {
	var b strings.Builder

	b.WriteString("## vigía\n\n")

	if r.Failed(w.Strict) {
		b.WriteString("**The store failed the checks.** ")
	} else {
		b.WriteString("**The store passed the checks.** ")
	}

	b.WriteString(w.totals(r) + "\n\n")
	b.WriteString("| Check | Errors | Warnings |\n| --- | ---: | ---: |\n")

	for _, c := range finding.Checks() {
		fmt.Fprintf(&b, "| `%s` | %d | %d |\n", c, r.CountCheck(c, finding.Error), r.CountCheck(c, finding.Warning))
	}

	if len(r.Findings) > 0 {
		b.WriteString("\n| Severity | Check | File | Finding |\n| --- | --- | --- | --- |\n")

		for i, f := range r.Findings {
			if i == MaxSummaryRows {
				fmt.Fprintf(&b, "\n%d more findings are in the log.\n", len(r.Findings)-MaxSummaryRows)

				break
			}

			where := w.path(f)
			if f.Line > 0 {
				where += ":" + strconv.Itoa(f.Line)
			}

			fmt.Fprintf(&b, "| %s | `%s` | `%s` | %s |\n", f.Severity, f.Check, escapeCell(where), escapeCell(f.Message))
		}
	}

	_, err := io.WriteString(out, b.String()+"\n")
	if err != nil {
		return fmt.Errorf("writing the summary: %w", err)
	}

	return nil
}

func (w Writer) totals(r finding.Report) string {
	return fmt.Sprintf("vigia: %s checked (%s), %s, %s.",
		plural(r.Files, "file"), plural(r.Entries, "entry"),
		plural(r.Count(finding.Error), "error"), plural(r.Count(finding.Warning), "warning"))
}

func (w Writer) path(f finding.Finding) string {
	return path.Join(w.Dir, f.Path)
}

func plural(n int, word string) string {
	if n == 1 {
		return "1 " + word
	}

	if stem, ok := strings.CutSuffix(word, "y"); ok {
		return strconv.Itoa(n) + " " + stem + "ies"
	}

	return strconv.Itoa(n) + " " + word + "s"
}

// escapeData escapes a workflow command's message, as the Actions toolkit
// does.
func escapeData(s string) string {
	return strings.NewReplacer("%", "%25", "\r", "%0D", "\n", "%0A").Replace(s)
}

// escapeProperty escapes a workflow command's property value.
func escapeProperty(s string) string {
	return strings.NewReplacer("%", "%25", "\r", "%0D", "\n", "%0A", ":", "%3A", ",", "%2C").Replace(s)
}

// escapeCell keeps a value inside one Markdown table cell.
func escapeCell(s string) string {
	return strings.NewReplacer("|", `\|`, "\r", " ", "\n", " ", "`", "'").Replace(s)
}
