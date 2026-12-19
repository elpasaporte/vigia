// Package finding holds what a check reports: a problem at a file, with a
// severity, and the report that collects them.
package finding

import (
	"cmp"
	"slices"
)

// Severity says whether a finding fails the run.
type Severity int

const (
	// Warning is a finding that fails the run only in strict mode.
	Warning Severity = iota
	// Error is a finding that always fails the run.
	Error
)

// String returns the severity as GitHub's workflow commands name it.
func (s Severity) String() string {
	if s == Error {
		return "error"
	}

	return "warning"
}

// Check names one of vigia's checks.
type Check string

// The checks, in the order docs/checks.md describes them.
const (
	Recipients    Check = "recipients"
	GPGID         Check = "gpg-id"
	AgeRecipients Check = "age-recipients"
	Keys          Check = "keys"
	Plaintext     Check = "plaintext"
	Secrets       Check = "secrets"
)

// Checks lists every check in a fixed order, for summaries.
func Checks() []Check {
	return []Check{Recipients, GPGID, AgeRecipients, Keys, Plaintext, Secrets}
}

// Finding is one problem. Path is slash-separated and relative to the store
// root; Line is 1-based, or 0 when the finding is about the whole file. The
// message never quotes a file's content.
type Finding struct {
	Check    Check
	Severity Severity
	Path     string
	Line     int
	Message  string
}

// Report is the result of a run.
type Report struct {
	// Findings are sorted by path, then line, then check.
	Findings []Finding
	// Files is how many files were looked at.
	Files int
	// Entries is how many of them were encrypted entries (*.gpg and *.age).
	Entries int
}

// Sort orders the findings by path, line and check, so output is stable.
func (r *Report) Sort() {
	slices.SortStableFunc(r.Findings, func(a, b Finding) int {
		return cmp.Or(
			cmp.Compare(a.Path, b.Path),
			cmp.Compare(a.Line, b.Line),
			cmp.Compare(a.Check, b.Check),
			cmp.Compare(a.Message, b.Message),
		)
	})
}

// Count returns how many findings have the given severity.
func (r *Report) Count(severity Severity) int {
	n := 0

	for _, f := range r.Findings {
		if f.Severity == severity {
			n++
		}
	}

	return n
}

// CountCheck returns how many findings of one check have the given severity.
func (r *Report) CountCheck(check Check, severity Severity) int {
	n := 0

	for _, f := range r.Findings {
		if f.Check == check && f.Severity == severity {
			n++
		}
	}

	return n
}

// Failed reports whether the run fails: on any error, and on any warning when
// strict is set.
func (r *Report) Failed(strict bool) bool {
	return r.Count(Error) > 0 || (strict && r.Count(Warning) > 0)
}
