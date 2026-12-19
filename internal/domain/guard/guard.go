// Package guard runs vigia's checks over a gopass store checkout, encrypted
// with GnuPG or with age. It needs no private key: it reads who each entry is
// encrypted for, not what it says.
package guard

import (
	"fmt"
	"io/fs"
	"path"
	"slices"
	"strings"
	"time"

	"github.com/elpasaporte/vigia/internal/domain/finding"
	"github.com/elpasaporte/vigia/internal/domain/gpgid"
	"github.com/elpasaporte/vigia/internal/domain/pathrule"
	"github.com/elpasaporte/vigia/internal/domain/secret"
)

const (
	gpgIDName         = ".gpg-id"
	publicKeys        = ".public-keys"
	entryExt          = ".gpg"
	ageRecipientsName = ".age-recipients"
	ageEntryExt       = ".age"
	dateLayout        = "2006-01-02"
)

// Certificate is a public key exported into the store's .public-keys folder.
type Certificate interface {
	// Fingerprint is the primary key's fingerprint in upper-case hex.
	Fingerprint() string
	// KeyIDs are the key IDs of the primary key and every subkey.
	KeyIDs() []uint64
	// UserIDs are the key's user IDs.
	UserIDs() []string
	// HasSecret reports whether the file held secret key material.
	HasSecret() bool
	// Problem says why the key cannot be encrypted to at the given time
	// ("revoked", "expired", ...), or returns "" when it can.
	Problem(at time.Time) string
	// Expires is when the key that would be encrypted to at the given time
	// stops working, or the zero time when it does not expire.
	Expires(at time.Time) time.Time
}

// OpenPGP reads keys and messages.
type OpenPGP interface {
	// ReadKeys reads an exported key file, armored or binary.
	ReadKeys(data []byte) ([]Certificate, error)
	// Recipients returns the key IDs a message is encrypted for, read from
	// its public-key encrypted session key packets; 0 is a hidden recipient.
	// It fails when data is not a message encrypted to public keys.
	Recipients(data []byte) ([]uint64, error)
}

// Guard runs the checks.
type Guard struct {
	// Store is the store's root folder.
	Store fs.FS
	// PGP reads keys and messages.
	PGP OpenPGP
	// Allow lists the plaintext files the store may hold.
	Allow pathrule.Rules
	// Now is the time keys are checked at.
	Now time.Time
	// ExpiryWarning is how long before a recipient's key expires vigia
	// starts to warn.
	ExpiryWarning time.Duration
}

// exported is a certificate and the file it came from.
type exported struct {
	cert Certificate
	path string
}

// recipient is one .gpg-id line and the key it resolved to, if any.
type recipient struct {
	line gpgid.Line
	key  Certificate
}

// recipientList is a parsed .gpg-id file.
type recipientList struct {
	path       string
	recipients []recipient
}

// run holds the state of one run.
type run struct {
	Guard

	report     finding.Report
	keys       []exported
	gpgIDs     map[string]*recipientList
	ageLists   map[string]*ageList
	entries    []string
	ageEntries []string
	others     []string
}

// Run walks the store and returns the report. It fails only when the store
// cannot be read.
func (g Guard) Run() (finding.Report, error) {
	r := &run{
		Guard:      g,
		report:     finding.Report{Findings: nil, Files: 0, Entries: 0},
		keys:       nil,
		gpgIDs:     map[string]*recipientList{},
		ageLists:   map[string]*ageList{},
		entries:    nil,
		ageEntries: nil,
		others:     nil,
	}

	err := fs.WalkDir(g.Store, ".", r.visit)
	if err != nil {
		return finding.Report{}, fmt.Errorf("reading the store: %w", err)
	}

	for _, list := range r.gpgIDs {
		r.resolve(list)
	}

	for _, name := range r.entries {
		r.checkEntry(name)
	}

	for _, name := range r.ageEntries {
		r.checkAgeEntry(name)
	}

	for _, name := range r.others {
		r.checkOther(name)
	}

	r.report.Entries = len(r.entries) + len(r.ageEntries)
	r.report.Sort()

	return r.report, nil
}

// visit is the fs.WalkDirFunc of the walk over the store. It skips Git's
// own folder, and a symbolic link to a folder: Git keeps the link, not the
// files, and the folder it points to is walked on its own.
func (r *run) visit(name string, d fs.DirEntry, err error) error {
	if err != nil {
		return err
	}

	if d.Name() == ".git" && d.IsDir() {
		return fs.SkipDir
	}

	if d.Type()&fs.ModeSymlink != 0 {
		info, statErr := fs.Stat(r.Store, name)
		if statErr == nil && info.IsDir() {
			return nil
		}
	}

	if !d.IsDir() && d.Name() != ".git" && !r.classify(name) {
		r.others = append(r.others, name)
	}

	return nil
}

// classify reads an exported key or a recipient list at once and queues an entry;
// it returns false for any other file, which is checked once the keys and
// recipients are known.
func (r *run) classify(name string) bool {
	r.report.Files++

	switch {
	case strings.HasPrefix(name, publicKeys+"/"):
		r.readKey(name)
	case path.Base(name) == gpgIDName:
		r.readGPGID(name)
	case path.Base(name) == ageRecipientsName:
		r.readAgeRecipients(name)
	case strings.HasSuffix(name, entryExt):
		r.entries = append(r.entries, name)
	case strings.HasSuffix(name, ageEntryExt):
		r.ageEntries = append(r.ageEntries, name)
	default:
		return false
	}

	return true
}

func (r *run) addf(check finding.Check, severity finding.Severity, name string, line int, format string, args ...any) {
	r.report.Findings = append(r.report.Findings, finding.Finding{
		Check:    check,
		Severity: severity,
		Path:     name,
		Line:     line,
		Message:  fmt.Sprintf(format, args...),
	})
}

// read reads a file; a failure is a finding of the given check.
func (r *run) read(check finding.Check, name string) ([]byte, bool) {
	data, err := fs.ReadFile(r.Store, name)
	if err != nil {
		r.addf(check, finding.Error, name, 0, "cannot read the file: %v", err)

		return nil, false
	}

	return data, true
}

func (r *run) scanSecrets(name string, data []byte) {
	for _, hit := range secret.Find(data) {
		r.addf(finding.Secrets, finding.Error, name, hit.Line,
			"looks like a private key (%s); remove it and replace the key: it stays in the Git history", hit.Kind)
	}
}

func (r *run) readKey(name string) {
	data, ok := r.read(finding.Keys, name)
	if !ok {
		return
	}

	r.scanSecrets(name, data)

	certs, err := r.PGP.ReadKeys(data)
	if err != nil {
		r.addf(finding.Keys, finding.Error, name, 0, "not an OpenPGP public key: %v", err)

		return
	}

	for _, cert := range certs {
		if cert.HasSecret() {
			r.addf(finding.Secrets, finding.Error, name, 0,
				"key %s holds secret key material; export public keys only (gpg --export), and treat this key as leaked",
				cert.Fingerprint())
		}

		r.keys = append(r.keys, exported{cert: cert, path: name})
	}
}

func (r *run) readGPGID(name string) {
	data, ok := r.read(finding.GPGID, name)
	if !ok {
		return
	}

	r.scanSecrets(name, data)

	list := &recipientList{path: name, recipients: nil}
	seen := map[string]int{}

	for _, line := range gpgid.Parse(data) {
		r.checkLine(name, line)

		key := cmpKey(line)
		if first, dup := seen[key]; dup {
			r.addf(finding.GPGID, finding.Warning, name, line.Number, "repeats the recipient of line %d", first)

			continue
		}

		seen[key] = line.Number
		list.recipients = append(list.recipients, recipient{line: line, key: nil})
	}

	if len(list.recipients) == 0 {
		r.addf(finding.GPGID, finding.Error, name, 0, "names no recipient")
	}

	r.gpgIDs[path.Dir(name)] = list
}

func cmpKey(line gpgid.Line) string {
	if line.Hex != "" {
		return line.Hex
	}

	return strings.ToLower(line.ID)
}

func (r *run) checkLine(name string, line gpgid.Line) {
	switch line.Kind {
	case gpgid.Fingerprint, gpgid.LongKeyID:
		// gopass 1.17 writes 0x-prefixed long key IDs; the keys check pins
		// each one to exactly one exported key.
	case gpgid.ShortKeyID:
		r.addf(finding.GPGID, finding.Error, name, line.Number,
			"%q is a short key ID, which anyone can make a key to match; write the full fingerprint", line.ID)
	case gpgid.BadHex:
		r.addf(finding.GPGID, finding.Error, name, line.Number,
			"%q is not a fingerprint: it has %d hex digits, a fingerprint has 40 (or 64)", line.ID, len(line.Hex))
	case gpgid.UserID:
		r.addf(finding.GPGID, finding.Error, name, line.Number,
			"%q names a user ID, which any key can claim; write the recipient's full fingerprint", line.ID)
	}
}

// resolve finds the exported key of every recipient and checks it.
func (r *run) resolve(list *recipientList) {
	kept := list.recipients[:0]
	seen := map[string]int{}

	for _, rec := range list.recipients {
		matches := r.match(rec.line)

		switch len(matches) {
		case 0:
			r.addf(finding.Keys, finding.Error, list.path, rec.line.Number,
				"no key in %s/ matches %q; export it (gopass does with core.exportkeys) "+
					"so vigia can check who entries are encrypted for", publicKeys, rec.line.ID)
		case 1:
			rec.key = matches[0]

			if first, dup := seen[rec.key.Fingerprint()]; dup {
				r.addf(finding.GPGID, finding.Warning, list.path, rec.line.Number, "names the same key as line %d", first)

				continue
			}

			seen[rec.key.Fingerprint()] = rec.line.Number
			r.checkKey(list.path, rec.line.Number, rec.key)
		default:
			fingerprints := make([]string, 0, len(matches))
			for _, c := range matches {
				fingerprints = append(fingerprints, c.Fingerprint())
			}

			r.addf(finding.Keys, finding.Error, list.path, rec.line.Number,
				"%q matches %d exported keys (%s); write the one fingerprint you mean",
				rec.line.ID, len(matches), strings.Join(fingerprints, ", "))
		}

		kept = append(kept, rec)
	}

	list.recipients = kept
}

// match returns the distinct exported keys a .gpg-id line names.
func (r *run) match(line gpgid.Line) []Certificate {
	var out []Certificate

	for _, k := range r.keys {
		if !names(line, k.cert) {
			continue
		}

		if !slices.ContainsFunc(out, func(c Certificate) bool { return c.Fingerprint() == k.cert.Fingerprint() }) {
			out = append(out, k.cert)
		}
	}

	return out
}

func names(line gpgid.Line, cert Certificate) bool {
	if line.Kind == gpgid.UserID {
		return slices.ContainsFunc(cert.UserIDs(), line.MatchesUserID)
	}

	if line.MatchesHex(cert.Fingerprint()) {
		return true
	}

	return slices.ContainsFunc(cert.KeyIDs(), func(id uint64) bool { return line.MatchesHex(keyIDHex(id)) })
}

func keyIDHex(id uint64) string {
	return fmt.Sprintf("%016X", id)
}

func (r *run) checkKey(name string, line int, cert Certificate) {
	if problem := cert.Problem(r.Now); problem != "" {
		r.addf(finding.Keys, finding.Error, name, line,
			"recipient %s cannot be encrypted to: %s; gopass will refuse to save entries here", cert.Fingerprint(), problem)

		return
	}

	if problem := cert.Problem(r.Now.Add(r.ExpiryWarning)); problem != "" {
		expires := cert.Expires(r.Now)
		days := int(expires.Sub(r.Now).Hours() / 24) //nolint:mnd // hours in a day

		r.addf(finding.Keys, finding.Warning, name, line,
			"recipient %s expires on %s, in %d days; extend it and export it again", cert.Fingerprint(),
			expires.UTC().Format(dateLayout), days)
	}
}

// governing returns the recipient list nearest to an entry, walking up to the
// root, or nil when no folder above the entry has one.
func governing[T any](lists map[string]*T, name string) *T {
	for dir := path.Dir(name); ; dir = path.Dir(dir) {
		if list, ok := lists[dir]; ok {
			return list
		}

		if dir == "." {
			return nil
		}
	}
}

func (r *run) checkEntry(name string) {
	data, ok := r.read(finding.Recipients, name)
	if !ok {
		return
	}

	ids, err := r.PGP.Recipients(data)
	if err != nil {
		r.addf(finding.Recipients, finding.Error, name, 0, "not a message encrypted to public keys: %v", err)
		r.scanSecrets(name, data)

		return
	}

	list := governing(r.gpgIDs, name)
	if list == nil {
		r.addf(finding.Recipients, finding.Error, name, 0, "no %s in this folder or above it names the recipients", gpgIDName)

		return
	}

	r.compare(name, list, ids)
}

// compare checks an entry's recipients against its .gpg-id.
func (r *run) compare(name string, list *recipientList, ids []uint64) {
	unresolved := 0

	for _, rec := range list.recipients {
		if rec.key == nil {
			unresolved++

			continue
		}

		if !slices.ContainsFunc(ids, func(id uint64) bool { return slices.Contains(rec.key.KeyIDs(), id) }) {
			r.addf(finding.Recipients, finding.Error, name, 0,
				"not encrypted for %s, which %s:%d names; re-encrypt it with gopass fsck --decrypt",
				rec.key.Fingerprint(), list.path, rec.line.Number)
		}
	}

	distinct := slices.Compact(slices.Sorted(slices.Values(ids)))

	if unresolved > 0 && len(distinct) < len(list.recipients) {
		r.addf(finding.Recipients, finding.Error, name, 0,
			"encrypted for %d keys, but %s names %d recipients", len(distinct), list.path, len(list.recipients))
	}

	for _, id := range distinct {
		r.checkExtra(name, list, id, unresolved > 0)
	}
}

// checkExtra warns about a key an entry is encrypted for that its .gpg-id
// does not name.
func (r *run) checkExtra(name string, list *recipientList, id uint64, someUnresolved bool) {
	if id == 0 {
		r.addf(finding.Recipients, finding.Warning, name, 0,
			"encrypted for a hidden recipient (gpg --throw-keyids), which vigia cannot check")

		return
	}

	for _, rec := range list.recipients {
		if rec.key != nil && slices.Contains(rec.key.KeyIDs(), id) {
			return
		}
	}

	for _, k := range r.keys {
		if slices.Contains(k.cert.KeyIDs(), id) {
			r.addf(finding.Recipients, finding.Warning, name, 0,
				"also encrypted for %s, which %s does not name; re-encrypt the entry if that recipient was removed",
				k.cert.Fingerprint(), list.path)

			return
		}
	}

	if !someUnresolved {
		r.addf(finding.Recipients, finding.Warning, name, 0,
			"also encrypted for key ID %s, which %s does not name and %s/ does not hold",
			keyIDHex(id), list.path, publicKeys)
	}
}

func (r *run) checkOther(name string) {
	data, ok := r.read(finding.Plaintext, name)
	if !ok {
		return
	}

	r.scanSecrets(name, data)

	if !r.Allow.Match(name) {
		r.addf(finding.Plaintext, finding.Error, name, 0,
			"a plaintext file in the store; encrypt it with gopass, delete it, or allow it with --allow")
	}
}
