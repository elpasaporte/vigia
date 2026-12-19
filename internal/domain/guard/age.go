package guard

import (
	"errors"
	"maps"
	"path"
	"slices"
	"strings"

	"github.com/elpasaporte/vigia/internal/domain/agefile"
	"github.com/elpasaporte/vigia/internal/domain/agerecipients"
	"github.com/elpasaporte/vigia/internal/domain/finding"
)

// ageList is a parsed .age-recipients file.
type ageList struct {
	path  string
	lines []agerecipients.Line
}

func (r *run) readAgeRecipients(name string) {
	data, ok := r.read(finding.AgeRecipients, name)
	if !ok {
		return
	}

	r.scanSecrets(name, data)

	list := &ageList{path: name, lines: nil}
	seen := map[string]int{}

	for _, line := range agerecipients.Parse(data) {
		if first, dup := seen[line.ID]; dup {
			r.addf(finding.AgeRecipients, finding.Warning, name, line.Number, "repeats the recipient of line %d", first)

			continue
		}

		seen[line.ID] = line.Number

		switch line.Kind {
		case agerecipients.Invalid:
			r.addf(finding.AgeRecipients, finding.Error, name, line.Number,
				"not a recipient that age can encrypt to; gopass will refuse to save entries here")

			continue
		case agerecipients.GitHub:
			r.addf(finding.AgeRecipients, finding.Warning, name, line.Number,
				"names the SSH keys of a GitHub account, which can change without a commit here; write the key itself")
		case agerecipients.Native, agerecipients.Hybrid, agerecipients.Tagged, agerecipients.TaggedHybrid,
			agerecipients.Plugin, agerecipients.SSHEd25519, agerecipients.SSHRSA:
		}

		list.lines = append(list.lines, line)
	}

	if len(list.lines) == 0 {
		r.addf(finding.AgeRecipients, finding.Error, name, 0, "names no recipient")
	}

	r.checkMix(list)

	r.ageLists[path.Dir(name)] = list
}

func (r *run) checkAgeEntry(name string) {
	data, ok := r.read(finding.Recipients, name)
	if !ok {
		return
	}

	types, err := agefile.StanzaTypes(data)
	if err != nil {
		r.addf(finding.Recipients, finding.Error, name, 0, "not a file encrypted with age: %v", err)

		if errors.Is(err, agefile.ErrNotAge) {
			r.scanSecrets(name, data)
		}

		return
	}

	if slices.Contains(types, agefile.Scrypt) {
		r.addf(finding.Recipients, finding.Error, name, 0,
			"encrypted with a passphrase, not for the recipients of the store")

		return
	}

	list := governing(r.ageLists, name)
	if list == nil {
		r.addf(finding.Recipients, finding.Error, name, 0,
			"no %s in this folder or above it names the recipients", ageRecipientsName)

		return
	}

	r.compareAge(name, list, types)
}

// compareAge checks the recipients of an age entry against its
// .age-recipients. An age file says the kind of each recipient and not which
// key it is, so the check is on how many recipients of each kind there are.
func (r *run) compareAge(name string, list *ageList, types []string) {
	want, unknown := list.kinds()

	have := map[string]int{}
	for _, t := range types {
		have[t]++
	}

	missing := false

	for _, kind := range slices.Sorted(maps.Keys(want)) {
		if have[kind] < want[kind] {
			missing = true

			r.addf(finding.Recipients, finding.Error, name, 0,
				"encrypted for %d %s recipients, but %s names %d; re-encrypt it with gopass fsck --decrypt",
				have[kind], kind, list.path, want[kind])
		}
	}

	var extra []string

	for _, kind := range slices.Sorted(maps.Keys(have)) {
		for range max(0, have[kind]-want[kind]) {
			extra = append(extra, kind)
		}
	}

	switch {
	case len(extra) < unknown && !missing:
		r.addf(finding.Recipients, finding.Error, name, 0,
			"encrypted for %d recipients, but %s names %d; re-encrypt it with gopass fsck --decrypt",
			len(types), list.path, len(list.lines))
	case len(extra) > unknown:
		r.addf(finding.Recipients, finding.Warning, name, 0,
			"encrypted for %d more recipients (%s) than %s names; re-encrypt the entry if a recipient was removed",
			len(extra)-unknown, strings.Join(slices.Compact(extra), ", "), list.path)
	}
}

// kinds returns how many recipients of the list have each stanza type, and
// how many have a stanza type that vigia does not know.
func (l *ageList) kinds() (map[string]int, int) {
	known := map[string]int{}
	unknown := 0

	for _, line := range l.lines {
		if stanza := line.Stanza(); stanza != "" {
			known[stanza]++
		} else {
			unknown++
		}
	}

	return known, unknown
}

// checkMix reports a list that names post-quantum and classic recipients
// together: age refuses to encrypt for both, because the classic recipient
// would undo the protection of the post-quantum one.
func (r *run) checkMix(list *ageList) {
	classic, postQuantum := 0, 0

	for _, line := range list.lines {
		switch line.Kind {
		case agerecipients.Hybrid, agerecipients.TaggedHybrid:
			if postQuantum == 0 {
				postQuantum = line.Number
			}
		case agerecipients.Native, agerecipients.Tagged, agerecipients.SSHEd25519, agerecipients.SSHRSA:
			if classic == 0 {
				classic = line.Number
			}
		case agerecipients.Invalid, agerecipients.Plugin, agerecipients.GitHub:
		}
	}

	if classic == 0 || postQuantum == 0 {
		return
	}

	if postQuantum > classic {
		r.addf(finding.AgeRecipients, finding.Error, list.path, postQuantum,
			"a post-quantum recipient in a list with a classic one (line %d); age refuses to encrypt for both kinds",
			classic)

		return
	}

	r.addf(finding.AgeRecipients, finding.Error, list.path, classic,
		"a classic recipient in a list with a post-quantum one (line %d); age refuses to encrypt for both kinds",
		postQuantum)
}
