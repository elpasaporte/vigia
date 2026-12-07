// Package gpgid reads a .gpg-id file the way gopass and pass read it, and
// says which of its lines name a key safely.
package gpgid

import (
	"net/mail"
	"strings"
)

// Kind is what a .gpg-id line names.
type Kind int

const (
	// Fingerprint is a full v4 (40 hex digits) or v6 (64 hex digits)
	// fingerprint: the only form that pins one key.
	Fingerprint Kind = iota
	// LongKeyID is a 16-digit key ID, which gopass 1.17 writes with a "0x"
	// prefix.
	LongKeyID
	// ShortKeyID is an 8-digit key ID, which anyone can collide.
	ShortKeyID
	// BadHex is hex of a length that names no key.
	BadHex
	// UserID is an email address or a part of a user ID.
	UserID
)

const (
	fingerprintV4 = 40
	fingerprintV6 = 64
	longKeyID     = 16
	shortKeyID    = 8
)

// Line is one recipient of a .gpg-id file.
type Line struct {
	// Number is the 1-based line number in the file.
	Number int
	// ID is the line without its comment and surrounding space.
	ID string
	// Hex is the ID as upper-case hex without 0x, spaces or gpg's trailing
	// "!", or empty when the ID is not hex.
	Hex string
	// Kind is what the ID names.
	Kind Kind
}

// Parse returns the recipients of a .gpg-id file: one per line, with blank
// lines and "#" comments left out.
func Parse(data []byte) []Line {
	var lines []Line

	for i, raw := range strings.Split(string(data), "\n") {
		id, _, _ := strings.Cut(raw, "#")
		id = strings.TrimSpace(id)

		if id == "" {
			continue
		}

		hex := CanonicalHex(id)
		lines = append(lines, Line{Number: i + 1, ID: id, Hex: hex, Kind: kindOf(hex)})
	}

	return lines
}

// CanonicalHex returns id as upper-case hex without "0x", spaces or a trailing
// "!", or an empty string when id is not hex at all.
func CanonicalHex(id string) string {
	s := strings.TrimRight(strings.TrimSpace(id), "! ")
	s = strings.ReplaceAll(s, " ", "")
	s = strings.TrimPrefix(strings.TrimPrefix(s, "0x"), "0X")

	if len(s) < shortKeyID {
		return ""
	}

	for _, c := range s {
		if !strings.ContainsRune("0123456789abcdefABCDEF", c) {
			return ""
		}
	}

	return strings.ToUpper(s)
}

func kindOf(hex string) Kind {
	switch len(hex) {
	case 0:
		return UserID
	case fingerprintV4, fingerprintV6:
		return Fingerprint
	case longKeyID:
		return LongKeyID
	case shortKeyID:
		return ShortKeyID
	default:
		return BadHex
	}
}

// MatchesHex reports whether a hex line names a key with the given
// fingerprint or key ID, both upper-case hex. A key ID line matches the end
// of a fingerprint, the way gpg resolves it.
func (l Line) MatchesHex(fingerprint string) bool {
	return l.Hex != "" && (fingerprint == l.Hex || strings.HasSuffix(fingerprint, l.Hex))
}

// MatchesUserID reports whether a user ID line names a key with the given
// user ID, with gpg's rules: "<a@b>" and a bare address match that exact
// email, "@b" matches part of an email, and anything else is a
// case-insensitive part of the user ID.
func (l Line) MatchesUserID(userID string) bool {
	if l.Kind != UserID {
		return false
	}

	id := strings.ToLower(l.ID)

	if wanted, exact := emailPattern(id); wanted != "" {
		email := emailOf(userID)
		if email == "" {
			return false
		}

		if exact {
			return email == wanted
		}

		return strings.Contains(email, wanted)
	}

	return strings.Contains(strings.ToLower(userID), id)
}

// emailPattern returns the email a lower-case ID asks for, and whether it
// must match exactly; it returns "" when the ID is no email pattern.
func emailPattern(id string) (string, bool) {
	switch {
	case strings.HasPrefix(id, "<") && strings.HasSuffix(id, ">"):
		return strings.TrimSpace(id[1 : len(id)-1]), true
	case strings.HasPrefix(id, "@"):
		return id, false
	case strings.Contains(id, "@") && !strings.Contains(id, " "):
		return id, true
	default:
		return "", false
	}
}

// emailOf returns the lower-case email of a user ID such as
// "Name (comment) <a@b>", or an empty string when it has none.
func emailOf(userID string) string {
	addr, err := mail.ParseAddress(userID)
	if err == nil {
		return strings.ToLower(addr.Address)
	}

	if start, end := strings.LastIndex(userID, "<"), strings.LastIndex(userID, ">"); start >= 0 && end > start {
		return strings.ToLower(strings.TrimSpace(userID[start+1 : end]))
	}

	if strings.Contains(userID, "@") && !strings.Contains(userID, " ") {
		return strings.ToLower(userID)
	}

	return ""
}
