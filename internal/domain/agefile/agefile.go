// Package agefile reads the header of an age file: the kinds of recipient it
// is encrypted for. It never reads the payload, and it needs no key.
package agefile

import (
	"bytes"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
)

// Scrypt is the stanza type of a file encrypted with a passphrase.
const Scrypt = "scrypt"

const (
	intro        = "age-encryption.org/v1"
	stanzaPrefix = "-> "
	footerPrefix = "---"
	armorHeader  = "-----BEGIN AGE ENCRYPTED FILE-----"
	armorFooter  = "-----END AGE ENCRYPTED FILE-----"
	greaseSuffix = "-grease"
	bodyColumns  = 64
)

// ErrNotAge means the data does not start as an age file does.
var ErrNotAge = errors.New("not age data")

// ErrHeader means the data starts as an age file, but its header is broken.
var ErrHeader = errors.New("a broken age header")

// StanzaTypes returns the type of each recipient stanza in the header of an
// age file, binary or armored, in the file's order: "X25519",
// "mlkem768x25519", "p256tagv2", "scrypt" and so on. The stanzas that age
// implementations add at random to keep parsers honest ("…-grease") are left
// out. age does not say who a stanza is for, only its kind.
func StanzaTypes(data []byte) ([]string, error) {
	data, err := dearmor(data)
	if err != nil {
		return nil, err
	}

	line, rest, found := bytes.Cut(data, []byte("\n"))
	if !found || string(line) != intro {
		return nil, ErrNotAge
	}

	return stanzas(rest)
}

// stanzas reads the header after its first line, up to the closing line.
func stanzas(rest []byte) ([]string, error) {
	var types []string

	inStanza := false

	for {
		line, after, found := bytes.Cut(rest, []byte("\n"))
		if !found {
			return nil, fmt.Errorf("%w: it has no closing line", ErrHeader)
		}

		if bytes.HasPrefix(line, []byte(footerPrefix)) {
			if len(types) == 0 {
				return nil, fmt.Errorf("%w: it names no recipient", ErrHeader)
			}

			return types, nil
		}

		kind, err := stanzaType(line, inStanza)
		if err != nil {
			return nil, err
		}

		rest = after
		inStanza = true

		if kind != "" && !strings.HasSuffix(kind, greaseSuffix) {
			types = append(types, kind)
		}
	}
}

// stanzaType returns the type a header line gives a new stanza, or "" for a
// line of the body of the stanza before it; inStanza says there is one.
func stanzaType(line []byte, inStanza bool) (string, error) {
	text, isStanza := strings.CutPrefix(string(line), stanzaPrefix)
	if !isStanza {
		if len(line) > bodyColumns || !inStanza && len(line) > 0 {
			return "", fmt.Errorf("%w: a line is not part of a recipient", ErrHeader)
		}

		return "", nil
	}

	kind, _, _ := strings.Cut(text, " ")
	if kind == "" {
		return "", fmt.Errorf("%w: a recipient has no type", ErrHeader)
	}

	return kind, nil
}

// dearmor returns the binary age file inside an armored one, and binary data
// as it is.
func dearmor(data []byte) ([]byte, error) {
	armored, isArmored := bytes.CutPrefix(bytes.TrimLeft(data, " \t\r\n"), []byte(armorHeader))
	if !isArmored {
		return data, nil
	}

	body, _, found := bytes.Cut(armored, []byte(armorFooter))
	if !found {
		return nil, fmt.Errorf("%w: the armor has no end", ErrHeader)
	}

	decoded, err := base64.StdEncoding.DecodeString(strings.Join(strings.Fields(string(body)), ""))
	if err != nil {
		return nil, fmt.Errorf("%w: the armor is not base64", ErrHeader)
	}

	return decoded, nil
}
