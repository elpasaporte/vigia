// Package secret finds text that looks like a private key in a file.
package secret

import (
	"bytes"
	"regexp"
)

// Hit is a line that looks like the start of a secret.
type Hit struct {
	// Line is 1-based.
	Line int
	// Kind names what was found, such as "OpenPGP" or "age". It never holds
	// the file's content.
	Kind string
}

// pemHeader matches every PEM and OpenPGP armor header of a private key:
// "PRIVATE KEY", "RSA PRIVATE KEY", "OPENSSH PRIVATE KEY", "ENCRYPTED PRIVATE
// KEY", "PGP PRIVATE KEY BLOCK" and the rest.
var pemHeader = regexp.MustCompile(`-----BEGIN ((?:[A-Z0-9]+ )*)PRIVATE KEY( BLOCK)?-----`)

// ageKey matches an age identity, the secret half of an age key pair.
var ageKey = regexp.MustCompile(`AGE-SECRET-KEY-1[QPZRY9X8GF2TVDW0S3JN54KHCE6MUA7L]{58}`)

// Find returns the lines of data that look like the start of a private key.
func Find(data []byte) []Hit {
	var hits []Hit

	for i, line := range bytes.Split(data, []byte("\n")) {
		if m := pemHeader.FindSubmatch(line); m != nil {
			hits = append(hits, Hit{Line: i + 1, Kind: kindOf(m)})
		} else if ageKey.Match(line) {
			hits = append(hits, Hit{Line: i + 1, Kind: "age"})
		}
	}

	return hits
}

func kindOf(match [][]byte) string {
	prefix := string(bytes.TrimSpace(match[1]))

	switch prefix {
	case "PGP":
		return "OpenPGP"
	case "":
		return "PKCS #8"
	default:
		return prefix
	}
}
