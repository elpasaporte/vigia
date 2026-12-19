// Package agerecipients reads an .age-recipients file, the recipient list of
// a gopass store that encrypts with age, and says what kind each line is.
package agerecipients

import "strings"

// Kind is what an .age-recipients line names.
type Kind int

const (
	// Invalid is a line that is no recipient age can encrypt to.
	Invalid Kind = iota
	// Native is an X25519 recipient, "age1…".
	Native
	// Hybrid is a post-quantum recipient, "age1pq1…".
	Hybrid
	// Tagged is a P-256 recipient of a hardware key, "age1tag1…".
	Tagged
	// TaggedHybrid is a post-quantum recipient of a hardware key,
	// "age1tagpq1…".
	TaggedHybrid
	// Plugin is a recipient of an age plugin, "age1<plugin>1…".
	Plugin
	// SSHEd25519 is an "ssh-ed25519" public key.
	SSHEd25519
	// SSHRSA is an "ssh-rsa" public key.
	SSHRSA
	// GitHub is "github:<user>": the SSH keys of a GitHub account when the
	// entry is encrypted, which the list does not pin.
	GitHub
)

const (
	nativeHRP    = "age"
	pluginPrefix = "age1"
	githubPrefix = "github:"
	sshEd25519   = "ssh-ed25519"
	sshRSA       = "ssh-rsa"
	pivP256      = "piv-p256"
)

// Line is one recipient of an .age-recipients file.
type Line struct {
	// Number is the 1-based line number in the file.
	Number int
	// ID is the line without surrounding space.
	ID string
	// Kind is what the ID names.
	Kind Kind
	// Plugin is the plugin's name for a Plugin line, such as "se".
	Plugin string
}

// Parse returns the recipients of an .age-recipients file: one per line, with
// blank lines and lines that start with "#" left out, as age reads it.
func Parse(data []byte) []Line {
	var lines []Line

	for i, raw := range strings.Split(string(data), "\n") {
		id := strings.TrimSpace(raw)
		if id == "" || strings.HasPrefix(id, "#") {
			continue
		}

		kind, plugin := kindOf(id)
		lines = append(lines, Line{Number: i + 1, ID: id, Kind: kind, Plugin: plugin})
	}

	return lines
}

func kindOf(id string) (Kind, string) {
	switch {
	case strings.HasPrefix(id, sshEd25519+" "):
		return SSHEd25519, ""
	case strings.HasPrefix(id, sshRSA+" "):
		return SSHRSA, ""
	case strings.HasPrefix(id, githubPrefix) && len(id) > len(githubPrefix):
		return GitHub, ""
	}

	hrp, ok := bech32HRP(id)
	if !ok {
		return Invalid, ""
	}

	if hrp == nativeHRP {
		return Native, ""
	}

	plugin, ok := strings.CutPrefix(hrp, pluginPrefix)
	if !ok || plugin == "" {
		return Invalid, ""
	}

	if kind, native := nativePlugins()[plugin]; native {
		return kind, ""
	}

	return Plugin, plugin
}

// nativePlugins are the recipients that have the form of a plugin's, but
// that age encrypts to itself.
func nativePlugins() map[string]Kind {
	return map[string]Kind{"pq": Hybrid, "tag": Tagged, "tagpq": TaggedHybrid}
}

// Stanza returns the type of the stanza an age file has for this recipient,
// or "" when vigia does not know it (a plugin of its own format, or the keys
// of a GitHub account).
func (l Line) Stanza() string {
	// age-plugin-se and age-plugin-yubikey write the same stanza.
	if l.Kind == Plugin && (l.Plugin == "se" || l.Plugin == "yubikey") {
		return pivP256
	}

	return map[Kind]string{
		Native:       "X25519",
		Hybrid:       "mlkem768x25519",
		Tagged:       "p256tagv2",
		TaggedHybrid: "mlkem768p256tagv2",
		SSHEd25519:   sshEd25519,
		SSHRSA:       sshRSA,
	}[l.Kind]
}

const (
	bech32Charset  = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
	bech32Checksum = 6
)

// bech32HRP checks s as Bech32 (BIP 173, with no length limit, as age writes
// it) and returns its human-readable part in lower case.
func bech32HRP(s string) (string, bool) {
	if s != strings.ToLower(s) && s != strings.ToUpper(s) {
		return "", false
	}

	s = strings.ToLower(s)

	sep := strings.LastIndex(s, "1")
	if sep < 1 || len(s)-sep-1 < bech32Checksum {
		return "", false
	}

	hrp := s[:sep]

	values, ok := bech32Values(hrp, s[sep+1:])

	return hrp, ok && bech32Polymod(values) == 1
}

// bech32Values returns what the checksum of a Bech32 string covers: the
// prefix, expanded as BIP 173 says, and the five-bit value of each character
// after it.
func bech32Values(hrp, data string) ([]byte, bool) {
	values := make([]byte, 0, 2*len(hrp)+1+len(data))

	for _, c := range []byte(hrp) {
		if c < '!' || c > '~' {
			return nil, false
		}

		values = append(values, c>>5) //nolint:mnd // the high bits of the character
	}

	values = append(values, 0)

	for _, c := range []byte(hrp) {
		values = append(values, c&31) //nolint:mnd // the low five bits of the character
	}

	for _, c := range []byte(data) {
		v := strings.IndexByte(bech32Charset, c)
		if v < 0 {
			return nil, false
		}

		values = append(values, byte(v)) //nolint:gosec // v is an index into the 32 characters of the alphabet
	}

	return values, true
}

func bech32Polymod(values []byte) uint32 {
	generators := [...]uint32{0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3}
	chk := uint32(1)

	for _, v := range values {
		top := chk >> 25                     //nolint:mnd // BIP 173
		chk = (chk&0x1ffffff)<<5 ^ uint32(v) //nolint:mnd // BIP 173

		for i, g := range generators {
			if top>>i&1 == 1 {
				chk ^= g
			}
		}
	}

	return chk
}
