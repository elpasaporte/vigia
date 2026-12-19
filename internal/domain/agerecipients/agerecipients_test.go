package agerecipients_test

import (
	"strings"
	"testing"

	"filippo.io/age/plugin"

	"github.com/elpasaporte/vigia/internal/agetest"
	"github.com/elpasaporte/vigia/internal/domain/agerecipients"
)

func TestParse(t *testing.T) {
	t.Parallel()

	native := agetest.X25519(t).Recipient().String()
	point := []byte("not a real key, only bytes to encode")

	cases := []struct {
		line   string
		kind   agerecipients.Kind
		stanza string
	}{
		{native, agerecipients.Native, "X25519"},
		{strings.ToUpper(native), agerecipients.Native, "X25519"},
		{agetest.Hybrid(t).Recipient().String(), agerecipients.Hybrid, "mlkem768x25519"},
		{plugin.EncodeRecipient("tag", point), agerecipients.Tagged, "p256tagv2"},
		{plugin.EncodeRecipient("tagpq", point), agerecipients.TaggedHybrid, "mlkem768p256tagv2"},
		{plugin.EncodeRecipient("se", point), agerecipients.Plugin, "piv-p256"},
		{plugin.EncodeRecipient("yubikey", point), agerecipients.Plugin, "piv-p256"},
		{plugin.EncodeRecipient("fido2-hmac", point), agerecipients.Plugin, ""},
		{"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5 laptop", agerecipients.SSHEd25519, "ssh-ed25519"},
		{"ssh-rsa AAAAB3NzaC1yc2E", agerecipients.SSHRSA, "ssh-rsa"},
		{"github:someone", agerecipients.GitHub, ""},
		{native[:len(native)-1] + flip(native[len(native)-1]), agerecipients.Invalid, ""},
		{"AGE1" + native[4:], agerecipients.Invalid, ""},
		{"0123456789ABCDEF0123456789ABCDEF01234567", agerecipients.Invalid, ""},
		{"someone@example.com", agerecipients.Invalid, ""},
		{"github:", agerecipients.Invalid, ""},
	}

	var file strings.Builder

	file.WriteString("# the recipients\n\n")

	for _, c := range cases {
		file.WriteString("  " + c.line + "\n")
	}

	lines := agerecipients.Parse([]byte(file.String()))
	if len(lines) != len(cases) {
		t.Fatalf("got %d lines, want %d", len(lines), len(cases))
	}

	for i, c := range cases {
		got := lines[i]

		if got.ID != c.line || got.Number != i+3 {
			t.Errorf("line %d: got %q at %d", i, got.ID, got.Number)
		}

		if got.Kind != c.kind || got.Stanza() != c.stanza {
			t.Errorf("%q: kind %d and stanza %q, want %d and %q", c.line, got.Kind, got.Stanza(), c.kind, c.stanza)
		}
	}
}

// flip returns another character of the Bech32 alphabet, to break a checksum.
func flip(c byte) string {
	if c == 'q' {
		return "p"
	}

	return "q"
}
