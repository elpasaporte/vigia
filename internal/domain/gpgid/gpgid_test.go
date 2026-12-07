package gpgid_test

import (
	"testing"

	"github.com/elpasaporte/vigia/internal/domain/gpgid"
)

func TestParse(t *testing.T) {
	t.Parallel()

	data := []byte("# team\n\n" +
		"0x1234567890abcdef1234567890ABCDEF12345678  # laptop\n" +
		"0xDEADBEEFDEADBEEF\n" +
		"DEADBEEF\n" +
		"ABCDEF0123\n" +
		"alice@example.invalid\n")

	lines := gpgid.Parse(data)

	want := []struct {
		number int
		hex    string
		kind   gpgid.Kind
	}{
		{3, "1234567890ABCDEF1234567890ABCDEF12345678", gpgid.Fingerprint},
		{4, "DEADBEEFDEADBEEF", gpgid.LongKeyID},
		{5, "DEADBEEF", gpgid.ShortKeyID},
		{6, "ABCDEF0123", gpgid.BadHex},
		{7, "", gpgid.UserID},
	}

	if len(lines) != len(want) {
		t.Fatalf("Parse returned %d lines, want %d: %+v", len(lines), len(want), lines)
	}

	for i, w := range want {
		got := lines[i]
		if got.Number != w.number || got.Hex != w.hex || got.Kind != w.kind {
			t.Errorf("line %d = %+v, want number %d hex %q kind %d", i, got, w.number, w.hex, w.kind)
		}
	}
}

func TestCanonicalHex(t *testing.T) {
	t.Parallel()

	cases := map[string]string{
		"0xabcdef0123456789":   "ABCDEF0123456789",
		"ABCD EF01 2345 6789!": "ABCDEF0123456789",
		"abc":                  "",
		"not hex at all":       "",
	}

	for in, want := range cases {
		if got := gpgid.CanonicalHex(in); got != want {
			t.Errorf("CanonicalHex(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestMatchesHex(t *testing.T) {
	t.Parallel()

	fingerprint := "1234567890ABCDEF1234567890ABCDEF12345678"

	for _, id := range []string{fingerprint, "0x90ABCDEF12345678", "12345678"} {
		if !gpgid.Parse([]byte(id))[0].MatchesHex(fingerprint) {
			t.Errorf("%q does not match %s", id, fingerprint)
		}
	}

	if gpgid.Parse([]byte("0xFFFFFFFFFFFFFFFF"))[0].MatchesHex(fingerprint) {
		t.Error("an unrelated key ID matches")
	}
}

func TestMatchesUserID(t *testing.T) {
	t.Parallel()

	uid := "Alice Example (laptop) <alice@example.invalid>"

	cases := map[string]bool{
		"<alice@example.invalid>":  true,
		"alice@example.invalid":    true,
		"@example.invalid":         true,
		"alice example":            true,
		"malice@example.invalid":   false,
		"<lice@example.invalid>":   false,
		"bob":                      false,
		"0x1234567890ABCDEF":       false,
		"Alice Example (laptop) <": true,
	}

	for id, want := range cases {
		if got := gpgid.Parse([]byte(id))[0].MatchesUserID(uid); got != want {
			t.Errorf("%q matches %q = %v, want %v", id, uid, got, want)
		}
	}
}
