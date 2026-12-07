package secret_test

import (
	"strings"
	"testing"

	"github.com/elpasaporte/vigia/internal/domain/secret"
)

// header builds a private key header at run time, so this file does not
// itself look like one to a scanner.
func header(kind string) string {
	return "-----BEGIN " + kind + "PRIVATE KEY" + "-----"
}

func TestFind(t *testing.T) {
	t.Parallel()

	cases := []struct {
		text string
		line int
		kind string
	}{
		{"a\n" + strings.TrimSuffix(header("PGP "), "-----") + " BLOCK-----\n", 2, "OpenPGP"},
		{header("OPENSSH "), 1, "OPENSSH"},
		{header("RSA "), 1, "RSA"},
		{header("ENCRYPTED "), 1, "ENCRYPTED"},
		{header(""), 1, "PKCS #8"},
		{"x\ny\nAGE-SECRET-KEY-1" + strings.Repeat("Q", 58), 3, "age"},
		{"-----BEGIN PGP PUBLIC KEY BLOCK-----", 0, ""},
		{"password: hunter2", 0, ""},
	}

	for _, c := range cases {
		hits := secret.Find([]byte(c.text))

		if c.line == 0 {
			if len(hits) != 0 {
				t.Errorf("Find(%q) = %+v, want nothing", c.text, hits)
			}

			continue
		}

		if len(hits) != 1 || hits[0].Line != c.line || hits[0].Kind != c.kind {
			t.Errorf("Find(%q) = %+v, want line %d kind %q", c.text, hits, c.line, c.kind)
		}
	}
}
