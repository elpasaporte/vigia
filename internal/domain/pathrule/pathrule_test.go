package pathrule_test

import (
	"testing"

	"github.com/elpasaporte/vigia/internal/domain/pathrule"
)

func TestDefaults(t *testing.T) {
	t.Parallel()

	rules, err := pathrule.New(pathrule.Defaults())
	if err != nil {
		t.Fatal(err)
	}

	cases := map[string]bool{
		".gpg-id":                      true,
		"work/.gpg-id":                 true,
		".public-keys/ABCDEF":          true,
		".gopass/create/website.yml":   true,
		".icons.json":                  true,
		"config":                       true,
		"work/config":                  false,
		"README.md":                    true,
		"docs/README":                  true,
		".github/workflows/guard.yaml": true,
		"work/.public-keys/ABCDEF":     false,
		"notes.txt":                    false,
		"web/example":                  false,
		"web/example.gpg.bak":          false,
		"web/.gpg-id.orig":             false,
	}

	for name, want := range cases {
		if got := rules.Match(name); got != want {
			t.Errorf("Match(%q) = %v, want %v", name, got, want)
		}
	}
}

func TestCustom(t *testing.T) {
	t.Parallel()

	rules, err := pathrule.New([]string{"/docs/*.md", "*.txt", "assets/**", "/todo", " ", "/"})
	if err != nil {
		t.Fatal(err)
	}

	cases := map[string]bool{
		"docs/howto.md":      true,
		"docs/deep/howto.md": false,
		"a/b/notes.txt":      true,
		"assets/x/y.png":     true,
		"other/assets/y.png": false,
		"todo":               true,
		"work/todo":          false,
	}

	for name, want := range cases {
		if got := rules.Match(name); got != want {
			t.Errorf("Match(%q) = %v, want %v", name, got, want)
		}
	}
}

func TestBadPattern(t *testing.T) {
	t.Parallel()

	_, err := pathrule.New([]string{"[unclosed"})
	if err == nil {
		t.Error("New accepted a malformed pattern")
	}
}
