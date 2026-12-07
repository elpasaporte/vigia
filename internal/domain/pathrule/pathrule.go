// Package pathrule decides which plaintext files a store may hold.
package pathrule

import (
	"fmt"
	"path"
	"strings"
)

// Defaults are the plaintext files a gopass store holds by design: the
// recipient lists, the exported public keys, gopass's own folder (its
// `gopass create` templates), passwords-droid's folder icons, and the files
// a Git repository on GitHub usually has.
func Defaults() []string {
	return []string{
		".gpg-id",
		".public-keys/**",
		".gopass/**",
		".icons.json",
		".gitattributes",
		".gitignore",
		".github/**",
		"README",
		"README.*",
		"LICENSE",
		"LICENSE.*",
	}
}

// Rules is a list of patterns. A pattern without "/" matches a file's base
// name in any folder; a pattern with "/" matches the path from the store
// root; a pattern that ends in "/**" matches everything under that folder.
// "*", "?" and "[...]" work as in path.Match and never cross a "/".
type Rules struct {
	patterns []string
}

// New checks the patterns and returns the rules.
func New(patterns []string) (Rules, error) {
	clean := make([]string, 0, len(patterns))

	for _, p := range patterns {
		p = strings.TrimPrefix(strings.TrimSpace(p), "/")
		if p == "" {
			continue
		}

		_, err := path.Match(strings.TrimSuffix(p, "/**"), "")
		if err != nil {
			return Rules{}, fmt.Errorf("pattern %q: %w", p, err)
		}

		clean = append(clean, p)
	}

	return Rules{patterns: clean}, nil
}

// Match reports whether the slash-separated path, relative to the store root,
// matches one of the rules.
func (r Rules) Match(name string) bool {
	for _, p := range r.patterns {
		if matchOne(p, name) {
			return true
		}
	}

	return false
}

func matchOne(pattern, name string) bool {
	if dir, ok := strings.CutSuffix(pattern, "/**"); ok {
		for d := path.Dir(name); d != "."; d = path.Dir(d) {
			if ok, _ := path.Match(dir, d); ok {
				return true
			}
		}

		return false
	}

	if !strings.Contains(pattern, "/") {
		name = path.Base(name)
	}

	ok, _ := path.Match(pattern, name)

	return ok
}
