package check_test

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ProtonMail/go-crypto/openpgp"
	"github.com/urfave/cli/v3"

	"github.com/elpasaporte/vigia/internal/cmd/check"
	"github.com/elpasaporte/vigia/internal/pgptest"
)

const (
	day       = 24 * time.Hour
	clean     = "0 errors, 0 warnings"
	allowFlag = "--allow"
)

// keys are made once per test run; none of them is ever written outside a
// temp folder.
type keys struct {
	alice, bob, carol *openpgp.Entity
	expired, expiring *openpgp.Entity
	revoked           *openpgp.Entity

	// public holds each key's export by fingerprint, and aliceSecret
	// Alice's secret key export. They are made once, before the parallel
	// cases, because go-crypto signs again while it serializes.
	public      map[string][]byte
	aliceSecret []byte
}

func makeKeys(t *testing.T) keys {
	t.Helper()

	revoked := pgptest.Key(t, "Revoked", pgptest.Options{})
	pgptest.Revoke(t, revoked)

	k := keys{
		alice:    pgptest.Key(t, "Alice", pgptest.Options{}),
		bob:      pgptest.Key(t, "Bob", pgptest.Options{}),
		carol:    pgptest.Key(t, "Carol", pgptest.Options{}),
		expired:  pgptest.Key(t, "Expired", pgptest.Options{Created: time.Now().Add(-40 * day), Lifetime: 30 * day}),
		expiring: pgptest.Key(t, "Expiring", pgptest.Options{Lifetime: 10 * day}),
		revoked:  revoked,
		public:   map[string][]byte{},
	}

	for _, e := range []*openpgp.Entity{k.alice, k.bob, k.carol, k.expired, k.expiring, k.revoked} {
		k.public[pgptest.Fingerprint(e)] = pgptest.Public(t, e)
	}

	k.aliceSecret = pgptest.Secret(t, k.alice)

	return k
}

// store writes files into a temp folder laid out as gopass lays out a store.
func store(t *testing.T, files map[string][]byte) string {
	t.Helper()

	dir := t.TempDir()

	for name, data := range files {
		full := filepath.Join(dir, filepath.FromSlash(name))

		err := os.MkdirAll(filepath.Dir(full), 0o700)
		if err != nil {
			t.Fatal(err)
		}

		err = os.WriteFile(full, data, 0o600)
		if err != nil {
			t.Fatal(err)
		}
	}

	return dir
}

// gpgID writes a .gpg-id the way gopass does: one fingerprint per line.
func gpgID(ids ...string) []byte {
	return []byte(strings.Join(ids, "\n") + "\n")
}

// exportKeys puts each key into .public-keys/<fingerprint>, as gopass's
// core.exportkeys does.
func (k keys) export(files map[string][]byte, entities ...*openpgp.Entity) {
	for _, e := range entities {
		fingerprint := pgptest.Fingerprint(e)
		files[".public-keys/"+fingerprint] = k.public[fingerprint]
	}
}

// run runs vigia's check command and returns its text output, its summary
// and its error.
func run(t *testing.T, dir string, args ...string) (string, string, error) {
	t.Helper()

	var out strings.Builder

	summary := filepath.Join(t.TempDir(), "summary.md")
	root := &cli.Command{Name: "vigia", Writer: &out, Commands: []*cli.Command{check.Command()}}

	argv := append([]string{"vigia", "check", "--format", "text", "--summary", summary, "--store", dir}, args...)
	err := root.Run(context.Background(), argv)

	data, readErr := os.ReadFile(filepath.Clean(summary))
	if readErr != nil && !errors.Is(readErr, os.ErrNotExist) {
		t.Fatal(readErr)
	}

	return out.String(), string(data), err
}

func TestCheck(t *testing.T) {
	t.Parallel()

	k := makeKeys(t)
	alice, bob, carol := pgptest.Fingerprint(k.alice), pgptest.Fingerprint(k.bob), pgptest.Fingerprint(k.carol)

	// base is a clean store with two recipients at the root and a folder
	// shared with Alice only.
	base := func() map[string][]byte {
		files := map[string][]byte{
			".gpg-id":                 gpgID(alice, bob),
			"web/example.gpg":         pgptest.Encrypt(t, "pw\nuser: a", k.alice, k.bob),
			"mail/work.gpg":           pgptest.Encrypt(t, "pw", k.bob, k.alice),
			"alice/.gpg-id":           gpgID("# Alice's own folder", alice),
			"alice/bank.gpg":          pgptest.Encrypt(t, "pw", k.alice),
			".gitattributes":          []byte("*.gpg diff=gpg\n"),
			".icons.json":             []byte("{}\n"),
			"README.md":               []byte("# store\n"),
			".gopass/create/web.yml":  []byte("---\npriority: 0\n"),
			".git/config":             []byte("[core]\n"),
			".github/workflows/x.yml": []byte("name: x\n"),
		}
		k.export(files, k.alice, k.bob, k.carol)

		return files
	}

	cases := []struct {
		name   string
		change func(files map[string][]byte)
		args   []string
		want   []string
		fail   bool
	}{
		{
			name:   "clean store",
			change: func(map[string][]byte) {},
			want:   []string{"vigia: 13 files checked (3 entries), 0 errors, 0 warnings."},
		},
		{
			name: "gopass 1.17 long key IDs",
			change: func(f map[string][]byte) {
				f[".gpg-id"] = gpgID("0x"+alice[24:], "0x"+bob[24:])
				f[".public-keys/0x"+alice[24:]] = f[".public-keys/"+alice]
				f[".public-keys/0x"+bob[24:]] = f[".public-keys/"+bob]
				delete(f, ".public-keys/"+alice)
				delete(f, ".public-keys/"+bob)
			},
			want: []string{clean},
		},
		{
			name: "entry missing a recipient",
			change: func(f map[string][]byte) {
				f["web/example.gpg"] = pgptest.Encrypt(t, "pw", k.alice)
			},
			want: []string{"web/example.gpg: error [recipients] not encrypted for " + bob + ", which .gpg-id:2 names"},
			fail: true,
		},
		{
			name: "entry with an extra recipient",
			change: func(f map[string][]byte) {
				f["alice/bank.gpg"] = pgptest.Encrypt(t, "pw", k.alice, k.carol)
			},
			want: []string{
				"alice/bank.gpg: warning [recipients] also encrypted for " + carol + ", which alice/.gpg-id does not name",
			},
		},
		{
			name: "an extra recipient fails in strict mode",
			change: func(f map[string][]byte) {
				f["alice/bank.gpg"] = pgptest.Encrypt(t, "pw", k.alice, k.bob)
			},
			args: []string{"--strict"},
			want: []string{"also encrypted for " + bob},
			fail: true,
		},
		{
			name: "an unknown extra recipient",
			change: func(f map[string][]byte) {
				delete(f, ".public-keys/"+carol)
				f["alice/bank.gpg"] = pgptest.Encrypt(t, "pw", k.alice, k.carol)
			},
			want: []string{"also encrypted for key ID", "which alice/.gpg-id does not name and .public-keys/ does not hold"},
		},
		{
			name: "recipient without an exported key",
			change: func(f map[string][]byte) {
				delete(f, ".public-keys/"+bob)
				f["web/example.gpg"] = pgptest.Encrypt(t, "pw", k.alice)
			},
			want: []string{
				".gpg-id:2: error [keys] no key in .public-keys/ matches",
				"web/example.gpg: error [recipients] encrypted for 1 keys, but .gpg-id names 2 recipients",
			},
			fail: true,
		},
		{
			name: "entry that is not encrypted",
			change: func(f map[string][]byte) {
				f["web/plain.gpg"] = []byte("hunter2\n")
				f["web/symmetric.gpg"] = pgptest.EncryptSymmetric(t, "pw")
			},
			want: []string{
				"web/plain.gpg: error [recipients] not a message encrypted to public keys: not OpenPGP data",
				"web/symmetric.gpg: error [recipients] not a message encrypted to public keys: it is encrypted with a passphrase",
			},
			fail: true,
		},
		{
			name: "entry without a .gpg-id",
			change: func(f map[string][]byte) {
				delete(f, ".gpg-id")
			},
			want: []string{"web/example.gpg: error [recipients] no .gpg-id in this folder or above it"},
			fail: true,
		},
		{
			name: "plaintext file",
			change: func(f map[string][]byte) {
				f["notes/todo.txt"] = []byte("call the bank\n")
			},
			want: []string{"notes/todo.txt: error [plaintext] a plaintext file in the store"},
			fail: true,
		},
		{
			name: "allowed plaintext file",
			change: func(f map[string][]byte) {
				f["notes/todo.txt"] = []byte("call the bank\n")
			},
			args: []string{allowFlag, "notes/**"},
			want: []string{clean},
		},
		{
			name: "secret key exported as a public key",
			change: func(f map[string][]byte) {
				f[".public-keys/"+alice] = k.aliceSecret
			},
			want: []string{".public-keys/" + alice + ": error [secrets] key " + alice + " holds secret key material"},
			fail: true,
		},
		{
			name: "private key in a file",
			change: func(f map[string][]byte) {
				f["ssh/id"] = []byte("-----BEGIN OPENSSH " + "PRIVATE KEY-----\nAAAA\n")
			},
			args: []string{allowFlag, "ssh/*"},
			want: []string{"ssh/id:1: error [secrets] looks like a private key (OPENSSH)"},
			fail: true,
		},
		{
			name: "gpg-id lines that are not fingerprints",
			change: func(f map[string][]byte) {
				f["old/.gpg-id"] = gpgID("0x"+alice[24:], alice[32:], "Bob", alice)
			},
			want: []string{
				"old/.gpg-id:2: error [gpg-id] \"" + alice[32:] + "\" is a short key ID",
				"old/.gpg-id:3: error [gpg-id] \"Bob\" names a user ID",
				"old/.gpg-id:4: warning [gpg-id] names the same key as line 1",
			},
			fail: true,
		},
		{
			name: "empty gpg-id",
			change: func(f map[string][]byte) {
				f["empty/.gpg-id"] = []byte("# nobody\n")
			},
			want: []string{"empty/.gpg-id: error [gpg-id] names no recipient"},
			fail: true,
		},
		{
			name: "expired and revoked recipients",
			change: func(f map[string][]byte) {
				k.export(f, k.expired, k.revoked)
				f["team/.gpg-id"] = gpgID(pgptest.Fingerprint(k.expired), pgptest.Fingerprint(k.revoked))
			},
			want: []string{
				"team/.gpg-id:1: error [keys] recipient " + pgptest.Fingerprint(k.expired) +
					" cannot be encrypted to: it has expired",
				"team/.gpg-id:2: error [keys] recipient " + pgptest.Fingerprint(k.revoked) +
					" cannot be encrypted to: it is revoked",
			},
			fail: true,
		},
		{
			name: "recipient whose key expires soon",
			change: func(f map[string][]byte) {
				k.export(f, k.expiring)
				f["soon/.gpg-id"] = gpgID(pgptest.Fingerprint(k.expiring))
				f["soon/a.gpg"] = pgptest.Encrypt(t, "pw", k.expiring)
			},
			want: []string{"soon/.gpg-id:1: warning [keys] recipient " + pgptest.Fingerprint(k.expiring) + " expires on"},
		},
		{
			name: "a short expiry window does not warn",
			change: func(f map[string][]byte) {
				k.export(f, k.expiring)
				f["soon/.gpg-id"] = gpgID(pgptest.Fingerprint(k.expiring))
			},
			args: []string{"--expiry-days", "5"},
			want: []string{clean},
		},
	}

	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()

			files := base()
			c.change(files)

			out, summary, err := run(t, store(t, files), c.args...)

			if c.fail != errors.Is(err, check.ErrFailed) || (err != nil && !errors.Is(err, check.ErrFailed)) {
				t.Errorf("error = %v, want failure %v\n%s", err, c.fail, out)
			}

			for _, w := range c.want {
				if !strings.Contains(out, w) {
					t.Errorf("output lacks %q:\n%s", w, out)
				}
			}

			if !strings.Contains(summary, "## vigía") {
				t.Errorf("summary not written:\n%s", summary)
			}
		})
	}
}

// TestSymlinkedFolder checks a store where one folder is a symbolic link to
// another, as gopass users make for an entry with two names: the link is not
// a plaintext file, and the entries behind it are checked once, where they
// live.
func TestSymlinkedFolder(t *testing.T) {
	t.Parallel()

	k := makeKeys(t)
	alice := pgptest.Fingerprint(k.alice)

	files := map[string][]byte{
		".gpg-id":           gpgID(alice),
		"mail/password.gpg": pgptest.Encrypt(t, "pw", k.alice),
	}
	k.export(files, k.alice)
	dir := store(t, files)

	err := os.Symlink("mail", filepath.Join(dir, "mail.example.com"))
	if err != nil {
		t.Fatal(err)
	}

	out, _, err := run(t, dir)
	if err != nil {
		t.Fatalf("check failed: %v\n%s", err, out)
	}

	if !strings.Contains(out, "3 files checked (1 entry), 0 errors, 0 warnings") {
		t.Errorf("want a clean store with one entry, got:\n%s", out)
	}
}

func TestMissingStore(t *testing.T) {
	t.Parallel()

	_, _, err := run(t, filepath.Join(t.TempDir(), "absent"))
	if err == nil || errors.Is(err, check.ErrFailed) {
		t.Errorf("error = %v, want a failure to open the store", err)
	}
}

func TestBadPattern(t *testing.T) {
	t.Parallel()

	_, _, err := run(t, t.TempDir(), allowFlag, "[")
	if err == nil || !strings.Contains(err.Error(), "--allow") {
		t.Errorf("error = %v, want a bad --allow pattern", err)
	}
}
