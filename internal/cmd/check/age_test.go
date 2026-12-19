package check_test

import (
	"errors"
	"strings"
	"testing"

	"filippo.io/age/plugin"

	"github.com/elpasaporte/vigia/internal/agetest"
	"github.com/elpasaporte/vigia/internal/cmd/check"
)

func ageRecipients(lines ...string) []byte {
	return []byte(strings.Join(lines, "\n") + "\n")
}

func TestCheckAge(t *testing.T) {
	t.Parallel()

	alice := agetest.Hybrid(t)
	bob, carol, dave := agetest.X25519(t), agetest.X25519(t), agetest.X25519(t)

	// base is a clean age store: two X25519 keys at the root, and a folder
	// for a post-quantum key only. age refuses to mix the two kinds.
	base := func() map[string][]byte {
		return map[string][]byte{
			".age-recipients":       ageRecipients("# the laptops", bob.Recipient().String(), carol.Recipient().String()),
			"web/example.age":       agetest.Encrypt(t, bob.Recipient(), carol.Recipient()),
			"mail/work.age":         agetest.Encrypt(t, carol.Recipient(), bob.Recipient()),
			"alice/.age-recipients": ageRecipients(alice.Recipient().String()),
			"alice/bank.age":        agetest.Encrypt(t, alice.Recipient()),
			".gitattributes":        []byte("*.age diff=age\n"),
			"config":                []byte("[core]\n"),
		}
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
			want:   []string{"vigia: 7 files checked (3 entries), 0 errors, 0 warnings."},
		},
		{
			name: "entry missing a recipient",
			change: func(f map[string][]byte) {
				f["web/example.age"] = agetest.Encrypt(t, bob.Recipient())
			},
			want: []string{
				"web/example.age: error [recipients] encrypted for 1 X25519 recipients, but .age-recipients names 2",
			},
			fail: true,
		},
		{
			name: "entry for a recipient of another kind",
			change: func(f map[string][]byte) {
				f["alice/bank.age"] = agetest.Encrypt(t, bob.Recipient())
			},
			want: []string{
				"alice/bank.age: error [recipients] encrypted for 0 mlkem768x25519 recipients, " +
					"but alice/.age-recipients names 1",
				"alice/bank.age: warning [recipients] encrypted for 1 more recipients (X25519) than alice/.age-recipients names",
			},
			fail: true,
		},
		{
			name: "entry with an extra recipient",
			change: func(f map[string][]byte) {
				f["web/example.age"] = agetest.Encrypt(t, bob.Recipient(), carol.Recipient(), dave.Recipient())
			},
			want: []string{
				"web/example.age: warning [recipients] encrypted for 1 more recipients (X25519) than .age-recipients names",
			},
		},
		{
			name: "an extra recipient fails in strict mode",
			change: func(f map[string][]byte) {
				f["web/example.age"] = agetest.Encrypt(t, bob.Recipient(), carol.Recipient(), dave.Recipient())
			},
			args: []string{"--strict"},
			want: []string{"encrypted for 1 more recipients"},
			fail: true,
		},
		{
			name: "entry that is not encrypted",
			change: func(f map[string][]byte) {
				f["web/plain.age"] = []byte("hunter2\n")
				f["web/passphrase.age"] = agetest.Encrypt(t, agetest.Passphrase(t))
				f["web/cut.age"] = f["web/example.age"][:40]
			},
			want: []string{
				"web/plain.age: error [recipients] not a file encrypted with age: not age data",
				"web/passphrase.age: error [recipients] encrypted with a passphrase",
				"web/cut.age: error [recipients] not a file encrypted with age: a broken age header",
			},
			fail: true,
		},
		{
			name: "entry without an .age-recipients",
			change: func(f map[string][]byte) {
				delete(f, ".age-recipients")
			},
			want: []string{"web/example.age: error [recipients] no .age-recipients in this folder or above it"},
			fail: true,
		},
		{
			name: "recipient lines that are not recipients",
			change: func(f map[string][]byte) {
				f["old/.age-recipients"] = ageRecipients(
					bob.Recipient().String(), "someone@example.com", bob.Recipient().String(), "github:someone")
			},
			want: []string{
				"old/.age-recipients:2: error [age-recipients] not a recipient that age can encrypt to",
				"old/.age-recipients:3: warning [age-recipients] repeats the recipient of line 1",
				"old/.age-recipients:4: warning [age-recipients] names the SSH keys of a GitHub account",
			},
			fail: true,
		},
		{
			name: "post-quantum and classic recipients in one list",
			change: func(f map[string][]byte) {
				f["mixed/.age-recipients"] = ageRecipients(bob.Recipient().String(), alice.Recipient().String())
			},
			want: []string{
				"mixed/.age-recipients:2: error [age-recipients] a post-quantum recipient in a list with a classic one (line 1)",
			},
			fail: true,
		},
		{
			name: "empty recipient list",
			change: func(f map[string][]byte) {
				f["empty/.age-recipients"] = []byte("# nobody\n")
			},
			want: []string{"empty/.age-recipients: error [age-recipients] names no recipient"},
			fail: true,
		},
		{
			name: "a plugin recipient of an unknown kind takes any stanza",
			change: func(f map[string][]byte) {
				f["hw/.age-recipients"] = ageRecipients(plugin.EncodeRecipient("fido2-hmac", []byte("only bytes")))
				f["hw/a.age"] = agetest.Encrypt(t, carol.Recipient())
				f["hw/b.age"] = agetest.Encrypt(t, carol.Recipient(), bob.Recipient())
			},
			want: []string{
				"hw/b.age: warning [recipients] encrypted for 1 more recipients (X25519) than hw/.age-recipients names",
				"0 errors, 1 warning",
			},
		},
		{
			name: "hardware keys, as the Secure Enclave of a Mac has",
			change: func(f map[string][]byte) {
				mac, phone := agetest.TaggedHybrid(t), agetest.TaggedHybrid(t)
				f["hw/.age-recipients"] = ageRecipients(mac.String(), phone.String())
				f["hw/a.age"] = agetest.Encrypt(t, mac, phone)
				f["old/.age-recipients"] = ageRecipients(agetest.Tagged(t).String())
				f["old/a.age"] = agetest.Encrypt(t, agetest.Tagged(t))
			},
			want: []string{"vigia: 11 files checked (5 entries), 0 errors, 0 warnings."},
		},
		{
			name: "an entry that a new hardware key cannot read",
			change: func(f map[string][]byte) {
				mac, phone := agetest.TaggedHybrid(t), agetest.TaggedHybrid(t)
				f["hw/.age-recipients"] = ageRecipients(mac.String(), phone.String())
				f["hw/a.age"] = agetest.Encrypt(t, mac)
			},
			want: []string{
				"hw/a.age: error [recipients] encrypted for 1 mlkem768p256tagv2 recipients, but hw/.age-recipients names 2",
			},
			fail: true,
		},
		{
			name: "an age identity in a file",
			change: func(f map[string][]byte) {
				f["keys.txt"] = []byte("# created\n" + dave.String() + "\n")
			},
			args: []string{allowFlag, "keys.txt"},
			want: []string{"keys.txt:2: error [secrets] looks like a private key (age)"},
			fail: true,
		},
		{
			name: "a GnuPG entry in an age store",
			change: func(f map[string][]byte) {
				f["web/old.gpg"] = []byte("hunter2\n")
			},
			want: []string{"web/old.gpg: error [recipients] not a message encrypted to public keys"},
			fail: true,
		},
	}

	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()

			files := base()
			c.change(files)

			out, _, err := run(t, store(t, files), c.args...)

			if c.fail != errors.Is(err, check.ErrFailed) || (err != nil && !errors.Is(err, check.ErrFailed)) {
				t.Errorf("error = %v, want failure %v\n%s", err, c.fail, out)
			}

			for _, w := range c.want {
				if !strings.Contains(out, w) {
					t.Errorf("output lacks %q:\n%s", w, out)
				}
			}
		})
	}
}
