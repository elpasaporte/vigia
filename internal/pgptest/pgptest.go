// Package pgptest makes throwaway OpenPGP keys and messages for tests. Keys
// are made fresh in every test run and never written outside a temp folder.
package pgptest

import (
	"bytes"
	"encoding/hex"
	"math"
	"strings"
	"testing"
	"time"

	"github.com/ProtonMail/go-crypto/openpgp"
	"github.com/ProtonMail/go-crypto/openpgp/armor"
	"github.com/ProtonMail/go-crypto/openpgp/packet"
)

// Options change how a key is made.
type Options struct {
	// Created is the key's creation time; zero means now.
	Created time.Time
	// Lifetime is how long the key is valid; zero means it does not expire.
	Lifetime time.Duration
}

// Key makes a v4 Ed25519 key with a Curve25519 encryption subkey, as
// `gpg --quick-gen-key` makes by default. The name has no email address.
func Key(t *testing.T, name string, opts Options) *openpgp.Entity {
	t.Helper()

	config := &packet.Config{
		Algorithm:       packet.PubKeyAlgoEdDSA,
		Curve:           packet.Curve25519,
		KeyLifetimeSecs: uint32(min(opts.Lifetime/time.Second, math.MaxUint32)), //nolint:gosec // clamped to uint32 above
	}

	if !opts.Created.IsZero() {
		config.Time = func() time.Time { return opts.Created }
	}

	e, err := openpgp.NewEntity(name, "", "", config)
	if err != nil {
		t.Fatalf("making key %s: %v", name, err)
	}

	return e
}

// Revoke adds a revocation signature to the key.
func Revoke(t *testing.T, e *openpgp.Entity) {
	t.Helper()

	must(t, e.RevokeKey(packet.KeySuperseded, "replaced", nil))
}

// Public returns the key as armored public key, the way gopass exports it
// into .public-keys.
func Public(t *testing.T, e *openpgp.Entity) []byte {
	t.Helper()

	var buf bytes.Buffer

	w, err := armor.Encode(&buf, openpgp.PublicKeyType, nil)
	if err != nil {
		t.Fatal(err)
	}

	must(t, e.Serialize(w))

	must(t, w.Close())

	return buf.Bytes()
}

// Secret returns the key with its secret parts, binary, as
// `gpg --export-secret-keys` would; tests use it to show vigia refuses it.
func Secret(t *testing.T, e *openpgp.Entity) []byte {
	t.Helper()

	var buf bytes.Buffer

	must(t, e.SerializePrivate(&buf, nil))

	return buf.Bytes()
}

// Encrypt encrypts plaintext for the recipients as a binary message, the
// format gopass writes to *.gpg files.
func Encrypt(t *testing.T, plaintext string, to ...*openpgp.Entity) []byte {
	t.Helper()

	var buf bytes.Buffer

	w, err := openpgp.Encrypt(&buf, to, nil, nil, nil)
	if err != nil {
		t.Fatalf("encrypting: %v", err)
	}

	_, err = w.Write([]byte(plaintext))
	must(t, err)

	must(t, w.Close())

	return buf.Bytes()
}

// EncryptSymmetric encrypts plaintext with a passphrase, which gopass never
// does; tests use it to show vigia refuses it.
func EncryptSymmetric(t *testing.T, plaintext string) []byte {
	t.Helper()

	var buf bytes.Buffer

	w, err := openpgp.SymmetricallyEncrypt(&buf, []byte("throwaway"), nil, nil)
	if err != nil {
		t.Fatal(err)
	}

	_, err = w.Write([]byte(plaintext))
	must(t, err)

	must(t, w.Close())

	return buf.Bytes()
}

// Fingerprint returns the key's fingerprint as gopass writes it into .gpg-id:
// 40 upper-case hex digits.
func Fingerprint(e *openpgp.Entity) string {
	return strings.ToUpper(hex.EncodeToString(e.PrimaryKey.Fingerprint))
}

// must fails the test on an error.
func must(t *testing.T, err error) {
	t.Helper()

	if err != nil {
		t.Fatal(err)
	}
}
