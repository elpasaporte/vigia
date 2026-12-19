// Package agetest makes throwaway age keys and files for tests. Keys are made
// fresh in every test run and never written anywhere.
package agetest

import (
	"bytes"
	"io"
	"testing"

	"filippo.io/age"
	"filippo.io/age/armor"
)

// X25519 makes a classic age key.
func X25519(t *testing.T) *age.X25519Identity {
	t.Helper()

	//nolint:staticcheck // deprecated for new keys, but stores have them, so vigia must read them
	identity, err := age.GenerateX25519Identity()
	if err != nil {
		t.Fatal(err)
	}

	return identity
}

// Hybrid makes a post-quantum age key, as gopass 1.18 makes by default.
func Hybrid(t *testing.T) *age.HybridIdentity {
	t.Helper()

	identity, err := age.GenerateHybridIdentity()
	if err != nil {
		t.Fatal(err)
	}

	return identity
}

// Passphrase makes a recipient that encrypts with a passphrase, with the
// smallest work factor so tests stay fast.
func Passphrase(t *testing.T) *age.ScryptRecipient {
	t.Helper()

	recipient, err := age.NewScryptRecipient("throwaway")
	if err != nil {
		t.Fatal(err)
	}

	recipient.SetWorkFactor(1)

	return recipient
}

// Encrypt makes a binary age file, as gopass writes an entry.
func Encrypt(t *testing.T, recipients ...age.Recipient) []byte {
	t.Helper()

	var out bytes.Buffer

	write(t, &out, recipients)

	return out.Bytes()
}

// EncryptArmored makes an armored age file.
func EncryptArmored(t *testing.T, recipients ...age.Recipient) []byte {
	t.Helper()

	var out bytes.Buffer

	w := armor.NewWriter(&out)
	write(t, w, recipients)

	err := w.Close()
	if err != nil {
		t.Fatal(err)
	}

	return out.Bytes()
}

// write encrypts a payload that has lines an age header also has, so a
// reader that runs past the header is caught.
func write(t *testing.T, dst io.Writer, recipients []age.Recipient) {
	t.Helper()

	w, err := age.Encrypt(dst, recipients...)
	if err != nil {
		t.Fatal(err)
	}

	_, err = w.Write([]byte("pw\nuser: a\n--- not a closing line\n"))
	if err != nil {
		t.Fatal(err)
	}

	err = w.Close()
	if err != nil {
		t.Fatal(err)
	}
}
