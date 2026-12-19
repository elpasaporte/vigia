// Package agetest makes throwaway age keys and files for tests. Keys are made
// fresh in every test run and never written anywhere.
package agetest

import (
	"bytes"
	"crypto/ecdh"
	"io"
	"testing"

	"filippo.io/age"
	"filippo.io/age/armor"
	"filippo.io/age/tag"
	"filippo.io/hpke"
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

// Tagged makes the recipient of a hardware key ("age1tag1…"), as the Secure
// Enclave of a Mac has. The key is made in software here and thrown away:
// only its public half is needed to encrypt.
func Tagged(t *testing.T) *tag.Recipient {
	t.Helper()

	key, err := hpke.DHKEM(ecdh.P256()).GenerateKey()
	if err != nil {
		t.Fatal(err)
	}

	// A tag recipient is the compressed point: the sign of Y, then X.
	point := key.PublicKey().Bytes()
	half := len(point) / 2 //nolint:mnd // an uncompressed point is one byte, X and Y

	compressed := append([]byte{2 + point[len(point)-1]&1}, point[1:half+1]...)

	//nolint:staticcheck // deprecated for new keys, but stores have them, so vigia must read them
	recipient, err := tag.NewClassicRecipient(compressed)
	if err != nil {
		t.Fatal(err)
	}

	return recipient
}

// TaggedHybrid makes the post-quantum recipient of a hardware key
// ("age1tagpq1…").
func TaggedHybrid(t *testing.T) *tag.Recipient {
	t.Helper()

	key, err := hpke.MLKEM768P256().GenerateKey()
	if err != nil {
		t.Fatal(err)
	}

	recipient, err := tag.NewHybridRecipient(key.PublicKey().Bytes())
	if err != nil {
		t.Fatal(err)
	}

	return recipient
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
