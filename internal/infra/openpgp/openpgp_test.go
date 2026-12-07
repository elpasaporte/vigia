package openpgp_test

import (
	"bytes"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/ProtonMail/go-crypto/openpgp/armor"

	"github.com/elpasaporte/vigia/internal/infra/openpgp"
	"github.com/elpasaporte/vigia/internal/pgptest"
)

func TestRecipientsAreSubkeys(t *testing.T) {
	t.Parallel()

	alice := pgptest.Key(t, "Alice", pgptest.Options{})
	bob := pgptest.Key(t, "Bob", pgptest.Options{})

	ids, err := openpgp.Reader{}.Recipients(pgptest.Encrypt(t, "pw", alice, bob))
	if err != nil {
		t.Fatal(err)
	}

	// gopass encrypts to the encryption subkey, not the primary key.
	want := []uint64{alice.Subkeys[0].PublicKey.KeyId, bob.Subkeys[0].PublicKey.KeyId}
	if !slices.Equal(ids, want) {
		t.Errorf("Recipients = %X, want %X", ids, want)
	}

	certs, err := openpgp.Reader{}.ReadKeys(pgptest.Public(t, alice))
	if err != nil || len(certs) != 1 {
		t.Fatalf("ReadKeys = %v, %v", certs, err)
	}

	if !slices.Contains(certs[0].KeyIDs(), ids[0]) || certs[0].Fingerprint() != pgptest.Fingerprint(alice) {
		t.Errorf("certificate %s does not own the subkey %X", certs[0].Fingerprint(), ids[0])
	}

	if certs[0].HasSecret() || certs[0].Problem(time.Now()) != "" || !certs[0].Expires(time.Now()).IsZero() {
		t.Errorf("a fresh public key reads as unusable")
	}
}

func TestArmoredMessage(t *testing.T) {
	t.Parallel()

	alice := pgptest.Key(t, "Alice", pgptest.Options{})

	var buf bytes.Buffer

	w, err := armor.Encode(&buf, "PGP MESSAGE", nil)
	if err != nil {
		t.Fatal(err)
	}

	_, err = w.Write(pgptest.Encrypt(t, "pw", alice))
	if err != nil {
		t.Fatal(err)
	}

	err = w.Close()
	if err != nil {
		t.Fatal(err)
	}

	ids, err := openpgp.Reader{}.Recipients(buf.Bytes())
	if err != nil || len(ids) != 1 {
		t.Errorf("Recipients of an armored message = %X, %v", ids, err)
	}
}

func TestNotAMessage(t *testing.T) {
	t.Parallel()

	alice := pgptest.Key(t, "Alice", pgptest.Options{})

	cases := map[string]error{
		"key":        openpgp.ErrKey,
		"symmetric":  openpgp.ErrPassphrase,
		"empty":      openpgp.ErrNoData,
		"plain text": nil,
	}
	data := map[string][]byte{
		"key":        pgptest.Public(t, alice),
		"symmetric":  pgptest.EncryptSymmetric(t, "pw"),
		"empty":      {},
		"plain text": []byte("hunter2"),
	}

	for name, want := range cases {
		_, err := openpgp.Reader{}.Recipients(data[name])

		switch {
		case err == nil:
			t.Errorf("%s: Recipients succeeded", name)
		case want != nil && !errors.Is(err, want):
			t.Errorf("%s: error %v, want %v", name, err, want)
		}
	}
}

func TestExpiry(t *testing.T) {
	t.Parallel()

	now := time.Now()
	key := pgptest.Key(t, "Expiring", pgptest.Options{Lifetime: 10 * 24 * time.Hour})

	certs, err := openpgp.Reader{}.ReadKeys(pgptest.Public(t, key))
	if err != nil {
		t.Fatal(err)
	}

	cert := certs[0]

	if p := cert.Problem(now); p != "" {
		t.Errorf("Problem(now) = %q", p)
	}

	if p := cert.Problem(now.Add(11 * 24 * time.Hour)); p != "it has expired" {
		t.Errorf("Problem(in 11 days) = %q", p)
	}

	if got := cert.Expires(now).Sub(now); got < 9*24*time.Hour || got > 10*24*time.Hour {
		t.Errorf("Expires is %v from now, want about 10 days", got)
	}
}

func TestSecretKey(t *testing.T) {
	t.Parallel()

	certs, err := openpgp.Reader{}.ReadKeys(pgptest.Secret(t, pgptest.Key(t, "Alice", pgptest.Options{})))
	if err != nil || len(certs) != 1 || !certs[0].HasSecret() {
		t.Errorf("a secret key export reads as %v, %v", certs, err)
	}
}
