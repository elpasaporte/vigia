package agefile_test

import (
	"errors"
	"slices"
	"testing"

	"github.com/elpasaporte/vigia/internal/agetest"
	"github.com/elpasaporte/vigia/internal/domain/agefile"
)

const x25519 = "X25519"

func TestStanzaTypes(t *testing.T) {
	t.Parallel()

	x, pq := agetest.X25519(t).Recipient(), agetest.Hybrid(t).Recipient()

	cases := []struct {
		name string
		data []byte
		want []string
	}{
		{"one X25519 recipient", agetest.Encrypt(t, x), []string{x25519}},
		{"two X25519 recipients", agetest.Encrypt(t, x, x), []string{x25519, x25519}},
		{"a post-quantum recipient", agetest.Encrypt(t, pq), []string{"mlkem768x25519"}},
		{"a hardware key", agetest.Encrypt(t, agetest.Tagged(t)), []string{"p256tagv2"}},
		{"a post-quantum hardware key", agetest.Encrypt(t, agetest.TaggedHybrid(t)), []string{"mlkem768p256tagv2"}},
		{"armored", agetest.EncryptArmored(t, x), []string{x25519}},
		{"a passphrase", agetest.Encrypt(t, agetest.Passphrase(t)), []string{agefile.Scrypt}},
		{
			"grease is left out",
			[]byte("age-encryption.org/v1\n-> x-grease 1 2\nbody\n-> X25519 abc\nbody\n\n--- mac\npayload"),
			[]string{x25519},
		},
	}

	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()

			got, err := agefile.StanzaTypes(c.data)
			if err != nil {
				t.Fatal(err)
			}

			if !slices.Equal(got, c.want) {
				t.Errorf("got %v, want %v", got, c.want)
			}
		})
	}
}

func TestStanzaTypesErrors(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name string
		data string
		want error
	}{
		{"plaintext", "hunter2\n", agefile.ErrNotAge},
		{"empty", "", agefile.ErrNotAge},
		{"another version", "age-encryption.org/v2\n-> X25519 abc\n--- mac\n", agefile.ErrNotAge},
		{"no recipient", "age-encryption.org/v1\n--- mac\n", agefile.ErrHeader},
		{"no closing line", "age-encryption.org/v1\n-> X25519 abc\nbody\n", agefile.ErrHeader},
		{"text before a recipient", "age-encryption.org/v1\nbody\n-> X25519 abc\n--- mac\n", agefile.ErrHeader},
		{"armor without an end", "-----BEGIN AGE ENCRYPTED FILE-----\nYWdl\n", agefile.ErrHeader},
		{
			"armor that is not base64",
			"-----BEGIN AGE ENCRYPTED FILE-----\n!!\n-----END AGE ENCRYPTED FILE-----\n",
			agefile.ErrHeader,
		},
	}

	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()

			_, err := agefile.StanzaTypes([]byte(c.data))
			if !errors.Is(err, c.want) {
				t.Errorf("error = %v, want %v", err, c.want)
			}
		})
	}
}
