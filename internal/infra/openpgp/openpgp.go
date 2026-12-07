// Package openpgp reads exported public keys and the recipients of encrypted
// messages with ProtonMail's go-crypto. It never decrypts anything.
package openpgp

import (
	"bytes"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"time"

	"github.com/ProtonMail/go-crypto/openpgp"
	"github.com/ProtonMail/go-crypto/openpgp/armor"
	"github.com/ProtonMail/go-crypto/openpgp/packet"

	"github.com/elpasaporte/vigia/internal/domain/guard"
)

// Errors that Recipients returns.
var (
	ErrPassphrase   = errors.New("it is encrypted with a passphrase, not to keys")
	ErrNoRecipient  = errors.New("it has encrypted data but no recipient")
	ErrNotEncrypted = errors.New("it is an OpenPGP message that is not encrypted")
	ErrKey          = errors.New("it is an OpenPGP key, not a message")
	ErrNoData       = errors.New("it holds no encrypted data")
)

// Reader implements guard.OpenPGP.
type Reader struct{}

var _ guard.OpenPGP = Reader{}

// ReadKeys reads an armored or binary key file.
func (Reader) ReadKeys(data []byte) ([]guard.Certificate, error) {
	var (
		list openpgp.EntityList
		err  error
	)

	if isArmored(data) {
		list, err = openpgp.ReadArmoredKeyRing(bytes.NewReader(data))
	} else {
		list, err = openpgp.ReadKeyRing(bytes.NewReader(data))
	}

	if err != nil {
		return nil, fmt.Errorf("reading the key: %w", err)
	}

	certs := make([]guard.Certificate, 0, len(list))
	for _, e := range list {
		certs = append(certs, Certificate{entity: e})
	}

	return certs, nil
}

// Recipients returns the key IDs of a message's public-key encrypted session
// keys. It reads packets up to the encrypted data and stops there.
func (Reader) Recipients(data []byte) ([]uint64, error) {
	var in io.Reader = bytes.NewReader(data)

	if isArmored(data) {
		block, err := armor.Decode(in)
		if err != nil {
			return nil, fmt.Errorf("reading the armor: %w", err)
		}

		in = block.Body
	}

	var head header

	packets := packet.NewReader(in)

	for {
		p, err := packets.Next()
		if errors.Is(err, io.EOF) {
			return nil, ErrNoData
		}

		if err != nil {
			return nil, fmt.Errorf("not OpenPGP data: %w", err)
		}

		done, err := head.add(p)
		if done || err != nil {
			return head.ids, err
		}
	}
}

// header collects the session key packets in front of a message's
// encrypted data.
type header struct {
	ids       []uint64
	symmetric bool
}

// add takes the next packet; it returns true when the header is complete.
func (h *header) add(p packet.Packet) (bool, error) {
	switch p := p.(type) {
	case *packet.EncryptedKey:
		h.ids = append(h.ids, p.KeyId)

		return false, nil
	case *packet.SymmetricKeyEncrypted:
		h.symmetric = true

		return false, nil
	case *packet.SymmetricallyEncrypted, *packet.AEADEncrypted:
		switch {
		case len(h.ids) > 0:
			return true, nil
		case h.symmetric:
			return true, ErrPassphrase
		default:
			return true, ErrNoRecipient
		}
	case *packet.PublicKey, *packet.PrivateKey:
		return true, ErrKey
	default:
		return true, ErrNotEncrypted
	}
}

func isArmored(data []byte) bool {
	return bytes.HasPrefix(bytes.TrimSpace(data), []byte("-----BEGIN "))
}

// Certificate is an exported key. It implements guard.Certificate.
type Certificate struct {
	entity *openpgp.Entity
}

var _ guard.Certificate = Certificate{entity: nil}

// Fingerprint returns the primary key's fingerprint in upper-case hex.
func (c Certificate) Fingerprint() string {
	return strings.ToUpper(hex.EncodeToString(c.entity.PrimaryKey.Fingerprint))
}

// KeyIDs returns the key IDs of the primary key and every subkey.
func (c Certificate) KeyIDs() []uint64 {
	ids := make([]uint64, 0, 1+len(c.entity.Subkeys))
	ids = append(ids, c.entity.PrimaryKey.KeyId)

	for _, s := range c.entity.Subkeys {
		ids = append(ids, s.PublicKey.KeyId)
	}

	return ids
}

// UserIDs returns the key's user IDs, sorted.
func (c Certificate) UserIDs() []string {
	ids := make([]string, 0, len(c.entity.Identities))
	for name := range c.entity.Identities {
		ids = append(ids, name)
	}

	slices.Sort(ids)

	return ids
}

// HasSecret reports whether the key or a subkey came with secret material,
// even a gnu-dummy stub: either way the file was a secret key export.
func (c Certificate) HasSecret() bool {
	return c.entity.PrivateKey != nil ||
		slices.ContainsFunc(c.entity.Subkeys, func(s openpgp.Subkey) bool { return s.PrivateKey != nil })
}

// Problem says why the key cannot be encrypted to at the given time, or
// returns "" when it can. It follows go-crypto's EncryptionKey, which is what
// an OpenPGP implementation does before it encrypts.
func (c Certificate) Problem(at time.Time) string {
	e := c.entity
	sig, identity := e.PrimarySelfSignature()

	switch {
	case sig == nil:
		return "it has no valid self-signature"
	case e.Revoked(at):
		return "it is revoked"
	case e.PrimaryKey.KeyExpired(sig, at):
		return "it has expired"
	case sig.SigExpired(at):
		return "its self-signature has expired"
	case identity != nil && identity.Revoked(at):
		return "its user ID is revoked"
	}

	if _, ok := e.EncryptionKey(at); !ok {
		return "it has no encryption subkey that is valid now"
	}

	return ""
}

// Expires returns when the key that would be encrypted to at the given time
// stops working: the earliest expiry of the primary key, its self-signature
// and the encryption subkey. It is the zero time when none of them expires.
func (c Certificate) Expires(at time.Time) time.Time {
	e := c.entity

	sig, _ := e.PrimarySelfSignature()
	if sig == nil {
		return time.Time{}
	}

	times := []time.Time{
		keyExpiry(e.PrimaryKey, sig),
		sigExpiry(sig),
	}

	if key, ok := e.EncryptionKey(at); ok && key.PublicKey != e.PrimaryKey {
		times = append(times, keyExpiry(key.PublicKey, key.SelfSignature), sigExpiry(key.SelfSignature))
	}

	var earliest time.Time

	for _, t := range times {
		if !t.IsZero() && (earliest.IsZero() || t.Before(earliest)) {
			earliest = t
		}
	}

	return earliest
}

func keyExpiry(key *packet.PublicKey, sig *packet.Signature) time.Time {
	if sig.KeyLifetimeSecs == nil || *sig.KeyLifetimeSecs == 0 {
		return time.Time{}
	}

	return key.CreationTime.Add(time.Duration(*sig.KeyLifetimeSecs) * time.Second)
}

func sigExpiry(sig *packet.Signature) time.Time {
	if sig.SigLifetimeSecs == nil || *sig.SigLifetimeSecs == 0 {
		return time.Time{}
	}

	return sig.CreationTime.Add(time.Duration(*sig.SigLifetimeSecs) * time.Second)
}
