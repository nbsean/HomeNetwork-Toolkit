package inbound

import (
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"errors"
)

// Backend-only key generation (crypto/rand, crypto/ecdh). The returned
// fields are what the vault stores as one inbound_cred.

// ErrCipher reports an ss_cipher outside the three 2022-blake3 ciphers (or
// a cipher given for another protocol).
var ErrCipher = errors.New("inbound_cipher")

func random(n int) ([]byte, error) {
	b := make([]byte, n)
	_, err := rand.Read(b)
	return b, err
}

func b64url(n int) (string, error) {
	b, err := random(n)
	return base64.RawURLEncoding.EncodeToString(b), err
}

func uuidV4() (string, error) {
	b, err := random(16)
	if err != nil {
		return "", err
	}
	b[6] = b[6]&0x0f | 0x40
	b[8] = b[8]&0x3f | 0x80
	h := hex.EncodeToString(b)
	return h[0:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:], nil
}

// Generate creates a fresh credential for protocol. cipher is only valid
// for ss2022 ("" selects DefaultSSCipher).
func Generate(protocol, cipher string) (map[string]string, error) {
	if protocol != "ss2022" && cipher != "" {
		return nil, ErrCipher
	}
	f := map[string]string{"protocol": protocol}
	var err error
	switch protocol {
	case "ss2022":
		if cipher == "" {
			cipher = DefaultSSCipher
		}
		n := SSKeyLen(cipher)
		if n == 0 {
			return nil, ErrCipher
		}
		var b []byte
		b, err = random(n)
		f["cipher"], f["password"] = cipher, base64.StdEncoding.EncodeToString(b)
	case "anytls", "trojan":
		f["password"], err = b64url(32)
	case "socks", "mixed":
		var b []byte
		if b, err = random(4); err == nil {
			f["username"] = "hn_" + hex.EncodeToString(b)
			f["password"], err = b64url(32)
		}
	case "vless-reality":
		err = realityFields(f)
	default:
		return nil, ErrProtocol
	}
	if err != nil {
		return nil, err
	}
	return f, nil
}

func realityFields(f map[string]string) error {
	k, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	sid, err := random(4)
	if err != nil {
		return err
	}
	if f["uuid"], err = uuidV4(); err != nil {
		return err
	}
	f["private_key"] = base64.RawURLEncoding.EncodeToString(k.Bytes())
	f["short_id"] = hex.EncodeToString(sid)
	return nil
}

// RealityPublic derives the X25519 public key from the stored private key
// (raw URL-safe base64, the form Mihomo and clients use).
func RealityPublic(priv string) (string, error) {
	b, err := base64.RawURLEncoding.DecodeString(priv)
	if err != nil {
		return "", ErrCred
	}
	k, err := ecdh.X25519().NewPrivateKey(b)
	if err != nil {
		return "", ErrCred
	}
	return base64.RawURLEncoding.EncodeToString(k.PublicKey().Bytes()), nil
}
