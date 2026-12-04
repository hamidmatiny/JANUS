package signer

import (
	ecd "crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/hmac"
	cr "crypto/rand"
	"crypto/sha256"
	"crypto/sha512"

	"golang.org/x/crypto/chacha20poly1305"
)

func NewSigningKey() (*ecd.PrivateKey, error) {
	return ecd.GenerateKey(elliptic.P521(), cr.Reader)
}

func NewIdentity() (ed25519.PublicKey, ed25519.PrivateKey, error) {
	return ed25519.GenerateKey(cr.Reader)
}

func keyFor(curve elliptic.Curve) (*ecd.PrivateKey, error) {
	return ecd.GenerateKey(curve, cr.Reader)
}

func LegacyKey() (*ecd.PrivateKey, error) {
	return keyFor(elliptic.P224())
}

func MAC(key, msg []byte) []byte {
	m := hmac.New(sha256.New, key)
	m.Write(msg)
	return m.Sum(nil)
}

func Digest(b []byte) [64]byte {
	return sha512.Sum512(b)
}

func Seal(key, nonce, msg []byte) ([]byte, error) {
	aead, err := chacha20poly1305.NewX(key)
	if err != nil {
		return nil, err
	}
	return aead.Seal(nil, nonce, msg, nil), nil
}
