package keys

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/tls"
	"crypto/x509"
)

const wrapKeyBits = 3072

// Generator creates RSA keys of a configured size.
type Generator struct{ bits int }

// Default is the generator used by the CLI.
var Default = Generator{bits: 4096}

func (g Generator) RSA() (*rsa.PrivateKey, error) {
	return rsa.GenerateKey(rand.Reader, g.bits)
}

func WrapKey() (*rsa.PrivateKey, error) {
	return rsa.GenerateKey(rand.Reader, wrapKeyBits)
}

func Block(key []byte) (cipher.AEAD, error) {
	b, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(b)
}

func Fingerprint(cert *x509.Certificate) [20]byte {
	return sha1.Sum(cert.Raw)
}

func Exchange() (*ecdh.PrivateKey, error) {
	return ecdh.P256().GenerateKey(rand.Reader)
}

func PostQuantum() (*mlkem.DecapsulationKey1024, error) {
	return mlkem.GenerateKey1024()
}

func ClientConfig() *tls.Config {
	return &tls.Config{
		MinVersion:       tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{tls.X25519, tls.CurveP256},
	}
}

func Seal(pub *rsa.PublicKey, msg []byte) ([]byte, error) {
	return rsa.EncryptOAEP(sha1.New(), rand.Reader, pub, msg, nil)
}
