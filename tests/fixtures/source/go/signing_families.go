// Fixture: complete Go signing/encryption families (crypto/rsa, ecdsa, ed25519, mldsa) and
// algorithm-specific x509 key encodings. Each expected finding carries an `expect:` marker.
package fixtures

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
)

func Verifiers(pub *rsa.PublicKey, priv *rsa.PrivateKey, ep *ecdsa.PublicKey, digest, sig, msg []byte) {
	_ = rsa.VerifyPKCS1v15(pub, crypto.SHA384, digest, sig) // expect: rsa, sha384
	_ = rsa.VerifyPSS(pub, crypto.SHA512, digest, sig, nil) // expect: rsa, sha512
	_, _ = rsa.DecryptOAEP(nil, rand.Reader, priv, msg, nil) // expect: rsa
	_, _ = rsa.DecryptPKCS1v15(rand.Reader, priv, msg)       // expect: rsa
	_ = ecdsa.VerifyASN1(ep, digest, sig)                    // expect: ecdsa
	_ = ed25519.Verify(ed25519.PublicKey(msg), msg, sig)     // expect: eddsa
}

func Lattice(seed []byte) {
	params := mldsa.MLDSA65()             // expect: ml-dsa
	sk, _ := mldsa.NewPrivateKey(params, seed) // expect: ml-dsa
	_ = mldsa.Verify(sk.PublicKey(), seed, seed, nil) // expect: ml-dsa
}

func Encodings(der []byte) {
	_, _ = x509.ParsePKCS1PrivateKey(der) // expect: rsa
	_, _ = x509.ParseECPrivateKey(der)    // expect: ec
	_, _ = x509.ParsePKCS8PrivateKey(der) // any key type: no finding
}
