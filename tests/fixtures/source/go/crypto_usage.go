// Fixture: planted crypto usage. Each expected finding carries an `expect:` marker.
package fixtures

import (
	"crypto/aes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/md5"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/sha256"
	gosha512 "crypto/sha512"
)

const rsaBits = 4096

func Run(data []byte) {
	k1, _ := rsa.GenerateKey(rand.Reader, rsaBits)           // expect: rsa:4096
	k2, _ := rsa.GenerateKey(rand.Reader, 1024)              // expect: rsa:1024
	ek, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader) // expect: ecdsa:384
	key := make([]byte, 16)
	block, _ := aes.NewCipher(key)   // expect: aes:128
	_ = md5.Sum(data)                // expect: md5
	_ = sha1.Sum(data)               // expect: sha1
	h := hmac.New(sha256.New, key)   // expect: sha256
	_ = gosha512.Sum384(data)        // expect: sha384
	dk, _ := mlkem.GenerateKey1024() // expect: ml-kem
	_, _, _, _, _, _ = k1, k2, ek, block, h, dk
}
