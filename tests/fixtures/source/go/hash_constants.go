// Fixture: crypto.Hash constants used as data. Each expected finding carries an `expect:` marker.
package fixtures

import (
	"crypto"
	"crypto/hmac"
)

type scheme struct {
	name string
	hash crypto.Hash
}

var schemes = []scheme{
	{"a", crypto.SHA256},   // expect: sha256
	{"b", crypto.SHA3_384}, // expect: sha3-384
	{"c", crypto.MD5},      // expect: md5
}

func mac(key []byte) {
	_ = hmac.New(crypto.SHA512.New, key) // expect: sha512
	_ = crypto.Hash(0)                   // a conversion, not an algorithm
}
