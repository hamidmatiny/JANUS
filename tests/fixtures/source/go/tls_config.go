// Fixture: crypto/tls constants referenced in a tls.Config (not calls).
package fixture

import (
	stdtls "crypto/tls"
)

func serverConfig() *stdtls.Config {
	return &stdtls.Config{
		MinVersion: stdtls.VersionTLS12, // expect: tls1.2
		MaxVersion: stdtls.VersionTLS13, // expect: tls1.3
		CipherSuites: []uint16{
			stdtls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384, // expect: ecdh, ecdsa, aes:256
			stdtls.TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA,      // expect: ecdh, rsa, aes:128, sha1
			stdtls.TLS_RSA_WITH_3DES_EDE_CBC_SHA,           // expect: rsa, 3des, sha1
			stdtls.TLS_AES_128_GCM_SHA256,                  // expect: aes:128
			stdtls.TLS_FALLBACK_SCSV,
		},
		CurvePreferences: []stdtls.CurveID{
			stdtls.X25519MLKEM768, // expect: x25519mlkem768
			stdtls.X25519,         // expect: xdh
			stdtls.CurveP384,      // expect: ecdh:384
		},
	}
}

func dial(addr string) (*stdtls.Conn, error) {
	// stdtls.Dial is a call, not a constant; the method value below is not crypto either.
	return stdtls.Dial("tcp", addr, &stdtls.Config{MinVersion: stdtls.VersionTLS10}) // expect: tls1.0
}
