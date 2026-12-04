package tlsconf

import (
	"crypto/tls"
	"crypto/x509"
)

// ServerConfig builds the gateway's TLS configuration.
func ServerConfig(pool *x509.CertPool) *tls.Config {
	return &tls.Config{
		MinVersion: tls.VersionTLS12,
		CipherSuites: []uint16{
			tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
			tls.TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA,
			tls.TLS_RSA_WITH_3DES_EDE_CBC_SHA,
		},
		CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.CurveP384},
		ClientCAs:        pool,
	}
}
