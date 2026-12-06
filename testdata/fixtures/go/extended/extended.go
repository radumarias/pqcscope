// Vulnerable samples for pqcscope tree-sitter Go tests. Not production code.
// NOT real keys: random bytes wrapped in a PEM shape, for scanner tests only.
package extended

import (
	"crypto/des"
	"crypto/dsa"
	"crypto/ecdh"
	"crypto/ed25519"
	crand "crypto/rand"
	"crypto/rc4"
	rsapkg "crypto/rsa"
	"crypto/sha1"
	"crypto/tls"
	mrand "math/rand"

	"golang.org/x/crypto/blowfish"
	"golang.org/x/crypto/curve25519"
	"golang.org/x/crypto/md4"
	"golang.org/x/crypto/ssh"
)

const weakBits = 1024

var ecPEM = "-----BEGIN EC PRIVATE KEY-----\n1r2jQBvpyMvMyTX2zR9hImrhUziuGjQATTO6DSRqwEyBsbryPjv57vX3nytJNK+H9VILablLDZguhbtV\n-----END EC PRIVATE KEY-----" // EXPECT hardcoded_key

func Weak() {
	_, _ = rsapkg.GenerateKey(crand.Reader, weakBits) // EXPECT rsa_1024 (alias + const)
	_ = sha1.Sum(nil)                                 // EXPECT sha1
	_, _ = des.NewCipher(nil)                         // EXPECT des
	_, _ = des.NewTripleDESCipher(nil)                // EXPECT 3des
	_, _ = rc4.NewCipher(nil)                         // EXPECT rc4
	_, _ = blowfish.NewCipher(nil)                    // EXPECT blowfish
	_ = md4.New()                                     // EXPECT md4
	var p dsa.Parameters
	_ = dsa.GenerateParameters(&p, crand.Reader, dsa.L1024N160) // EXPECT dsa_1024
	_, _, _ = ed25519.GenerateKey(crand.Reader)                 // EXPECT ed25519
	_, _ = curve25519.X25519(nil, curve25519.Basepoint)         // EXPECT x25519
	k, _ := ecdh.X25519().GenerateKey(crand.Reader)             // EXPECT x25519_curve
	_, _ = k.ECDH(nil)                                          // EXPECT x25519_ecdh
}

func MathRandKey() {
	r := mrand.New(mrand.NewSource(1))
	_, _ = rsapkg.GenerateKey(r, 2048) // EXPECT math_rand_key
}

func TLS() *tls.Config {
	cfg := &tls.Config{
		MinVersion:         tls.VersionTLS10,                       // EXPECT tls_min_version
		InsecureSkipVerify: true,                                   // EXPECT insecure_skip_verify
		CipherSuites:       []uint16{tls.TLS_RSA_WITH_RC4_128_SHA}, // EXPECT rc4_suite
	}
	cfg.MaxVersion = tls.VersionTLS12                   // EXPECT tls_max_version
	cfg.CurvePreferences = []tls.CurveID{tls.CurveP384} // EXPECT curve_preferences
	return cfg
}

func SSH() *ssh.ClientConfig {
	return &ssh.ClientConfig{
		Config:            ssh.Config{KeyExchanges: []string{"curve25519-sha256", "ecdh-sha2-nistp256"}}, // EXPECT ssh_kex
		HostKeyAlgorithms: []string{ssh.KeyAlgoECDSA256},                                                 // EXPECT ssh_hostkey_p256
	}
}
