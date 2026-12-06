// Clean samples for pqcscope tree-sitter Go tests: nothing here should be
// flagged as broken or weak.
package clean

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
)

// md5.Sum(d) and rsa.GenerateKey(rand.Reader, 1024) in a comment are ignored.
var note = "rsa.GenerateKey(rand.Reader, 1024) and md5.Sum inside a string"

func Clean(k, d []byte) {
	_ = sha256.Sum256(d)
	m := hmac.New(sha256.New, k)
	m.Write(d)
	b, _ := aes.NewCipher(k)
	_, _ = cipher.NewGCM(b)
	dk, _ := mlkem.GenerateKey768()
	_ = dk
	buf := make([]byte, 32)
	_, _ = rand.Read(buf)
}

func Hybrid() *tls.Config {
	return &tls.Config{
		MinVersion:       tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.X25519},
	}
}
