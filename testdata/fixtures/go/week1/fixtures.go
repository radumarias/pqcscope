package fx

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/md5"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"

	"github.com/golang-jwt/jwt/v5"
)

func RsaKeygen() (*rsa.PrivateKey, error) {
	return rsa.GenerateKey(rand.Reader, 2048) // EXPECT rsa_keygen
}

func EcdsaSign(digest []byte) ([]byte, error) {
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	return ecdsa.SignASN1(rand.Reader, k, digest) // EXPECT ecdsa_sign
}

func Ecdh(peer *ecdh.PublicKey) ([]byte, error) {
	priv, _ := ecdh.P256().GenerateKey(rand.Reader)
	return priv.ECDH(peer) // EXPECT ecdh
}

func WeakHash(d []byte) [16]byte {
	return md5.Sum(d) // EXPECT weak_hash
}

func JwtRs256(key *rsa.PrivateKey) (string, error) {
	t := jwt.NewWithClaims(jwt.SigningMethodRS256, jwt.MapClaims{"sub": "alice"}) // EXPECT jwt_rs256
	return t.SignedString(key)
}

func TlsConfig() *tls.Config {
	return &tls.Config{CurvePreferences: []tls.CurveID{tls.X25519, tls.CurveP256}} // EXPECT tls_classical_groups
}

func Negative(k, d []byte) {
	sha256.Sum256(d) // NEG sha256
	m := hmac.New(sha256.New, k) // NEG hmac
	m.Write(d)
	b, _ := aes.NewCipher(k)
	g, _ := cipher.NewGCM(b) // NEG aes_gcm
	_ = g
}
