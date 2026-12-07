// Vulnerable sample for pqcscope path-tag fixtures. Not production code.
package sample

import (
	"crypto/rand"
	"crypto/rsa"
)

func Gen() (*rsa.PrivateKey, error) {
	return rsa.GenerateKey(rand.Reader, 2048)
}
