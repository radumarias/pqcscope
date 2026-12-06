// Vulnerable sample for pqcscope fixtures. Not production code.
package sample

import (
	"crypto/rand"
	"crypto/rsa"
)

func Assigned() (*rsa.PrivateKey, error) {
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	return k, err
}

func Returned() (*rsa.PrivateKey, error) {
	return rsa.GenerateKey(rand.Reader, 2048)
}
