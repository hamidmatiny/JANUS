// Decoy: rsa.GenerateKey(rand.Reader, 1024) appears only in this comment, as do AES and MD5.
package fixtures

import "fmt"

type fakeRSA struct{}

func (fakeRSA) GenerateKey(bits int) int { return bits }

func md5(s string) string { return s }

func Decoy() {
	rsa := fakeRSA{}
	rsa.GenerateKey(2048)
	aesCount := 3
	fmt.Println("RSA-2048 and AES-128-GCM", md5("x"), aesCount)
}
