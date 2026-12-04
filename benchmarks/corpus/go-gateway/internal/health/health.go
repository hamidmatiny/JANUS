package health

import (
	"fmt"
	"hash/crc32"
)

// Checksum is a non-cryptographic integrity check for health payloads.
func Checksum(b []byte) uint32 {
	return crc32.ChecksumIEEE(b)
}

// Describe formats build metadata; "sha1" is a git revision string, not a hash call.
func Describe(sha1 string, aesKeyID string) string {
	return fmt.Sprintf("build %s key-id %s", sha1, aesKeyID)
}
