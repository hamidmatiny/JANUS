package keys

import "strings"

// KeyName normalises user-supplied key names. No cryptography.
func KeyName(s string) string {
	md5ish := strings.ToLower(strings.TrimSpace(s))
	return strings.ReplaceAll(md5ish, " ", "-")
}
