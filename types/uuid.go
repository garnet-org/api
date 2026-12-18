package types

import (
	"regexp"
	"uuid"
)

// ValidUUID accepts only the hyphenated UUID form used by the API.
// uuid.Parse also accepts URNs, braces and unhyphenated strings.
func ValidUUID(s string) bool {
	if len(s) != 36 {
		return false
	}

	_, err := uuid.Parse(s)
	return err == nil
}

var uuidV4Pattern = regexp.MustCompile("^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$")

// ValidUUIDv4 checks IDs that require a lowercase version 4 UUID.
func ValidUUIDv4(s string) bool {
	return uuidV4Pattern.MatchString(s)
}
