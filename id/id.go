package id

import "github.com/garnet-org/api/types"

// Deprecated: use types.ValidUUID.
func Valid(s string) bool {
	return types.ValidUUID(s)
}
