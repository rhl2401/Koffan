package db

import (
	"crypto/sha256"
	"encoding/hex"
)

// HashSecret is how tokens, codes and client secrets are stored: only their
// SHA-256, so a copy of the database does not hand out access. The values
// are random and long, so a fast hash is enough.
func HashSecret(secret string) string {
	sum := sha256.Sum256([]byte(secret))
	return hex.EncodeToString(sum[:])
}
