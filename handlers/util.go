package handlers

import (
	"crypto/rand"
	"encoding/base64"
	"log"
	"time"
)

// randomSecret returns 256 random bits, URL-safe, after prefix.
func randomSecret(prefix string) string {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		log.Fatal("Failed to generate secure random bytes:", err)
	}
	return prefix + base64.RawURLEncoding.EncodeToString(b)
}

// formatDate shows a Unix time the way the account pages list dates.
func formatDate(unix int64) string {
	return time.Unix(unix, 0).Format("2006-01-02 15:04")
}
