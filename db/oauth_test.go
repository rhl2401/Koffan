package db

import (
	"path/filepath"
	"testing"
	"time"
)

func TestCleanExpiredOAuthDropsDeadApprovals(t *testing.T) {
	t.Setenv("DB_PATH", filepath.Join(t.TempDir(), "oauth.db"))
	Init()
	t.Cleanup(Close)
	if err := SaveOAuthClient(&OAuthClient{ID: "c", Name: "Client", RedirectURIs: []string{"https://x/cb"}}); err != nil {
		t.Fatal(err)
	}
	live, _ := CreateOAuthGrant("c", 0, DefaultWorkspaceID, "koffan")
	dead, _ := CreateOAuthGrant("c", 0, DefaultWorkspaceID, "koffan")
	pending, _ := CreateOAuthGrant("c", 0, DefaultWorkspaceID, "koffan")
	now := time.Now()
	SaveOAuthToken("kfr_live", OAuthToken{GrantID: live, Kind: TokenRefresh, ExpiresAt: now.Add(time.Hour).Unix()})
	SaveOAuthToken("kfr_dead", OAuthToken{GrantID: dead, Kind: TokenRefresh, ExpiresAt: now.Add(-time.Hour).Unix()})
	SaveOAuthCode("kfc_pending", OAuthCode{GrantID: pending, ClientID: "c", RedirectURI: "https://x/cb", CodeChallenge: "x", ExpiresAt: now.Add(5 * time.Minute).Unix()})
	DB.Exec(`UPDATE oauth_grants SET created_at = ?`, now.Add(-48*time.Hour).Unix())

	CleanExpiredOAuth()
	if _, err := GetOAuthGrant(live); err != nil {
		t.Error("an approval with a valid token was removed")
	}
	if _, err := GetOAuthGrant(pending); err != nil {
		t.Error("an approval waiting for its code exchange was removed")
	}
	if _, err := GetOAuthGrant(dead); err == nil {
		t.Error("an approval without usable tokens is still listed")
	}
	if _, err := GetOAuthClient("c"); err != nil {
		t.Error("a client with approvals was removed")
	}
}
