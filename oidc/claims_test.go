package oidc

import (
	"encoding/json"
	"testing"
)

func claims(t *testing.T, raw string) map[string]json.RawMessage {
	t.Helper()
	var out map[string]json.RawMessage
	if err := json.Unmarshal([]byte(raw), &out); err != nil {
		t.Fatal(err)
	}
	return out
}

func TestIdentityFromClaimsIsLenientAboutTypes(t *testing.T) {
	cfg := Config{UsernameClaim: "preferred_username", GroupsClaim: "groups"}

	id := identityFromClaims(cfg, claims(t, `{"email":" Alice@Example.com ","email_verified":"true","name":"Alice A","preferred_username":"alice","groups":["family","admins"]}`))
	if id.Email != "Alice@Example.com" || !id.EmailVerified || id.Name != "Alice A" || id.Username != "alice" || !id.InGroup("admins") || id.InGroup("nope") {
		t.Fatalf("identity = %#v", id)
	}

	// A single group as a string, email_verified as a boolean, and a name
	// assembled from given and family name.
	id = identityFromClaims(cfg, claims(t, `{"email_verified":true,"given_name":"Bob","family_name":"B","groups":"family"}`))
	if id.EmailVerified != true || id.Name != "Bob B" || len(id.Groups) != 1 || id.Groups[0] != "family" || id.Username != "" {
		t.Fatalf("identity = %#v", id)
	}

	// Another claim can be the username; missing claims are empty, not errors.
	id = identityFromClaims(Config{UsernameClaim: "sub_name", GroupsClaim: "roles"}, claims(t, `{"sub_name":"carol","roles":[]}`))
	if id.Username != "carol" || len(id.Groups) != 0 || id.Email != "" || id.EmailVerified {
		t.Fatalf("identity = %#v", id)
	}
}

func TestLoadReadsTheEnvironment(t *testing.T) {
	for _, name := range []string{EnvIssuerURL, EnvClientID, EnvClientSecret, EnvEnabled, EnvDiscoveryURL, EnvAuthURL, EnvTokenURL, EnvJWKSURL, EnvUserInfoURL} {
		t.Setenv(name, "")
	}
	if Configured() {
		t.Fatal("configured without any variables")
	}
	t.Setenv(EnvIssuerURL, " https://idp.example.com ")
	if Configured() || Load().Problem() == "" {
		t.Fatal("configured without a client id")
	}
	// A public client needs no secret: PKCE protects the code.
	t.Setenv(EnvClientID, "koffan")
	if !Configured() {
		t.Fatal("a public client must be accepted")
	}
	t.Setenv(EnvEnabled, "false")
	if Configured() {
		t.Fatal("OIDC_ENABLED=false must switch single sign-on off")
	}
	t.Setenv(EnvEnabled, "")
	t.Setenv(EnvClientSecret, "s3cret")
	t.Setenv(EnvAutoCreateUsers, "false")
	t.Setenv(EnvDefaultWorkspaceID, "7")
	t.Setenv(EnvScopes, "openid email")
	cfgs := Configs()
	if len(cfgs) != 1 || cfgs[0].Name != DefaultProviderName || cfgs[0].IssuerURL != "https://idp.example.com" {
		t.Fatalf("configs = %#v", cfgs)
	}
	cfg := cfgs[0]
	if cfg.AutoCreateUsers || cfg.DefaultWorkspaceID != 7 || len(cfg.Scopes) != 2 || cfg.UsernameClaim != "preferred_username" || cfg.GroupsClaim != "groups" {
		t.Fatalf("config = %#v", cfg)
	}
	if _, ok := Lookup("other"); ok {
		t.Fatal("unknown provider found")
	}
	if PasswordLoginDisabled() {
		t.Fatal("password login disabled by default")
	}
}

func TestAllowListsAndEndpointConfiguration(t *testing.T) {
	cfg := Config{AllowedGroups: []string{"family"}, AllowedEmails: []string{"@example.com", "guest@other.org"}}
	cases := []struct {
		id   Identity
		want bool
	}{
		{Identity{Groups: []string{"family"}}, true},
		{Identity{Email: "a@example.com", EmailVerified: true}, true},
		{Identity{Email: "A@EXAMPLE.COM", EmailVerified: true}, true},
		{Identity{Email: "a@example.com"}, false},
		{Identity{Email: "a@notexample.com", EmailVerified: true}, false},
		{Identity{Email: "guest@other.org", EmailVerified: true}, true},
		{Identity{Email: "other@other.org", EmailVerified: true}, false},
		{Identity{}, false},
	}
	for _, c := range cases {
		id := c.id
		if got := cfg.Allows(&id); got != c.want {
			t.Errorf("Allows(%+v) = %v, want %v", c.id, got, c.want)
		}
	}
	if !(Config{}).Allows(&Identity{}) {
		t.Error("without lists everyone is allowed")
	}
	manual := Config{ClientID: "c", AuthURL: "https://a", TokenURL: "https://t", JWKSURL: "https://j"}
	if manual.Configured() || manual.Problem() == "" {
		t.Error("manual endpoints without an issuer accepted")
	}
	manual.IssuerURL = "https://issuer"
	if !manual.Configured() || !manual.ManualEndpoints() {
		t.Error("complete manual endpoints refused")
	}
	if !(Config{ClientID: "c", DiscoveryURL: "https://d/.well-known/openid-configuration"}).Configured() {
		t.Error("a discovery URL alone must be enough")
	}
	if (Config{ClientID: "c", AuthURL: "https://a"}).Configured() {
		t.Error("a lone endpoint accepted")
	}
}
