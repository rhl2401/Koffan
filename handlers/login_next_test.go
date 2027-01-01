package handlers

import (
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/gofiber/fiber/v2"
)

// After signing in, people go back to the page that sent them to the login
// (the OAuth consent page of an app they are connecting), and never to
// another site.

func TestPasswordLoginReturnsToTheRequestedPage(t *testing.T) {
	t.Setenv("MULTI_USER", "false")
	t.Setenv("DISABLE_AUTH", "")
	t.Setenv("APP_PASSWORD", "shared password")
	initTestDatabase(t)
	app := fiber.New()
	app.Post("/login", Login)
	app.Use(AuthMiddleware)
	RegisterRoutes(app, nil)

	next := "/oauth/authorize?client_id=abc"
	r := authDo(t, app, "", "POST", "/login", url.Values{"password": {"shared password"}, "next": {next}}, nil)
	if r.status != http.StatusFound || r.location != next {
		t.Fatalf("login: %d %q", r.status, r.location)
	}
	r = authDo(t, app, "", "POST", "/login", url.Values{"password": {"wrong"}, "next": {next}}, nil)
	if !strings.HasPrefix(r.location, "/login?error=1&next=") {
		t.Fatalf("a failed login forgot where it was going: %q", r.location)
	}
	for _, evil := range []string{"https://evil.example", "//evil.example/x", "/\\evil.example", "javascript:alert(1)"} {
		r = authDo(t, app, "", "POST", "/login", url.Values{"password": {"shared password"}, "next": {evil}}, nil)
		if r.location != "/" {
			t.Fatalf("login followed next=%q to %q", evil, r.location)
		}
	}
	// A visitor without a session who opens a consent page is sent to sign in
	// and comes back.
	r = authDo(t, app, "", "GET", "/oauth/authorize?client_id=abc&state=1", nil, nil)
	if r.status != http.StatusFound || r.location != "/login?next=%2Foauth%2Fauthorize%3Fclient_id%3Dabc%26state%3D1" {
		t.Fatalf("authorize without session: %d %q", r.status, r.location)
	}
}

func TestOIDCLoginReturnsToTheRequestedPage(t *testing.T) {
	initTestDatabase(t)
	provider := newTestOIDCProvider(t)
	app := newOIDCTestApp(t, provider, "family")
	claims := map[string]any{"preferred_username": "robin", "groups": []string{"family"}}

	next := "/oauth/authorize?client_id=abc&state=xyz"
	browser, query := beginOIDCTest(t, app, "", oidcStartPath, url.Values{"next": {next}})
	r := completeOIDCTest(t, app, provider.grant(query, "robin-subject", claims), browser, "")
	if r.location != next || oidcTestCookie(r.header, SessionCookieName) == nil {
		t.Fatalf("not sent back to the consent page: %+v", r)
	}
	for _, evil := range []string{"https://evil.example", "//evil.example/x"} {
		browser, query = beginOIDCTest(t, app, "", oidcStartPath, url.Values{"next": {evil}})
		r = completeOIDCTest(t, app, provider.grant(query, "robin-subject", claims), browser, "")
		if r.location != "/" {
			t.Fatalf("next=%q sent the browser to %q", evil, r.location)
		}
	}
}
