package handlers

import (
	"net"
	"net/url"
	"testing"

	"github.com/gofiber/fiber/v2"
	"github.com/valyala/fasthttp"
)

// ctxFrom builds a GET request context as if it arrived from remote.
func ctxFrom(t *testing.T, remote string, headers map[string]string) (*fiber.Ctx, func()) {
	return ctxFromMethod(t, "GET", remote, headers)
}

func ctxFromMethod(t *testing.T, method, remote string, headers map[string]string) (*fiber.Ctx, func()) {
	t.Helper()
	app := fiber.New()
	fctx := &fasthttp.RequestCtx{}
	fctx.SetRemoteAddr(&net.TCPAddr{IP: net.ParseIP(remote), Port: 50000})
	fctx.Request.Header.SetMethod(method)
	fctx.Request.SetRequestURI("/items")
	for k, v := range headers {
		fctx.Request.Header.Set(k, v)
	}
	c := app.AcquireCtx(fctx)
	return c, func() { app.ReleaseCtx(c) }
}

func TestClientIPOnlyBelievesTrustedProxies(t *testing.T) {
	t.Setenv(EnvTrustedProxyHeader, "")
	cases := []struct {
		name, trusted, remote, xff, want string
	}{
		{"no proxies configured: header ignored", "", "10.0.0.5", "203.0.113.9", "10.0.0.5"},
		{"direct client may not claim an address", "10.0.0.5", "198.51.100.7", "203.0.113.9", "198.51.100.7"},
		{"trusted proxy names the client", "10.0.0.5", "10.0.0.5", "203.0.113.9", "203.0.113.9"},
		{"spoofed left part is skipped", "10.0.0.5", "10.0.0.5", "1.2.3.4, 203.0.113.9", "203.0.113.9"},
		{"chain of trusted proxies", "10.0.0.0/8", "10.0.0.5", "203.0.113.9, 10.0.0.9", "203.0.113.9"},
		{"private keyword", "private", "172.18.0.2", "203.0.113.9", "203.0.113.9"},
		{"garbage header falls back", "10.0.0.5", "10.0.0.5", "not-an-ip", "10.0.0.5"},
		{"empty header falls back", "10.0.0.5", "10.0.0.5", "", "10.0.0.5"},
		{"ipv6 client", "10.0.0.5", "10.0.0.5", "2001:db8::1", "2001:db8::1"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			t.Setenv(EnvTrustedProxies, c.trusted)
			headers := map[string]string{}
			if c.xff != "" {
				headers[fiber.HeaderXForwardedFor] = c.xff
			}
			ctx, done := ctxFrom(t, c.remote, headers)
			defer done()
			if got := ClientIP(ctx); got != c.want {
				t.Fatalf("ClientIP = %q, want %q", got, c.want)
			}
		})
	}
	// A single-value header such as Cloudflare's.
	t.Setenv(EnvTrustedProxies, "10.0.0.5")
	t.Setenv(EnvTrustedProxyHeader, "CF-Connecting-IP")
	ctx, done := ctxFrom(t, "10.0.0.5", map[string]string{"CF-Connecting-IP": "203.0.113.50", fiber.HeaderXForwardedFor: "9.9.9.9"})
	defer done()
	if got := ClientIP(ctx); got != "203.0.113.50" {
		t.Fatalf("custom header: %q", got)
	}
}

func TestForwardedHeadersNeedATrustedProxyOnceConfigured(t *testing.T) {
	t.Setenv(EnvTrustedProxies, "")
	headers := map[string]string{"X-Forwarded-Proto": "https", fiber.HeaderXForwardedHost: "lists.example.org",
		fiber.HeaderOrigin: "https://lists.example.org", fiber.HeaderHost: "koffan:8080"}
	check := func(remote string, wantTrusted bool) {
		t.Helper()
		ctx, done := ctxFromMethod(t, "POST", remote, headers)
		defer done()
		if got := isSecureConnection(ctx); got != wantTrusted {
			t.Fatalf("from %s: isSecureConnection = %v, want %v", remote, got, wantTrusted)
		}
		if got := crossOriginRequest(ctx); got == wantTrusted {
			t.Fatalf("from %s: crossOriginRequest = %v, want %v", remote, got, !wantTrusted)
		}
	}
	// Without TRUSTED_PROXIES forwarded headers keep working as before.
	check("198.51.100.7", true)
	// With it, a direct client cannot set them...
	t.Setenv(EnvTrustedProxies, "10.0.0.5")
	check("198.51.100.7", false)
	// ...but the trusted proxy can.
	check("10.0.0.5", true)
}

// Behind a trusted proxy, one person's failed logins must not lock out
// everyone else: the limiter counts the client address the proxy names.
func TestLoginRateLimitPerClientBehindTrustedProxy(t *testing.T) {
	t.Setenv("MULTI_USER", "false")
	t.Setenv("DISABLE_AUTH", "")
	t.Setenv("APP_PASSWORD", "shared password")
	t.Setenv("LOGIN_MAX_ATTEMPTS", "2")
	t.Setenv(EnvTrustedProxyHeader, "")
	initTestDatabase(t)
	InitLoginRateLimiter()
	t.Cleanup(func() { loginLimiter = nil })
	app := fiber.New()
	app.Post("/login", LoginRateLimitMiddleware, Login)

	login := func(client, password string) string {
		t.Helper()
		return authDo(t, app, "", "POST", "/login", url.Values{"password": {password}},
			map[string]string{fiber.HeaderXForwardedFor: client}).location
	}

	// app.Test requests come from 0.0.0.0, standing in for the proxy.
	t.Setenv(EnvTrustedProxies, "0.0.0.0/32")
	login("203.0.113.1", "wrong")
	login("203.0.113.1", "wrong")
	if got := login("203.0.113.1", "wrong"); got != "/login?error=rate_limited" {
		t.Fatalf("the guessing client was not locked out: %q", got)
	}
	if got := login("203.0.113.2", "shared password"); got != "/" {
		t.Fatalf("another client behind the proxy was locked out too: %q", got)
	}

	// Without TRUSTED_PROXIES everyone shares the proxy's address, as before.
	t.Setenv(EnvTrustedProxies, "")
	InitLoginRateLimiter()
	login("203.0.113.1", "wrong")
	login("203.0.113.1", "wrong")
	login("203.0.113.1", "wrong")
	if got := login("203.0.113.2", "shared password"); got != "/login?error=rate_limited" {
		t.Fatalf("without trusted proxies the header must be ignored: %q", got)
	}
}
