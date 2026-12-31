package handlers

import (
	"net"
	"testing"

	"github.com/gofiber/fiber/v2"
	"github.com/valyala/fasthttp"
)

// ctxFrom builds a request context as if it arrived from remote.
func ctxFrom(t *testing.T, remote string, headers map[string]string) (*fiber.Ctx, func()) {
	t.Helper()
	app := fiber.New()
	fctx := &fasthttp.RequestCtx{}
	fctx.SetRemoteAddr(&net.TCPAddr{IP: net.ParseIP(remote), Port: 50000})
	fctx.Request.SetRequestURI("/")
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
	t.Setenv(EnvPublicURL, "")
	t.Setenv(EnvTrustedProxies, "")
	headers := map[string]string{"X-Forwarded-Proto": "https", fiber.HeaderXForwardedHost: "lists.example.org"}
	ctx, done := ctxFrom(t, "198.51.100.7", headers)
	if !isSecureConnection(ctx) || publicOrigin(ctx) != "https://lists.example.org" {
		t.Fatalf("without TRUSTED_PROXIES forwarded headers keep working: %v %q", isSecureConnection(ctx), publicOrigin(ctx))
	}
	done()
	t.Setenv(EnvTrustedProxies, "10.0.0.5")
	ctx, done = ctxFrom(t, "198.51.100.7", headers)
	if isSecureConnection(ctx) || publicOrigin(ctx) == "https://lists.example.org" {
		t.Fatalf("a direct client set forwarded headers: %v %q", isSecureConnection(ctx), publicOrigin(ctx))
	}
	done()
	ctx, done = ctxFrom(t, "10.0.0.5", headers)
	defer done()
	if !isSecureConnection(ctx) || publicOrigin(ctx) != "https://lists.example.org" {
		t.Fatal("the trusted proxy's headers were ignored")
	}
}
