package handlers

import (
	"log"
	"net"
	"net/netip"
	"os"
	"strings"
	"sync"

	"github.com/gofiber/fiber/v2"
)

// Trusted reverse proxies. Behind a proxy every request arrives from the
// proxy's address, so per-client rate limits would lump everyone together.
// With TRUSTED_PROXIES set, requests coming from one of those addresses may
// name the real client in X-Forwarded-For (or TRUSTED_PROXY_HEADER); requests
// from anywhere else are taken at face value, so a client cannot claim
// another address by sending the header itself.
const (
	EnvTrustedProxies     = "TRUSTED_PROXIES"
	EnvTrustedProxyHeader = "TRUSTED_PROXY_HEADER"
	// EnvAuthProxyUserHeader names the header an authenticating reverse
	// proxy sets with the signed-in user (DISABLE_AUTH setups).
	EnvAuthProxyUserHeader = "AUTH_PROXY_USER_HEADER"
)

var (
	proxyMu       sync.Mutex
	proxyEnv      string
	proxyPrefixes []netip.Prefix
)

// trustedProxies parses TRUSTED_PROXIES: IP addresses and CIDR ranges,
// separated by commas or spaces. "private" stands for the loopback and
// private ranges (a proxy on the same host or Docker network).
func trustedProxies() []netip.Prefix {
	raw := os.Getenv(EnvTrustedProxies)
	proxyMu.Lock()
	defer proxyMu.Unlock()
	if raw == proxyEnv && proxyPrefixes != nil {
		return proxyPrefixes
	}
	var out []netip.Prefix
	for _, item := range strings.FieldsFunc(raw, func(r rune) bool { return r == ',' || r == ' ' || r == '\t' }) {
		switch strings.ToLower(item) {
		case "private":
			for _, cidr := range []string{"127.0.0.0/8", "::1/128", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7"} {
				out = append(out, netip.MustParsePrefix(cidr))
			}
			continue
		}
		if prefix, err := netip.ParsePrefix(item); err == nil {
			out = append(out, prefix.Masked())
		} else if addr, err := netip.ParseAddr(item); err == nil {
			out = append(out, netip.PrefixFrom(addr.Unmap(), addr.Unmap().BitLen()))
		} else {
			log.Printf("%s: %q is not an IP address or CIDR range and is ignored", EnvTrustedProxies, item)
		}
	}
	if out == nil {
		out = []netip.Prefix{}
	}
	proxyEnv, proxyPrefixes = raw, out
	return out
}

// TrustedProxiesConfigured reports whether TRUSTED_PROXIES names any proxy.
func TrustedProxiesConfigured() bool { return len(trustedProxies()) > 0 }

func isTrustedProxy(ip string) bool {
	addr, err := netip.ParseAddr(strings.Trim(strings.TrimSpace(ip), "[]"))
	if err != nil {
		return false
	}
	addr = addr.Unmap()
	for _, prefix := range trustedProxies() {
		if prefix.Contains(addr) {
			return true
		}
	}
	return false
}

func remoteIP(c *fiber.Ctx) string {
	return c.Context().RemoteIP().String()
}

// FromTrustedProxy reports whether the request came straight from a trusted proxy.
func FromTrustedProxy(c *fiber.Ctx) bool {
	return isTrustedProxy(remoteIP(c))
}

func proxyHeader() string {
	if h := strings.TrimSpace(os.Getenv(EnvTrustedProxyHeader)); h != "" {
		return h
	}
	return fiber.HeaderXForwardedFor
}

// ClientIP is the address of the person's device. From a trusted proxy it is
// the right-most address in the forwarding header that is not itself a
// trusted proxy: proxies append to the header, so everything left of that
// was written by the client and cannot be believed.
func ClientIP(c *fiber.Ctx) string {
	remote := remoteIP(c)
	if !isTrustedProxy(remote) {
		return remote
	}
	parts := strings.Split(c.Get(proxyHeader()), ",")
	for i := len(parts) - 1; i >= 0; i-- {
		candidate := strings.TrimSpace(parts[i])
		if host, _, err := net.SplitHostPort(candidate); err == nil {
			candidate = host
		}
		candidate = strings.Trim(candidate, "[]")
		if net.ParseIP(candidate) == nil {
			break
		}
		if !isTrustedProxy(candidate) {
			return candidate
		}
	}
	return remote
}

// forwardedHeadersTrusted reports whether X-Forwarded-Proto and
// X-Forwarded-Host may be believed. Without TRUSTED_PROXIES they are, as
// before; with it, only from those proxies.
func forwardedHeadersTrusted(c *fiber.Ctx) bool {
	return !TrustedProxiesConfigured() || FromTrustedProxy(c)
}

// AuthProxyUserHeader is AUTH_PROXY_USER_HEADER, or "".
func AuthProxyUserHeader() string { return strings.TrimSpace(os.Getenv(EnvAuthProxyUserHeader)) }
