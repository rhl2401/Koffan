package handlers

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"shopping-list/db"
	"strings"
	"syscall"
	"time"
)

// Client ID metadata documents: instead of registering, a client may use the
// https URL of a JSON document describing it as its client_id. Koffan fetches
// that document when someone starts connecting the client.
//
// The fetch goes to an address chosen by whoever crafts the authorization
// link, so it must not become a way to probe the private network Koffan
// runs in: only https on port 443, no redirects, a small size limit, and
// connections to private, loopback and link-local addresses are refused at
// dial time (after DNS resolution, so rebinding does not help).

const maxClientMetadataBytes = 64 << 10

// isMetadataClientID reports whether a client_id is a metadata document URL.
func isMetadataClientID(clientID string) bool {
	u, err := url.Parse(clientID)
	return err == nil && u.Scheme == "https" && u.Host != "" && u.Path != "" && u.Path != "/" && u.Fragment == "" && u.User == nil
}

// blockedIP reports addresses a metadata fetch must not reach.
func blockedIP(ip net.IP) bool {
	return ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() ||
		ip.IsUnspecified() || ip.IsMulticast() || ip.IsInterfaceLocalMulticast() ||
		// Carrier-grade NAT and the IPv4 "this network" block.
		(ip.To4() != nil && (ip.To4()[0] == 0 || (ip.To4()[0] == 100 && ip.To4()[1]&0xc0 == 64)))
}

var errBlockedAddress = errors.New("the address is on a private network")

// metadataPortAllowed and metadataHTTPClient are replaced in tests that
// serve documents locally.
var metadataPortAllowed = func(port string) bool { return port == "" || port == "443" }

var metadataHTTPClient = &http.Client{
	Timeout: 5 * time.Second,
	CheckRedirect: func(*http.Request, []*http.Request) error {
		return errors.New("redirects are not followed")
	},
	Transport: &http.Transport{
		Proxy: nil,
		DialContext: (&net.Dialer{
			Timeout: 5 * time.Second,
			Control: func(network, address string, _ syscall.RawConn) error {
				host, _, err := net.SplitHostPort(address)
				if err != nil {
					return err
				}
				if ip := net.ParseIP(host); ip == nil || blockedIP(ip) {
					return errBlockedAddress
				}
				return nil
			},
		}).DialContext,
		TLSHandshakeTimeout:    5 * time.Second,
		ResponseHeaderTimeout:  5 * time.Second,
		MaxResponseHeaderBytes: 16 << 10,
	},
}

type clientMetadataDocument struct {
	ClientID                string   `json:"client_id"`
	ClientName              string   `json:"client_name"`
	RedirectURIs            []string `json:"redirect_uris"`
	TokenEndpointAuthMethod string   `json:"token_endpoint_auth_method"`
}

// fetchClientMetadata downloads and checks a client metadata document.
func fetchClientMetadata(ctx context.Context, clientID string) (*db.OAuthClient, error) {
	u, err := url.Parse(clientID)
	if err != nil {
		return nil, err
	}
	if !metadataPortAllowed(u.Port()) {
		return nil, fmt.Errorf("only port 443 is allowed")
	}
	ctx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, clientID, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/json")
	resp, err := metadataHTTPClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("answered %s", resp.Status)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxClientMetadataBytes+1))
	if err != nil {
		return nil, err
	}
	if len(body) > maxClientMetadataBytes {
		return nil, errors.New("the document is too large")
	}
	var doc clientMetadataDocument
	if err := json.Unmarshal(body, &doc); err != nil {
		return nil, fmt.Errorf("not a JSON document: %w", err)
	}
	if doc.ClientID != clientID {
		return nil, fmt.Errorf("its client_id %q does not match its address", doc.ClientID)
	}
	if len(doc.RedirectURIs) == 0 || len(doc.RedirectURIs) > maxRedirectURIs {
		return nil, errors.New("between 1 and 10 redirect_uris are required")
	}
	for _, uri := range doc.RedirectURIs {
		if !validRedirectURI(uri) {
			return nil, fmt.Errorf("redirect URI %q is not allowed", uri)
		}
	}
	// Such clients have no secret Koffan could check.
	if m := doc.TokenEndpointAuthMethod; m != "" && m != "none" {
		return nil, fmt.Errorf("token_endpoint_auth_method %q is not supported", m)
	}
	name := cleanClientName(doc.ClientName)
	if name == "" {
		name = u.Host
	}
	return &db.OAuthClient{ID: clientID, Name: name, RedirectURIs: doc.RedirectURIs, MetadataURL: clientID}, nil
}

// clientHost is shown next to a client's name on the consent page for
// clients identified by a metadata document: its domain is verified.
func clientHost(metadataURL string) string {
	if u, err := url.Parse(metadataURL); err == nil {
		return strings.ToLower(u.Hostname())
	}
	return ""
}
