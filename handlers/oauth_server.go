package handlers

import (
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"log"
	"net"
	"net/url"
	"os"
	"shopping-list/db"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/gofiber/fiber/v2"
)

// OAuth 2.1 authorization server for the MCP endpoint, following the MCP
// authorization specification: protected resource metadata (RFC 9728),
// authorization server metadata (RFC 8414), dynamic client registration
// (RFC 7591), client ID metadata documents, PKCE with S256 only, resource
// indicators (RFC 8707), rotating refresh tokens and token revocation
// (RFC 7009).
//
// People sign in on the authorize page the same way they sign in to Koffan
// (password or single sign-on), approve the application on a consent page,
// and can disconnect it again under Connected apps.

const (
	oauthCodeTTL            = 10 * time.Minute
	oauthConsentCookie      = "oauth_consent"
	maxRegisteredClients    = 5000
	maxRedirectURIs         = 10
	maxClientNameLength     = 100
	accessTokenPrefix       = "kfa_"
	refreshTokenPrefix      = "kfr_"
	authorizationCodePrefix = "kfc_"
	clientSecretPrefix      = "kfs_"
)

// MCPPrincipal is who a verified MCP request acts for.
type MCPPrincipal struct {
	WorkspaceID int64
	UserID      int64 // 0 without accounts and for API_TOKEN
	GrantID     int64 // 0 for API_TOKEN
	ClientName  string
	ExpiresAt   time.Time
}

// ==================== addresses ====================

// mcpResourceURL is the canonical address of the MCP endpoint.
func mcpResourceURL(c *fiber.Ctx) string { return publicOrigin(c) + MCPPath }

// resourceMetadataURL is where clients find out how to sign in.
func resourceMetadataURL(c *fiber.Ctx) string {
	return publicOrigin(c) + "/.well-known/oauth-protected-resource" + MCPPath
}

// ResourceMetadataURLFor builds the metadata URL for the 401 challenge of the
// MCP endpoint, which runs outside Fiber: origin is the request's origin.
func ResourceMetadataURLFor(origin string) string {
	if configured := PublicURL(); configured != "" {
		origin = configured
	}
	return origin + "/.well-known/oauth-protected-resource" + MCPPath
}

// resourceMatches reports whether a requested resource indicator names this
// MCP endpoint. With PUBLIC_URL the whole URL must match; without it the
// host comes from each request, so only the path is compared (this server
// only ever issues tokens for its own endpoint).
func resourceMatches(c *fiber.Ctx, resource string) bool {
	if resource == "" {
		return true
	}
	want := strings.TrimRight(mcpResourceURL(c), "/")
	got := strings.TrimRight(resource, "/")
	if got == want {
		return true
	}
	if PublicURL() != "" {
		return false
	}
	u, err := url.Parse(got)
	return err == nil && (u.Scheme == "http" || u.Scheme == "https") && u.Host != "" && u.Path == MCPPath && u.RawQuery == "" && u.Fragment == ""
}

// ==================== CORS ====================

// allowCORS lets browser-based MCP clients (inspectors, web apps) read the
// metadata and call the token endpoint. None of these endpoints use cookies.
func allowCORS(c *fiber.Ctx) bool {
	c.Set("Access-Control-Allow-Origin", "*")
	c.Set("Access-Control-Allow-Methods", "GET, POST, DELETE, OPTIONS")
	c.Set("Access-Control-Allow-Headers", "Authorization, Content-Type, Mcp-Session-Id, Mcp-Protocol-Version, Last-Event-ID")
	c.Set("Access-Control-Expose-Headers", "WWW-Authenticate, Mcp-Session-Id")
	c.Set("Access-Control-Max-Age", "86400")
	return c.Method() == fiber.MethodOptions
}

func corsOnly(next fiber.Handler) fiber.Handler {
	return func(c *fiber.Ctx) error {
		if allowCORS(c) {
			return c.SendStatus(fiber.StatusNoContent)
		}
		return next(c)
	}
}

// ==================== metadata ====================

// ProtectedResourceMetadata answers RFC 9728 discovery for the MCP endpoint.
func ProtectedResourceMetadata(c *fiber.Ctx) error {
	origin := publicOrigin(c)
	servers := []string{}
	if MCPOAuthEnabled() {
		servers = append(servers, origin)
	}
	c.Set(fiber.HeaderCacheControl, "public, max-age=300")
	return c.JSON(fiber.Map{
		"resource":                 origin + MCPPath,
		"authorization_servers":    servers,
		"scopes_supported":         []string{MCPScope},
		"bearer_methods_supported": []string{"header"},
		"resource_name":            "Koffan",
	})
}

// AuthorizationServerMetadata answers RFC 8414 discovery.
func AuthorizationServerMetadata(c *fiber.Ctx) error {
	origin := publicOrigin(c)
	meta := fiber.Map{
		"issuer":                                         origin,
		"authorization_endpoint":                         origin + "/oauth/authorize",
		"token_endpoint":                                 origin + "/oauth/token",
		"revocation_endpoint":                            origin + "/oauth/revoke",
		"response_types_supported":                       []string{"code"},
		"response_modes_supported":                       []string{"query"},
		"grant_types_supported":                          []string{"authorization_code", "refresh_token"},
		"code_challenge_methods_supported":               []string{"S256"},
		"token_endpoint_auth_methods_supported":          []string{"none", "client_secret_basic", "client_secret_post"},
		"revocation_endpoint_auth_methods_supported":     []string{"none", "client_secret_basic", "client_secret_post"},
		"scopes_supported":                               []string{MCPScope},
		"authorization_response_iss_parameter_supported": true,
		"client_id_metadata_document_supported":          MCPClientMetadataDocuments(),
	}
	if MCPDynamicRegistration() {
		meta["registration_endpoint"] = origin + "/oauth/register"
	}
	c.Set(fiber.HeaderCacheControl, "public, max-age=300")
	return c.JSON(meta)
}

// ==================== errors ====================

func oauthError(c *fiber.Ctx, status int, code, description string) error {
	c.Set(fiber.HeaderCacheControl, "no-store")
	return c.Status(status).JSON(fiber.Map{"error": code, "error_description": description})
}

// ==================== rate limiting ====================

// oauthLimiter is a small fixed-window limiter per client address, so open
// registration and the token endpoint cannot be hammered.
type oauthLimiter struct {
	mu      sync.Mutex
	limit   int
	window  time.Duration
	entries map[string]*oauthWindow
}

type oauthWindow struct {
	start time.Time
	count int
}

func newOAuthLimiter(limit int, window time.Duration) *oauthLimiter {
	return &oauthLimiter{limit: limit, window: window, entries: map[string]*oauthWindow{}}
}

func (l *oauthLimiter) allow(key string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := time.Now()
	if len(l.entries) > 10000 {
		for k, w := range l.entries {
			if now.Sub(w.start) > l.window {
				delete(l.entries, k)
			}
		}
	}
	w := l.entries[key]
	if w == nil || now.Sub(w.start) > l.window {
		l.entries[key] = &oauthWindow{start: now, count: 1}
		return true
	}
	w.count++
	return w.count <= l.limit
}

var (
	registerLimiter = newOAuthLimiter(20, time.Hour)
	tokenLimiter    = newOAuthLimiter(120, time.Minute)
)

// ==================== redirect URIs ====================

// isLoopbackHost reports whether a redirect goes back to the same machine.
func isLoopbackHost(host string) bool {
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(strings.Trim(host, "[]"))
	return ip != nil && ip.IsLoopback()
}

// validRedirectURI accepts https addresses, http only on the loopback
// interface (native apps, RFC 8252), and private-use schemes of desktop apps.
func validRedirectURI(raw string) bool {
	u, err := url.Parse(raw)
	if err != nil || u.Fragment != "" || raw != strings.TrimSpace(raw) || u.Scheme == "" {
		return false
	}
	switch strings.ToLower(u.Scheme) {
	case "https":
		return u.Host != ""
	case "http":
		return u.Host != "" && isLoopbackHost(u.Hostname())
	case "javascript", "data", "file", "vbscript", "blob", "about", "ftp", "ws", "wss":
		return false
	default:
		return true // private-use scheme, e.g. cursor://
	}
}

func redirectAllowed(raw string) bool {
	allow := MCPRedirectAllowlist()
	if len(allow) == 0 {
		return true
	}
	for _, prefix := range allow {
		if strings.HasPrefix(raw, prefix) {
			return true
		}
	}
	return false
}

// redirectRegistered matches a requested redirect URI against the client's.
// Loopback addresses may use any port (RFC 8252 section 7.3).
func redirectRegistered(client *db.OAuthClient, requested string) bool {
	for _, registered := range client.RedirectURIs {
		if requested == registered {
			return true
		}
		r, err1 := url.Parse(registered)
		q, err2 := url.Parse(requested)
		if err1 != nil || err2 != nil {
			continue
		}
		if r.Scheme == "http" && q.Scheme == "http" && isLoopbackHost(r.Hostname()) && r.Hostname() == q.Hostname() &&
			r.Path == q.Path && r.RawQuery == q.RawQuery {
			return true
		}
	}
	return false
}

// ==================== registration ====================

type registrationRequest struct {
	RedirectURIs            []string `json:"redirect_uris"`
	ClientName              string   `json:"client_name"`
	TokenEndpointAuthMethod string   `json:"token_endpoint_auth_method"`
	GrantTypes              []string `json:"grant_types"`
	ResponseTypes           []string `json:"response_types"`
	Scope                   string   `json:"scope"`
	ClientURI               string   `json:"client_uri"`
	LogoURI                 string   `json:"logo_uri"`
}

func cleanClientName(name string) string {
	name = strings.Join(strings.Fields(name), " ")
	if len(name) > maxClientNameLength {
		name = name[:maxClientNameLength]
	}
	return name
}

// OAuthRegister implements dynamic client registration (RFC 7591).
func OAuthRegister(c *fiber.Ctx) error {
	if !MCPDynamicRegistration() {
		return oauthError(c, fiber.StatusForbidden, "access_denied", "dynamic client registration is disabled")
	}
	if !registerLimiter.allow(ClientIP(c)) {
		return oauthError(c, fiber.StatusTooManyRequests, "temporarily_unavailable", "too many registrations")
	}
	if db.CountOAuthClients() >= maxRegisteredClients {
		db.CleanExpiredOAuth()
		if db.CountOAuthClients() >= maxRegisteredClients {
			return oauthError(c, fiber.StatusServiceUnavailable, "temporarily_unavailable", "too many registered clients")
		}
	}
	var req registrationRequest
	if err := json.Unmarshal(c.Body(), &req); err != nil {
		return oauthError(c, fiber.StatusBadRequest, "invalid_client_metadata", "the body must be a JSON object")
	}
	if len(req.RedirectURIs) == 0 || len(req.RedirectURIs) > maxRedirectURIs {
		return oauthError(c, fiber.StatusBadRequest, "invalid_redirect_uri", "between 1 and 10 redirect_uris are required")
	}
	for _, uri := range req.RedirectURIs {
		if !validRedirectURI(uri) {
			return oauthError(c, fiber.StatusBadRequest, "invalid_redirect_uri", "redirect URIs must use https, http on the loopback interface, or an application scheme: "+uri)
		}
		if !redirectAllowed(uri) {
			return oauthError(c, fiber.StatusBadRequest, "invalid_redirect_uri", "this server does not allow the redirect URI "+uri)
		}
	}
	for _, g := range req.GrantTypes {
		if g != "authorization_code" && g != "refresh_token" {
			return oauthError(c, fiber.StatusBadRequest, "invalid_client_metadata", "unsupported grant type "+g)
		}
	}
	for _, r := range req.ResponseTypes {
		if r != "code" {
			return oauthError(c, fiber.StatusBadRequest, "invalid_client_metadata", "unsupported response type "+r)
		}
	}
	method := req.TokenEndpointAuthMethod
	if method == "" {
		method = "client_secret_basic" // RFC 7591 default
	}
	if method != "none" && method != "client_secret_basic" && method != "client_secret_post" {
		return oauthError(c, fiber.StatusBadRequest, "invalid_client_metadata", "unsupported token_endpoint_auth_method "+method)
	}
	name := cleanClientName(req.ClientName)
	if name == "" {
		name = "MCP client"
	}
	client := &db.OAuthClient{
		ID:           randomSecret("kfcl_"),
		Name:         name,
		RedirectURIs: req.RedirectURIs,
	}
	secret := ""
	if method != "none" {
		secret = randomSecret(clientSecretPrefix)
		client.SecretHash = db.HashSecret(secret)
	}
	if err := db.SaveOAuthClient(client); err != nil {
		return oauthError(c, fiber.StatusInternalServerError, "server_error", "could not store the client")
	}
	log.Printf("[OAUTH] registered client %q (%s) with redirect URIs %v", client.Name, client.ID, client.RedirectURIs)
	resp := fiber.Map{
		"client_id":                  client.ID,
		"client_id_issued_at":        time.Now().Unix(),
		"client_name":                client.Name,
		"redirect_uris":              client.RedirectURIs,
		"grant_types":                []string{"authorization_code", "refresh_token"},
		"response_types":             []string{"code"},
		"token_endpoint_auth_method": method,
		"scope":                      MCPScope,
	}
	if secret != "" {
		resp["client_secret"] = secret
		resp["client_secret_expires_at"] = 0
	}
	c.Set(fiber.HeaderCacheControl, "no-store")
	return c.Status(fiber.StatusCreated).JSON(resp)
}

// lookupClient finds a registered client, or fetches the metadata document
// of a client identified by URL.
func lookupClient(c *fiber.Ctx, clientID string, refresh bool) (*db.OAuthClient, error) {
	if isMetadataClientID(clientID) {
		if !MCPClientMetadataDocuments() {
			return nil, sql.ErrNoRows
		}
		if !refresh {
			if stored, err := db.GetOAuthClient(clientID); err == nil {
				return stored, nil
			}
		}
		client, err := fetchClientMetadata(c.Context(), clientID)
		if err != nil {
			log.Printf("[OAUTH] client metadata document %s: %v", clientID, err)
			return nil, err
		}
		if err := db.SaveOAuthClient(client); err != nil {
			return nil, err
		}
		return client, nil
	}
	return db.GetOAuthClient(clientID)
}

// ==================== authorize ====================

// authorizeRequest is a validated authorization request.
type authorizeRequest struct {
	Client        *db.OAuthClient
	RedirectURI   string
	State         string
	CodeChallenge string
	Resource      string
	Scope         string
}

// parseAuthorize checks an authorization request. Problems with the client or
// its redirect URI are shown on the page (redirecting would hand the answer
// to an unverified address); everything else is sent back to the client.
func parseAuthorize(c *fiber.Ctx, get func(string) string) (*authorizeRequest, string, string) {
	clientID := get("client_id")
	if clientID == "" {
		return nil, "invalid_client", ""
	}
	client, err := lookupClient(c, clientID, c.Method() == fiber.MethodGet)
	if err != nil {
		return nil, "invalid_client", ""
	}
	redirectURI := get("redirect_uri")
	if redirectURI == "" && len(client.RedirectURIs) == 1 {
		redirectURI = client.RedirectURIs[0]
	}
	if redirectURI == "" || !redirectRegistered(client, redirectURI) || !redirectAllowed(redirectURI) {
		return nil, "invalid_redirect", ""
	}
	req := &authorizeRequest{Client: client, RedirectURI: redirectURI, State: get("state"), Resource: get("resource"), Scope: MCPScope}
	switch {
	case get("response_type") != "code":
		return req, "", "unsupported_response_type"
	case get("code_challenge") == "" || get("code_challenge_method") != "S256":
		return req, "", "invalid_request"
	case !resourceMatches(c, req.Resource):
		return req, "", "invalid_target"
	}
	for _, s := range strings.Fields(get("scope")) {
		if s != MCPScope {
			return req, "", "invalid_scope"
		}
	}
	req.CodeChallenge = get("code_challenge")
	return req, "", ""
}

// redirectWithError sends an OAuth error back to the client.
func redirectWithError(c *fiber.Ctx, req *authorizeRequest, code string) error {
	q := url.Values{"error": {code}, "iss": {publicOrigin(c)}}
	if req.State != "" {
		q.Set("state", req.State)
	}
	return c.Redirect(appendQuery(req.RedirectURI, q))
}

func appendQuery(target string, q url.Values) string {
	sep := "?"
	if strings.Contains(target, "?") {
		sep = "&"
	}
	return target + sep + q.Encode()
}

// consentWorkspaces lists the workspaces the signed-in person can approve.
func consentWorkspaces(c *fiber.Ctx) []db.Workspace {
	if !MultiUser() {
		return []db.Workspace{{ID: db.DefaultWorkspaceID}}
	}
	user := CurrentUser(c)
	if user == nil {
		return nil
	}
	workspaces, _ := db.WorkspacesForUser(user.ID)
	return workspaces
}

func renderOAuthPage(c *fiber.Ctx, status int, data fiber.Map) error {
	// The consent page must never be framed (clickjacking) or cached.
	c.Set("X-Frame-Options", "DENY")
	c.Set("Content-Security-Policy", "frame-ancestors 'none'")
	c.Set(fiber.HeaderCacheControl, "no-store")
	c.Set("Referrer-Policy", "no-referrer")
	return c.Status(status).Render("oauth_consent", withPageI18n(c, data), "")
}

// OAuthAuthorize shows the consent page. It sits behind the login: a visitor
// without a session is sent to sign in first and comes back here.
func OAuthAuthorize(c *fiber.Ctx) error {
	if !MCPOAuthEnabled() {
		return notFound(c)
	}
	if !proxyApproved(c) {
		return renderOAuthPage(c, fiber.StatusForbidden, fiber.Map{"PageError": "proxy"})
	}
	req, pageError, redirectError := parseAuthorize(c, func(k string) string { return c.Query(k) })
	if pageError != "" {
		return renderOAuthPage(c, fiber.StatusBadRequest, fiber.Map{"PageError": pageError})
	}
	if redirectError != "" {
		return redirectWithError(c, req, redirectError)
	}
	workspaces := consentWorkspaces(c)
	if len(workspaces) == 0 {
		return c.Redirect("/workspaces")
	}
	consent := randomSecret("")
	c.Cookie(&fiber.Cookie{
		Name: oauthConsentCookie, Value: consent, Path: "/oauth/", HTTPOnly: true,
		Secure: isSecureConnection(c), SameSite: "Strict", Expires: time.Now().Add(oauthCodeTTL),
	})
	redirect, _ := url.Parse(req.RedirectURI)
	redirectHost := redirect.Host
	if redirectHost == "" {
		redirectHost = redirect.Scheme + ":"
	}
	return renderOAuthPage(c, fiber.StatusOK, fiber.Map{
		"Client":        req.Client.Name,
		"ClientID":      req.Client.ID,
		"RedirectURI":   req.RedirectURI,
		"RedirectHost":  redirectHost,
		"State":         req.State,
		"CodeChallenge": req.CodeChallenge,
		"Resource":      req.Resource,
		"Consent":       consent,
		"Workspaces":    workspaces,
		"Current":       WorkspaceID(c),
		"MultiUser":     MultiUser(),
		"ClientHost":    metadataHost(req.Client),
		"ProxyUser":     proxyUser(c),
	})
}

// OAuthAuthorizeDecision handles Allow or Deny on the consent page.
func OAuthAuthorizeDecision(c *fiber.Ctx) error {
	if !MCPOAuthEnabled() {
		return notFound(c)
	}
	if crossOriginRequest(c) {
		return sendError(c, fiber.StatusForbidden, "error.forbidden")
	}
	if !proxyApproved(c) {
		return renderOAuthPage(c, fiber.StatusForbidden, fiber.Map{"PageError": "proxy"})
	}
	cookie := c.Cookies(oauthConsentCookie)
	c.Cookie(&fiber.Cookie{Name: oauthConsentCookie, Value: "", Path: "/oauth/", Expires: time.Now().Add(-time.Hour), HTTPOnly: true})
	if cookie == "" || subtle.ConstantTimeCompare([]byte(cookie), []byte(c.FormValue("consent"))) != 1 {
		return renderOAuthPage(c, fiber.StatusBadRequest, fiber.Map{"PageError": "expired"})
	}
	req, pageError, redirectError := parseAuthorize(c, func(k string) string { return c.FormValue(k) })
	if pageError != "" {
		return renderOAuthPage(c, fiber.StatusBadRequest, fiber.Map{"PageError": pageError})
	}
	if redirectError != "" {
		return redirectWithError(c, req, redirectError)
	}
	if c.FormValue("decision") != "allow" {
		log.Printf("[OAUTH] access for client %q denied", req.Client.Name)
		return redirectWithError(c, req, "access_denied")
	}

	workspaceID := db.DefaultWorkspaceID
	var userID int64
	if MultiUser() {
		user := CurrentUser(c)
		if user == nil {
			return redirectToLogin(c)
		}
		userID = user.ID
		chosen, err := strconv.ParseInt(c.FormValue("workspace_id"), 10, 64)
		if err != nil || db.MemberRole(chosen, user.ID) == "" {
			return renderOAuthPage(c, fiber.StatusBadRequest, fiber.Map{"PageError": "expired"})
		}
		workspaceID = chosen
	}
	grantID, err := db.CreateOAuthGrant(req.Client.ID, userID, workspaceID, MCPScope)
	if err != nil {
		return redirectWithError(c, req, "server_error")
	}
	code := randomSecret(authorizationCodePrefix)
	if err := db.SaveOAuthCode(code, db.OAuthCode{
		GrantID: grantID, ClientID: req.Client.ID, RedirectURI: req.RedirectURI,
		CodeChallenge: req.CodeChallenge, Resource: req.Resource, ExpiresAt: time.Now().Add(oauthCodeTTL).Unix(),
	}); err != nil {
		return redirectWithError(c, req, "server_error")
	}
	log.Printf("[OAUTH] client %q approved for workspace %d (user %d), grant %d", req.Client.Name, workspaceID, userID, grantID)
	q := url.Values{"code": {code}, "iss": {publicOrigin(c)}}
	if req.State != "" {
		q.Set("state", req.State)
	}
	return c.Redirect(appendQuery(req.RedirectURI, q))
}

// ==================== token ====================

// authenticateClient checks the client's credentials at the token and
// revocation endpoints: HTTP Basic, form fields, or none for public clients.
func authenticateClient(c *fiber.Ctx) (*db.OAuthClient, bool) {
	clientID, secret := c.FormValue("client_id"), c.FormValue("client_secret")
	if auth := c.Get(fiber.HeaderAuthorization); strings.HasPrefix(strings.ToLower(auth), "basic ") {
		raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(auth[6:]))
		if err != nil {
			return nil, false
		}
		id, pass, ok := strings.Cut(string(raw), ":")
		if !ok {
			return nil, false
		}
		id, _ = url.QueryUnescape(id)
		pass, _ = url.QueryUnescape(pass)
		clientID, secret = id, pass
	}
	if clientID == "" {
		return nil, false
	}
	client, err := lookupClient(c, clientID, false)
	if err != nil {
		return nil, false
	}
	if client.SecretHash != "" {
		if secret == "" || subtle.ConstantTimeCompare([]byte(db.HashSecret(secret)), []byte(client.SecretHash)) != 1 {
			return nil, false
		}
	}
	return client, true
}

// GrantPrincipal checks that an approval still holds: the account still
// exists and belongs to the workspace, and the accounts setting has not
// changed since (an account approval stops working without accounts, and a
// shared-password approval stops working with them).
func GrantPrincipal(grant *db.OAuthGrant) (*MCPPrincipal, bool) {
	p := &MCPPrincipal{WorkspaceID: grant.WorkspaceID, UserID: grant.UserID, GrantID: grant.ID, ClientName: grant.ClientName}
	if MultiUser() {
		if grant.UserID == 0 || db.MemberRole(grant.WorkspaceID, grant.UserID) == "" {
			return nil, false
		}
		return p, true
	}
	if grant.UserID != 0 || grant.WorkspaceID != db.DefaultWorkspaceID {
		return nil, false
	}
	return p, true
}

func pkceMatches(verifier, challenge string) bool {
	if len(verifier) < 43 || len(verifier) > 128 {
		return false
	}
	sum := sha256.Sum256([]byte(verifier))
	return subtle.ConstantTimeCompare([]byte(base64.RawURLEncoding.EncodeToString(sum[:])), []byte(challenge)) == 1
}

// issueTokens creates a new access and refresh token for a grant.
func issueTokens(c *fiber.Ctx, grant *db.OAuthGrant, resource string) error {
	access := randomSecret(accessTokenPrefix)
	refresh := randomSecret(refreshTokenPrefix)
	accessTTL := MCPAccessTokenTTL()
	now := time.Now()
	if err := db.SaveOAuthToken(access, db.OAuthToken{GrantID: grant.ID, Kind: db.TokenAccess, Resource: resource, ExpiresAt: now.Add(accessTTL).Unix()}); err != nil {
		return oauthError(c, fiber.StatusInternalServerError, "server_error", "could not store the token")
	}
	if err := db.SaveOAuthToken(refresh, db.OAuthToken{GrantID: grant.ID, Kind: db.TokenRefresh, Resource: resource, ExpiresAt: now.Add(MCPRefreshTokenTTL()).Unix()}); err != nil {
		return oauthError(c, fiber.StatusInternalServerError, "server_error", "could not store the token")
	}
	db.TouchOAuthGrant(grant.ID)
	c.Set(fiber.HeaderCacheControl, "no-store")
	c.Set("Pragma", "no-cache")
	return c.JSON(fiber.Map{
		"access_token":  access,
		"token_type":    "Bearer",
		"expires_in":    int(accessTTL.Seconds()),
		"refresh_token": refresh,
		"scope":         MCPScope,
	})
}

// OAuthToken exchanges an authorization code or a refresh token.
func OAuthToken(c *fiber.Ctx) error {
	if !MCPOAuthEnabled() {
		return oauthError(c, fiber.StatusNotFound, "invalid_request", "OAuth is disabled")
	}
	if !tokenLimiter.allow(ClientIP(c)) {
		return oauthError(c, fiber.StatusTooManyRequests, "temporarily_unavailable", "too many requests")
	}
	client, ok := authenticateClient(c)
	if !ok {
		c.Set("WWW-Authenticate", `Basic realm="koffan"`)
		return oauthError(c, fiber.StatusUnauthorized, "invalid_client", "client authentication failed")
	}
	switch c.FormValue("grant_type") {
	case "authorization_code":
		return exchangeCode(c, client)
	case "refresh_token":
		return exchangeRefresh(c, client)
	default:
		return oauthError(c, fiber.StatusBadRequest, "unsupported_grant_type", "use authorization_code or refresh_token")
	}
}

func exchangeCode(c *fiber.Ctx, client *db.OAuthClient) error {
	code, err := db.ConsumeOAuthCode(c.FormValue("code"))
	if err != nil {
		if errors.Is(err, db.ErrCodeUsed) {
			log.Printf("[OAUTH] authorization code reused by client %q: approval revoked", client.Name)
		}
		return oauthError(c, fiber.StatusBadRequest, "invalid_grant", "the authorization code is invalid")
	}
	switch {
	case code.ClientID != client.ID:
		return oauthError(c, fiber.StatusBadRequest, "invalid_grant", "the code belongs to another client")
	case code.ExpiresAt < time.Now().Unix():
		return oauthError(c, fiber.StatusBadRequest, "invalid_grant", "the authorization code expired")
	case c.FormValue("redirect_uri") != "" && c.FormValue("redirect_uri") != code.RedirectURI:
		return oauthError(c, fiber.StatusBadRequest, "invalid_grant", "redirect_uri does not match")
	case !pkceMatches(c.FormValue("code_verifier"), code.CodeChallenge):
		return oauthError(c, fiber.StatusBadRequest, "invalid_grant", "PKCE verification failed")
	}
	resource := code.Resource
	if r := c.FormValue("resource"); r != "" {
		if (resource != "" && strings.TrimRight(r, "/") != strings.TrimRight(resource, "/")) || !resourceMatches(c, r) {
			return oauthError(c, fiber.StatusBadRequest, "invalid_target", "the resource does not match")
		}
		resource = r
	}
	grant, err := db.GetOAuthGrant(code.GrantID)
	if err != nil {
		return oauthError(c, fiber.StatusBadRequest, "invalid_grant", "the approval was revoked")
	}
	if _, ok := GrantPrincipal(grant); !ok {
		return oauthError(c, fiber.StatusBadRequest, "invalid_grant", "the approval no longer applies")
	}
	return issueTokens(c, grant, resource)
}

func exchangeRefresh(c *fiber.Ctx, client *db.OAuthClient) error {
	value := c.FormValue("refresh_token")
	token, err := db.GetOAuthToken(value)
	if err != nil || token.Kind != db.TokenRefresh || token.ExpiresAt < time.Now().Unix() {
		return oauthError(c, fiber.StatusBadRequest, "invalid_grant", "the refresh token is invalid")
	}
	grant, err := db.GetOAuthGrant(token.GrantID)
	if err != nil {
		return oauthError(c, fiber.StatusBadRequest, "invalid_grant", "the approval was revoked")
	}
	if grant.ClientID != client.ID {
		return oauthError(c, fiber.StatusBadRequest, "invalid_grant", "the token belongs to another client")
	}
	if r := c.FormValue("resource"); r != "" && (!resourceMatches(c, r) || (token.Resource != "" && strings.TrimRight(r, "/") != strings.TrimRight(token.Resource, "/"))) {
		return oauthError(c, fiber.StatusBadRequest, "invalid_target", "the resource does not match")
	}
	fresh, err := db.UseRefreshToken(value)
	if err != nil {
		return oauthError(c, fiber.StatusInternalServerError, "server_error", "could not use the token")
	}
	if !fresh {
		// A refresh token is only good once. Seeing it again means someone
		// else has a copy: end the whole approval.
		db.DeleteOAuthGrant(grant.ID)
		log.Printf("[OAUTH] refresh token reused for client %q: approval %d revoked", client.Name, grant.ID)
		return oauthError(c, fiber.StatusBadRequest, "invalid_grant", "the refresh token was already used")
	}
	if _, ok := GrantPrincipal(grant); !ok {
		return oauthError(c, fiber.StatusBadRequest, "invalid_grant", "the approval no longer applies")
	}
	return issueTokens(c, grant, token.Resource)
}

// OAuthRevoke implements RFC 7009. Revoking a refresh token ends the whole
// approval; revoking an access token only that token. Unknown tokens are
// answered with 200 as the RFC asks.
func OAuthRevoke(c *fiber.Ctx) error {
	if !MCPOAuthEnabled() {
		return oauthError(c, fiber.StatusNotFound, "invalid_request", "OAuth is disabled")
	}
	client, ok := authenticateClient(c)
	if !ok {
		return oauthError(c, fiber.StatusUnauthorized, "invalid_client", "client authentication failed")
	}
	value := c.FormValue("token")
	if token, err := db.GetOAuthToken(value); err == nil {
		if grant, err := db.GetOAuthGrant(token.GrantID); err == nil && grant.ClientID == client.ID {
			if token.Kind == db.TokenRefresh {
				db.DeleteOAuthGrant(grant.ID)
			} else {
				db.DeleteOAuthToken(value)
			}
		}
	}
	c.Set(fiber.HeaderCacheControl, "no-store")
	return c.SendStatus(fiber.StatusOK)
}

// ==================== bearer tokens at /mcp ====================

// ErrInvalidMCPToken is returned for unknown, expired or revoked tokens.
var ErrInvalidMCPToken = errors.New("invalid or expired token")

// VerifyMCPToken resolves a bearer token presented at the MCP endpoint.
func VerifyMCPToken(value string) (*MCPPrincipal, error) {
	if MCPAPITokenAllowed() && !strings.HasPrefix(value, accessTokenPrefix) {
		expected := APIToken()
		if subtle.ConstantTimeCompare([]byte(value), []byte(expected)) == 1 {
			// API_TOKEN never expires; report a day so callers have a bound.
			return &MCPPrincipal{WorkspaceID: APIWorkspaceID(), ClientName: "API_TOKEN", ExpiresAt: time.Now().Add(24 * time.Hour)}, nil
		}
	}
	if !MCPOAuthEnabled() || !strings.HasPrefix(value, accessTokenPrefix) {
		return nil, ErrInvalidMCPToken
	}
	token, err := db.GetOAuthToken(value)
	if err != nil || token.Kind != db.TokenAccess || token.ExpiresAt < time.Now().Unix() {
		return nil, ErrInvalidMCPToken
	}
	if configured := PublicURL(); configured != "" && token.Resource != "" && strings.TrimRight(token.Resource, "/") != configured+MCPPath {
		return nil, ErrInvalidMCPToken
	}
	grant, err := db.GetOAuthGrant(token.GrantID)
	if err != nil {
		return nil, ErrInvalidMCPToken
	}
	principal, ok := GrantPrincipal(grant)
	if !ok {
		return nil, ErrInvalidMCPToken
	}
	if MultiUser() {
		if _, err := db.GetWorkspace(principal.WorkspaceID); err != nil {
			return nil, ErrInvalidMCPToken
		}
	}
	principal.ExpiresAt = time.Unix(token.ExpiresAt, 0)
	db.TouchOAuthGrant(grant.ID)
	return principal, nil
}

// APIToken is the REST API token from the environment.
func APIToken() string { return os.Getenv("API_TOKEN") }

// PublicOrigin is the scheme and host clients use to reach Koffan.
func PublicOrigin(c *fiber.Ctx) string { return publicOrigin(c) }

// AllowCORS sets the CORS headers of the MCP and OAuth endpoints and reports
// whether the request is a preflight that is answered by them alone.
func AllowCORS(c *fiber.Ctx) bool { return allowCORS(c) }

// CORSOnly wraps an endpoint that browsers may call from other origins.
func CORSOnly(next fiber.Handler) fiber.Handler { return corsOnly(next) }

// metadataHost is the verified domain of a client identified by its metadata
// document, shown under its name; "" for registered clients, whose name is
// only what they claim.
func metadataHost(client *db.OAuthClient) string {
	if client.MetadataURL == "" {
		return ""
	}
	return clientHost(client.MetadataURL)
}

// proxyApproved guards the consent page when Koffan's own sign-in is off
// (DISABLE_AUTH): an authenticating reverse proxy is then the only thing
// between a visitor and connecting an app. With TRUSTED_PROXIES the page
// only answers requests that came through that proxy (not someone reaching
// the container port directly), and with AUTH_PROXY_USER_HEADER only when
// the proxy names a signed-in user.
func proxyApproved(c *fiber.Ctx) bool {
	if !isAuthDisabled() {
		return true
	}
	if TrustedProxiesConfigured() && !FromTrustedProxy(c) {
		return false
	}
	if header := AuthProxyUserHeader(); header != "" && (!TrustedProxiesConfigured() || strings.TrimSpace(c.Get(header)) == "") {
		return false
	}
	return true
}

// proxyUser is the user the authenticating proxy signed in, for the consent
// page; "" unless it comes from a trusted proxy.
func proxyUser(c *fiber.Ctx) string {
	if header := AuthProxyUserHeader(); header != "" && isAuthDisabled() && TrustedProxiesConfigured() && FromTrustedProxy(c) {
		return strings.TrimSpace(c.Get(header))
	}
	return ""
}
