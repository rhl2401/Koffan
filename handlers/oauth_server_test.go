package handlers

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	"shopping-list/db"

	"github.com/gofiber/fiber/v2"
)

// captureViews records what a page was rendered with, so tests can read the
// consent page's hidden fields without parsing HTML.
type captureViews struct{ last *fiber.Map }

func (v *captureViews) Load() error { return nil }
func (v *captureViews) Render(out io.Writer, name string, binding interface{}, _ ...string) error {
	m := binding.(fiber.Map)
	*v.last = m
	_, err := io.WriteString(out, "rendered:"+name)
	return err
}

type oauthHarness struct {
	t        *testing.T
	app      *fiber.App
	rendered fiber.Map
}

const oauthPublicURL = "https://koffan.test"

func newOAuthHarness(t *testing.T, multiUser bool) *oauthHarness {
	t.Helper()
	t.Setenv("MULTI_USER", strconv.FormatBool(multiUser))
	t.Setenv("APP_PASSWORD", "shared password")
	t.Setenv("DISABLE_AUTH", "")
	t.Setenv(EnvMCPEnabled, "true")
	t.Setenv(EnvMCPOAuthEnabled, "")
	t.Setenv(EnvMCPAllowAPIToken, "")
	t.Setenv(EnvMCPDynamicRegistration, "")
	t.Setenv(EnvMCPClientMetadataDocs, "")
	t.Setenv(EnvMCPRedirectAllowlist, "")
	t.Setenv(EnvPublicURL, oauthPublicURL)
	t.Setenv("API_TOKEN", "")
	t.Setenv(EnvTrustedProxies, "")
	t.Setenv(EnvAuthProxyUserHeader, "")
	initTestDatabase(t)
	h := &oauthHarness{t: t}
	app := fiber.New(fiber.Config{Views: &captureViews{last: &h.rendered}})
	app.Post("/login", Login)
	app.All("/.well-known/oauth-protected-resource/mcp", CORSOnly(ProtectedResourceMetadata))
	app.All("/.well-known/oauth-authorization-server", CORSOnly(AuthorizationServerMetadata))
	app.All("/oauth/register", CORSOnly(OAuthRegister))
	app.All("/oauth/token", CORSOnly(OAuthToken))
	app.All("/oauth/revoke", CORSOnly(OAuthRevoke))
	app.Use(AuthMiddleware)
	RegisterRoutes(app, nil)
	h.app = app
	// Each test starts with fresh rate limits.
	registerLimiter = newOAuthLimiter(20, time.Hour)
	tokenLimiter = newOAuthLimiter(120, time.Minute)
	return h
}

func (h *oauthHarness) json(method, path string, body interface{}, headers map[string]string) (int, map[string]interface{}, http.Header) {
	h.t.Helper()
	var reader io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		reader = strings.NewReader(string(b))
	}
	req := httptest.NewRequest(method, path, reader)
	req.Header.Set("Content-Type", "application/json")
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := h.app.Test(req, 30_000)
	if err != nil {
		h.t.Fatal(err)
	}
	defer resp.Body.Close()
	var out map[string]interface{}
	json.NewDecoder(resp.Body).Decode(&out)
	return resp.StatusCode, out, resp.Header
}

func (h *oauthHarness) form(path string, form url.Values, headers map[string]string) (int, map[string]interface{}) {
	h.t.Helper()
	r := authDo(h.t, h.app, "", "POST", path, form, headers)
	var out map[string]interface{}
	json.Unmarshal([]byte(r.body), &out)
	return r.status, out
}

func (h *oauthHarness) register(redirects []string, method string) (string, string) {
	h.t.Helper()
	body := map[string]interface{}{"client_name": "Test Client", "redirect_uris": redirects}
	if method != "" {
		body["token_endpoint_auth_method"] = method
	}
	status, out, _ := h.json("POST", "/oauth/register", body, nil)
	if status != http.StatusCreated {
		h.t.Fatalf("register: %d %v", status, out)
	}
	secret, _ := out["client_secret"].(string)
	return out["client_id"].(string), secret
}

func pkcePair() (string, string) {
	verifier := strings.Repeat("v", 20) + randomSecret("")[:30]
	sum := sha256.Sum256([]byte(verifier))
	return verifier, base64.RawURLEncoding.EncodeToString(sum[:])
}

func authorizeQuery(clientID, redirect, challenge string, extra url.Values) string {
	q := url.Values{
		"response_type": {"code"}, "client_id": {clientID}, "redirect_uri": {redirect},
		"code_challenge": {challenge}, "code_challenge_method": {"S256"}, "state": {"st4te"},
		"resource": {oauthPublicURL + "/mcp"}, "scope": {"koffan"},
	}
	for k, v := range extra {
		q[k] = v
	}
	return "/oauth/authorize?" + q.Encode()
}

// consent opens the consent page as session and answers it.
func (h *oauthHarness) consent(session, query, decision string, workspace int64) authResult {
	h.t.Helper()
	page := authDo(h.t, h.app, session, "GET", query, nil, nil)
	if page.status != http.StatusOK || page.body != "rendered:oauth_consent" || h.rendered["Consent"] == nil {
		h.t.Fatalf("consent page: %d %q %q", page.status, page.location, page.body)
	}
	cookie := cookieValue(page.header, oauthConsentCookie)
	form := url.Values{"decision": {decision}, "consent": {h.rendered["Consent"].(string)}}
	for _, k := range []string{"client_id", "redirect_uri", "state", "code_challenge", "code_challenge_method", "response_type", "resource"} {
		u, _ := url.Parse(query)
		form.Set(k, u.Query().Get(k))
	}
	if workspace != 0 {
		form.Set("workspace_id", strconv.FormatInt(workspace, 10))
	}
	cookies := oauthConsentCookie + "=" + cookie
	if session != "" {
		cookies += "; " + SessionCookieName + "=" + session
	}
	return authDo(h.t, h.app, "", "POST", "/oauth/authorize", form, map[string]string{"Cookie": cookies, "Sec-Fetch-Site": "same-origin"})
}

func codeFrom(t *testing.T, location, redirect string) string {
	t.Helper()
	u, err := url.Parse(location)
	if err != nil || !strings.HasPrefix(location, redirect+"?") {
		t.Fatalf("not redirected to the client: %q", location)
	}
	q := u.Query()
	if q.Get("state") != "st4te" || q.Get("iss") != oauthPublicURL || q.Get("code") == "" {
		t.Fatalf("bad redirect: %q", location)
	}
	return q.Get("code")
}

func sharedSession(t *testing.T) string {
	t.Helper()
	id := generateSessionID()
	if err := db.CreateSession(id, time.Now().Add(time.Hour).Unix()); err != nil {
		t.Fatal(err)
	}
	return id
}

func TestOAuthDiscoveryDocuments(t *testing.T) {
	h := newOAuthHarness(t, false)
	status, pr, hdr := h.json("GET", "/.well-known/oauth-protected-resource/mcp", nil, nil)
	if status != 200 || pr["resource"] != oauthPublicURL+"/mcp" || hdr.Get("Access-Control-Allow-Origin") != "*" {
		t.Fatalf("protected resource metadata: %d %v", status, pr)
	}
	if servers := pr["authorization_servers"].([]interface{}); len(servers) != 1 || servers[0] != oauthPublicURL {
		t.Fatalf("authorization_servers = %v", servers)
	}
	status, as, _ := h.json("GET", "/.well-known/oauth-authorization-server", nil, nil)
	if status != 200 || as["issuer"] != oauthPublicURL || as["token_endpoint"] != oauthPublicURL+"/oauth/token" ||
		as["registration_endpoint"] != oauthPublicURL+"/oauth/register" || as["client_id_metadata_document_supported"] != false {
		t.Fatalf("authorization server metadata: %v", as)
	}
	if methods := as["code_challenge_methods_supported"].([]interface{}); len(methods) != 1 || methods[0] != "S256" {
		t.Fatalf("PKCE methods = %v", methods)
	}
	// Preflight requests are answered for browser clients.
	if r := authDo(t, h.app, "", "OPTIONS", "/oauth/token", nil, nil); r.status != http.StatusNoContent {
		t.Fatalf("preflight: %d", r.status)
	}
	// Registration can be switched off.
	t.Setenv(EnvMCPDynamicRegistration, "false")
	_, as, _ = h.json("GET", "/.well-known/oauth-authorization-server", nil, nil)
	if _, ok := as["registration_endpoint"]; ok {
		t.Fatal("registration endpoint advertised while disabled")
	}
	if status, _, _ := h.json("POST", "/oauth/register", map[string]interface{}{"redirect_uris": []string{"https://a.example/cb"}}, nil); status != http.StatusForbidden {
		t.Fatalf("registration while disabled: %d", status)
	}
	// Without PUBLIC_URL the address follows the request (reverse proxies).
	t.Setenv(EnvPublicURL, "")
	_, pr, _ = h.json("GET", "/.well-known/oauth-protected-resource/mcp", nil, map[string]string{"X-Forwarded-Proto": "https", "X-Forwarded-Host": "lists.example.org"})
	if pr["resource"] != "https://lists.example.org/mcp" {
		t.Fatalf("derived resource = %v", pr["resource"])
	}
}

func TestOAuthFullFlowWithoutAccounts(t *testing.T) {
	h := newOAuthHarness(t, false)
	redirect := "https://client.example/callback"
	clientID, secret := h.register([]string{redirect}, "none")
	if secret != "" {
		t.Fatal("a public client got a secret")
	}
	verifier, challenge := pkcePair()
	query := authorizeQuery(clientID, redirect, challenge, nil)

	// Not signed in: sent to the login page and back.
	r := authDo(t, h.app, "", "GET", query, nil, nil)
	if r.status != http.StatusFound || !strings.HasPrefix(r.location, "/login?next=") {
		t.Fatalf("authorize without session: %d %q", r.status, r.location)
	}
	login := authDo(t, h.app, "", "POST", "/login", url.Values{"password": {"shared password"}, "next": {query}}, nil)
	if login.location != query {
		t.Fatalf("login did not return to the consent page: %q", login.location)
	}
	session := cookieValue(login.header, SessionCookieName)

	r = h.consent(session, query, "allow", 0)
	code := codeFrom(t, r.location, redirect)

	status, tok := h.form("/oauth/token", url.Values{"grant_type": {"authorization_code"}, "code": {code}, "code_verifier": {verifier},
		"client_id": {clientID}, "redirect_uri": {redirect}, "resource": {oauthPublicURL + "/mcp"}}, nil)
	if status != 200 || tok["token_type"] != "Bearer" || tok["refresh_token"] == nil || tok["expires_in"].(float64) != 3600 {
		t.Fatalf("token: %d %v", status, tok)
	}
	access, refresh := tok["access_token"].(string), tok["refresh_token"].(string)
	p, err := VerifyMCPToken(access)
	if err != nil || p.WorkspaceID != db.DefaultWorkspaceID || p.UserID != 0 || p.ClientName != "Test Client" {
		t.Fatalf("verify: %#v %v", p, err)
	}
	if _, err := VerifyMCPToken(refresh); err == nil {
		t.Fatal("a refresh token opened the MCP endpoint")
	}

	// The code works once; presenting it again revokes the approval.
	if status, out := h.form("/oauth/token", url.Values{"grant_type": {"authorization_code"}, "code": {code}, "code_verifier": {verifier}, "client_id": {clientID}}, nil); status != 400 || out["error"] != "invalid_grant" {
		t.Fatalf("code reuse: %d %v", status, out)
	}
	if _, err := VerifyMCPToken(access); err == nil {
		t.Fatal("tokens survived a reused code")
	}

	// A new approval, then refresh rotation and theft detection.
	verifier, challenge = pkcePair()
	query = authorizeQuery(clientID, redirect, challenge, nil)
	code = codeFrom(t, h.consent(session, query, "allow", 0).location, redirect)
	_, tok = h.form("/oauth/token", url.Values{"grant_type": {"authorization_code"}, "code": {code}, "code_verifier": {verifier}, "client_id": {clientID}}, nil)
	refresh = tok["refresh_token"].(string)
	status, tok2 := h.form("/oauth/token", url.Values{"grant_type": {"refresh_token"}, "refresh_token": {refresh}, "client_id": {clientID}}, nil)
	if status != 200 || tok2["refresh_token"] == refresh {
		t.Fatalf("refresh: %d %v", status, tok2)
	}
	if _, err := VerifyMCPToken(tok2["access_token"].(string)); err != nil {
		t.Fatalf("refreshed access token rejected: %v", err)
	}
	if status, _ := h.form("/oauth/token", url.Values{"grant_type": {"refresh_token"}, "refresh_token": {refresh}, "client_id": {clientID}}, nil); status != 400 {
		t.Fatalf("old refresh token reused: %d", status)
	}
	if _, err := VerifyMCPToken(tok2["access_token"].(string)); err == nil {
		t.Fatal("reusing a refresh token must end the approval")
	}

	// Revocation of a refresh token ends the approval.
	verifier, challenge = pkcePair()
	query = authorizeQuery(clientID, redirect, challenge, nil)
	code = codeFrom(t, h.consent(session, query, "allow", 0).location, redirect)
	_, tok = h.form("/oauth/token", url.Values{"grant_type": {"authorization_code"}, "code": {code}, "code_verifier": {verifier}, "client_id": {clientID}}, nil)
	if status, _ := h.form("/oauth/revoke", url.Values{"token": {tok["refresh_token"].(string)}, "client_id": {clientID}}, nil); status != 200 {
		t.Fatalf("revoke: %d", status)
	}
	if _, err := VerifyMCPToken(tok["access_token"].(string)); err == nil {
		t.Fatal("revoked approval still works")
	}

	// Approvals stop working when accounts are switched on.
	verifier, challenge = pkcePair()
	query = authorizeQuery(clientID, redirect, challenge, nil)
	code = codeFrom(t, h.consent(session, query, "allow", 0).location, redirect)
	_, tok = h.form("/oauth/token", url.Values{"grant_type": {"authorization_code"}, "code": {code}, "code_verifier": {verifier}, "client_id": {clientID}}, nil)
	t.Setenv("MULTI_USER", "true")
	if _, err := VerifyMCPToken(tok["access_token"].(string)); err == nil {
		t.Fatal("a shared-password approval survived switching accounts on")
	}
}

func TestOAuthRejectsBadRequests(t *testing.T) {
	h := newOAuthHarness(t, false)
	redirect := "https://client.example/callback"
	clientID, secret := h.register([]string{redirect}, "client_secret_post")
	if !strings.HasPrefix(secret, clientSecretPrefix) {
		t.Fatalf("confidential client secret = %q", secret)
	}
	session := sharedSession(t)
	verifier, challenge := pkcePair()

	// Client or redirect problems are shown, never redirected.
	for name, q := range map[string]string{
		"unknown client":     authorizeQuery("nope", redirect, challenge, nil),
		"other redirect":     authorizeQuery(clientID, "https://evil.example/callback", challenge, nil),
		"redirect lookalike": authorizeQuery(clientID, redirect+"/../x", challenge, nil),
	} {
		r := authDo(t, h.app, session, "GET", q, nil, nil)
		if r.status != http.StatusBadRequest || r.location != "" || h.rendered["PageError"] == nil {
			t.Fatalf("%s: %d %q", name, r.status, r.location)
		}
	}
	// Other problems go back to the client with an error.
	for name, c := range map[string]struct {
		extra url.Values
		want  string
	}{
		"no PKCE":        {url.Values{"code_challenge": {""}}, "invalid_request"},
		"plain PKCE":     {url.Values{"code_challenge_method": {"plain"}}, "invalid_request"},
		"token response": {url.Values{"response_type": {"token"}}, "unsupported_response_type"},
		"other resource": {url.Values{"resource": {"https://other.example/mcp"}}, "invalid_target"},
		"other scope":    {url.Values{"scope": {"admin"}}, "invalid_scope"},
	} {
		r := authDo(t, h.app, session, "GET", authorizeQuery(clientID, redirect, challenge, c.extra), nil, nil)
		u, _ := url.Parse(r.location)
		if r.status != http.StatusFound || !strings.HasPrefix(r.location, redirect) || u.Query().Get("error") != c.want || u.Query().Get("state") != "st4te" {
			t.Fatalf("%s: %d %q", name, r.status, r.location)
		}
	}

	// Deny.
	r := h.consent(session, authorizeQuery(clientID, redirect, challenge, nil), "deny", 0)
	if u, _ := url.Parse(r.location); u.Query().Get("error") != "access_denied" {
		t.Fatalf("deny: %q", r.location)
	}

	// The consent form needs its cookie and a same-origin request.
	page := authDo(t, h.app, session, "GET", authorizeQuery(clientID, redirect, challenge, nil), nil, nil)
	_ = page
	forged := url.Values{"decision": {"allow"}, "consent": {"guess"}, "client_id": {clientID}, "redirect_uri": {redirect},
		"code_challenge": {challenge}, "code_challenge_method": {"S256"}, "response_type": {"code"}}
	if r := authDo(t, h.app, session, "POST", "/oauth/authorize", forged, nil); r.status != http.StatusBadRequest || r.location != "" {
		t.Fatalf("forged consent: %d %q", r.status, r.location)
	}
	if r := authDo(t, h.app, session, "POST", "/oauth/authorize", forged, map[string]string{"Sec-Fetch-Site": "cross-site"}); r.status != http.StatusForbidden {
		t.Fatalf("cross-site consent: %d", r.status)
	}

	// Token endpoint checks.
	code := codeFrom(t, h.consent(session, authorizeQuery(clientID, redirect, challenge, nil), "allow", 0).location, redirect)
	exchange := url.Values{"grant_type": {"authorization_code"}, "code": {code}, "code_verifier": {verifier}, "client_id": {clientID}}
	if status, out := h.form("/oauth/token", exchange, nil); status != 401 || out["error"] != "invalid_client" {
		t.Fatalf("missing secret: %d %v", status, out)
	}
	wrongVerifier := url.Values{"grant_type": {"authorization_code"}, "code": {code}, "code_verifier": {strings.Repeat("x", 50)}, "client_id": {clientID}, "client_secret": {secret}}
	if status, out := h.form("/oauth/token", wrongVerifier, nil); status != 400 || out["error"] != "invalid_grant" {
		t.Fatalf("wrong verifier: %d %v", status, out)
	}
	// HTTP Basic works for confidential clients (fresh code: the last one was used).
	code = codeFrom(t, h.consent(session, authorizeQuery(clientID, redirect, challenge, nil), "allow", 0).location, redirect)
	basic := base64.StdEncoding.EncodeToString([]byte(url.QueryEscape(clientID) + ":" + url.QueryEscape(secret)))
	if status, out := h.form("/oauth/token", url.Values{"grant_type": {"authorization_code"}, "code": {code}, "code_verifier": {verifier}}, map[string]string{"Authorization": "Basic " + basic}); status != 200 {
		t.Fatalf("basic auth: %d %v", status, out)
	}
	// A code belongs to its client.
	otherID, _ := h.register([]string{redirect}, "none")
	code = codeFrom(t, h.consent(session, authorizeQuery(clientID, redirect, challenge, nil), "allow", 0).location, redirect)
	if status, _ := h.form("/oauth/token", url.Values{"grant_type": {"authorization_code"}, "code": {code}, "code_verifier": {verifier}, "client_id": {otherID}}, nil); status != 400 {
		t.Fatalf("code used by another client: %d", status)
	}
	// Expired codes are refused.
	code = codeFrom(t, h.consent(session, authorizeQuery(clientID, redirect, challenge, nil), "allow", 0).location, redirect)
	db.DB.Exec(`UPDATE oauth_codes SET expires_at = 1`)
	if status, _ := h.form("/oauth/token", url.Values{"grant_type": {"authorization_code"}, "code": {code}, "code_verifier": {verifier}, "client_id": {clientID}, "client_secret": {secret}}, nil); status != 400 {
		t.Fatalf("expired code: %d", status)
	}
	if status, out := h.form("/oauth/token", url.Values{"grant_type": {"password"}, "client_id": {otherID}}, nil); status != 400 || out["error"] != "unsupported_grant_type" {
		t.Fatalf("password grant: %d %v", status, out)
	}
	// Access tokens expire.
	if _, err := VerifyMCPToken(accessTokenPrefix + "made-up"); err == nil {
		t.Fatal("made-up token accepted")
	}
}

func TestOAuthRegistrationValidation(t *testing.T) {
	h := newOAuthHarness(t, false)
	for _, uri := range []string{"http://client.example/cb", "javascript:alert(1)", "https://client.example/cb#frag", "data:text/html,x", "relative/path"} {
		if status, out, _ := h.json("POST", "/oauth/register", map[string]interface{}{"redirect_uris": []string{uri}}, nil); status != 400 {
			t.Fatalf("%q accepted: %v", uri, out)
		}
	}
	for _, uri := range []string{"http://127.0.0.1:33418/callback", "http://localhost/cb", "https://claude.ai/api/mcp/auth_callback", "cursor://anysphere.cursor-retrieval/oauth/callback"} {
		if status, out, _ := h.json("POST", "/oauth/register", map[string]interface{}{"redirect_uris": []string{uri}, "token_endpoint_auth_method": "none"}, nil); status != 201 {
			t.Fatalf("%q refused: %v", uri, out)
		}
	}
	// Loopback redirects may use any port.
	clientID, _ := h.register([]string{"http://127.0.0.1:1234/callback"}, "none")
	client, _ := db.GetOAuthClient(clientID)
	if !redirectRegistered(client, "http://127.0.0.1:5555/callback") || redirectRegistered(client, "http://127.0.0.1:5555/other") || redirectRegistered(client, "http://localhost:5555/callback") {
		t.Fatal("loopback port matching is wrong")
	}
	// An allow-list limits which clients can connect at all.
	t.Setenv(EnvMCPRedirectAllowlist, "https://claude.ai/, http://127.0.0.1")
	if status, _, _ := h.json("POST", "/oauth/register", map[string]interface{}{"redirect_uris": []string{"https://other.example/cb"}}, nil); status != 400 {
		t.Fatal("allow-list ignored")
	}
	if status, _, _ := h.json("POST", "/oauth/register", map[string]interface{}{"redirect_uris": []string{"https://claude.ai/api/mcp/auth_callback"}}, nil); status != 201 {
		t.Fatal("allow-listed client refused")
	}
}

func TestOAuthWithAccountsIsBoundToAccountAndWorkspace(t *testing.T) {
	h := newOAuthHarness(t, true)
	a := newGuardHousehold(t, "alpha")
	b := newGuardHousehold(t, "beta")
	redirect := "https://client.example/callback"
	clientID, _ := h.register([]string{redirect}, "none")
	verifier, challenge := pkcePair()
	session := sessionFor(t, a.user, a.workspace.ID)

	// The workspace must be one of the person's own.
	page := authDo(t, h.app, session, "GET", authorizeQuery(clientID, redirect, challenge, nil), nil, nil)
	if page.status != 200 {
		t.Fatalf("consent page: %d %q", page.status, page.location)
	}
	r := h.consent(session, authorizeQuery(clientID, redirect, challenge, nil), "allow", b.workspace.ID)
	if r.status != http.StatusBadRequest {
		t.Fatalf("approved for someone else's workspace: %d %q", r.status, r.location)
	}
	code := codeFrom(t, h.consent(session, authorizeQuery(clientID, redirect, challenge, nil), "allow", a.workspace.ID).location, redirect)
	_, tok := h.form("/oauth/token", url.Values{"grant_type": {"authorization_code"}, "code": {code}, "code_verifier": {verifier}, "client_id": {clientID}}, nil)
	access := tok["access_token"].(string)
	p, err := VerifyMCPToken(access)
	if err != nil || p.WorkspaceID != a.workspace.ID || p.UserID != a.user.ID {
		t.Fatalf("principal: %#v %v", p, err)
	}

	// Connected apps: listed for alpha, invisible to beta, revocable by alpha only.
	h.rendered = nil
	if r := authDo(t, h.app, session, "GET", "/connected-apps", nil, nil); r.status != 200 || len(h.rendered["Apps"].([]ConnectedApp)) != 1 {
		t.Fatalf("connected apps: %d %v", r.status, h.rendered["Apps"])
	}
	grantID := h.rendered["Apps"].([]ConnectedApp)[0].ID
	betaSession := sessionFor(t, b.user, b.workspace.ID)
	authDo(t, h.app, betaSession, "GET", "/connected-apps", nil, nil)
	if len(h.rendered["Apps"].([]ConnectedApp)) != 0 {
		t.Fatal("beta sees alpha's connected apps")
	}
	authDo(t, h.app, betaSession, "POST", "/connected-apps/"+strconv.FormatInt(grantID, 10)+"/revoke", nil, map[string]string{"Sec-Fetch-Site": "same-origin"})
	if _, err := VerifyMCPToken(access); err != nil {
		t.Fatal("beta revoked alpha's app")
	}

	// Leaving the workspace ends the approval (someone else must own it first).
	if err := db.AddMember(a.workspace.ID, b.user.ID, db.RoleOwner); err != nil {
		t.Fatal(err)
	}
	if err := db.RemoveMember(a.workspace.ID, a.user.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyMCPToken(access); err == nil {
		t.Fatal("approval survived leaving the workspace")
	}
	db.AddMember(a.workspace.ID, a.user.ID, db.RoleOwner)
	if _, err := VerifyMCPToken(access); err != nil {
		t.Fatalf("rejoining should restore it: %v", err)
	}
	r = authDo(t, h.app, session, "POST", "/connected-apps/"+strconv.FormatInt(grantID, 10)+"/revoke", nil, map[string]string{"Sec-Fetch-Site": "same-origin"})
	if r.location != "/connected-apps?notice=revoked" {
		t.Fatalf("revoke: %q", r.location)
	}
	if _, err := VerifyMCPToken(access); err == nil {
		t.Fatal("revoked from Connected apps but still works")
	}
	// Approvals disappear with the account.
	code = codeFrom(t, h.consent(session, authorizeQuery(clientID, redirect, challenge, nil), "allow", a.workspace.ID).location, redirect)
	_, tok = h.form("/oauth/token", url.Values{"grant_type": {"authorization_code"}, "code": {code}, "code_verifier": {verifier}, "client_id": {clientID}}, nil)
	if err := db.DeleteUser(a.user.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyMCPToken(tok["access_token"].(string)); err == nil {
		t.Fatal("approval survived deleting the account")
	}
	// ...and stop working when accounts are switched off.
	code = codeFrom(t, h.consent(betaSession, authorizeQuery(clientID, redirect, challenge, nil), "allow", b.workspace.ID).location, redirect)
	_, tok = h.form("/oauth/token", url.Values{"grant_type": {"authorization_code"}, "code": {code}, "code_verifier": {verifier}, "client_id": {clientID}}, nil)
	t.Setenv("MULTI_USER", "false")
	if _, err := VerifyMCPToken(tok["access_token"].(string)); err == nil {
		t.Fatal("an account approval survived switching accounts off")
	}
}

func TestOAuthAndMCPSwitches(t *testing.T) {
	h := newOAuthHarness(t, false)
	t.Setenv("API_TOKEN", "static-api-token")
	if _, err := VerifyMCPToken("static-api-token"); err == nil {
		t.Fatal("API_TOKEN opened MCP without MCP_ALLOW_API_TOKEN")
	}
	t.Setenv(EnvMCPAllowAPIToken, "true")
	if p, err := VerifyMCPToken("static-api-token"); err != nil || p.WorkspaceID != db.DefaultWorkspaceID {
		t.Fatalf("API_TOKEN refused: %v", err)
	}
	if _, err := VerifyMCPToken("static-api-tokeN"); err == nil {
		t.Fatal("wrong API token accepted")
	}
	// OAuth off: no consent page, no token endpoint, metadata names no server.
	t.Setenv(EnvMCPOAuthEnabled, "false")
	if r := authDo(t, h.app, sharedSession(t), "GET", "/oauth/authorize?client_id=x", nil, nil); r.status != http.StatusNotFound {
		t.Fatalf("authorize with OAuth off: %d", r.status)
	}
	if status, _ := h.form("/oauth/token", url.Values{"grant_type": {"refresh_token"}}, nil); status != 404 {
		t.Fatalf("token with OAuth off: %d", status)
	}
	_, pr, _ := h.json("GET", "/.well-known/oauth-protected-resource/mcp", nil, nil)
	if len(pr["authorization_servers"].([]interface{})) != 0 {
		t.Fatalf("metadata names a server with OAuth off: %v", pr)
	}
	// MCP off entirely.
	t.Setenv(EnvMCPEnabled, "false")
	if MCPOAuthEnabled() || MCPAPITokenAllowed() {
		t.Fatal("parts of MCP are on with MCP_ENABLED=false")
	}
	if _, err := VerifyMCPToken("static-api-token"); err == nil {
		t.Fatal("token accepted with MCP off")
	}
}

func TestClientMetadataDocuments(t *testing.T) {
	h := newOAuthHarness(t, false)
	var docURL string
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(map[string]interface{}{
			"client_id": docURL, "client_name": "Metadata Client", "redirect_uris": []string{"https://client.example/cb"},
			"token_endpoint_auth_method": "none",
		})
	}))
	defer srv.Close()
	docURL = srv.URL + "/client.json"
	t.Setenv(EnvMCPClientMetadataDocs, "true")
	oldClient, oldPort := metadataHTTPClient, metadataPortAllowed
	metadataHTTPClient, metadataPortAllowed = srv.Client(), func(string) bool { return true }
	defer func() { metadataHTTPClient, metadataPortAllowed = oldClient, oldPort }()

	verifier, challenge := pkcePair()
	session := sharedSession(t)
	code := codeFrom(t, h.consent(session, authorizeQuery(docURL, "https://client.example/cb", challenge, nil), "allow", 0).location, "https://client.example/cb")
	if h.rendered["Client"] != "Metadata Client" {
		t.Fatalf("client name = %v", h.rendered["Client"])
	}
	status, tok := h.form("/oauth/token", url.Values{"grant_type": {"authorization_code"}, "code": {code}, "code_verifier": {verifier}, "client_id": {docURL}}, nil)
	if status != 200 {
		t.Fatalf("token for metadata client: %d %v", status, tok)
	}
	// Switched off, such client ids are unknown.
	t.Setenv(EnvMCPClientMetadataDocs, "false")
	if r := authDo(t, h.app, session, "GET", authorizeQuery(docURL, "https://client.example/cb", challenge, nil), nil, nil); r.status != 400 {
		t.Fatalf("metadata client accepted while disabled: %d", r.status)
	}
}

func TestClientMetadataFetchRefusesPrivateAddresses(t *testing.T) {
	for _, target := range []string{"https://127.0.0.1/client.json", "https://10.0.0.1/client.json", "https://[::1]/c.json", "https://169.254.169.254/latest"} {
		_, err := fetchClientMetadata(context.Background(), target)
		if err == nil || !(errors.Is(err, errBlockedAddress) || strings.Contains(err.Error(), "private network")) {
			t.Fatalf("%s: %v", target, err)
		}
	}
	if _, err := fetchClientMetadata(context.Background(), "https://example.com:8443/c.json"); err == nil {
		t.Fatal("non-standard port accepted")
	}
}

func TestConsentBehindAnAuthenticatingProxy(t *testing.T) {
	h := newOAuthHarness(t, false)
	t.Setenv("DISABLE_AUTH", "true")
	redirect := "https://client.example/callback"
	clientID, _ := h.register([]string{redirect}, "none")
	_, challenge := pkcePair()
	query := authorizeQuery(clientID, redirect, challenge, nil)

	// Without trusted proxies the page answers (the risk is logged at start).
	if r := authDo(t, h.app, "", "GET", query, nil, nil); r.status != http.StatusOK {
		t.Fatalf("open consent: %d", r.status)
	}
	// With them, a request that does not come through the proxy is refused.
	// app.Test requests come from 0.0.0.0.
	t.Setenv(EnvTrustedProxies, "10.9.9.9")
	if r := authDo(t, h.app, "", "GET", query, nil, nil); r.status != http.StatusForbidden || h.rendered["PageError"] != "proxy" {
		t.Fatalf("consent bypassing the proxy: %d", r.status)
	}
	t.Setenv(EnvTrustedProxies, "0.0.0.0/32")
	if r := authDo(t, h.app, "", "GET", query, nil, nil); r.status != http.StatusOK {
		t.Fatalf("consent through the proxy: %d", r.status)
	}
	// The proxy's user header is required once configured, and shown.
	t.Setenv(EnvAuthProxyUserHeader, "Remote-User")
	if r := authDo(t, h.app, "", "GET", query, nil, nil); r.status != http.StatusForbidden {
		t.Fatalf("consent without the user header: %d", r.status)
	}
	if r := authDo(t, h.app, "", "GET", query, nil, map[string]string{"Remote-User": "alice"}); r.status != http.StatusOK || h.rendered["ProxyUser"] != "alice" {
		t.Fatalf("consent with the user header: %d %v", r.status, h.rendered["ProxyUser"])
	}
	// The header alone means nothing without a trusted proxy.
	t.Setenv(EnvTrustedProxies, "")
	if r := authDo(t, h.app, "", "GET", query, nil, map[string]string{"Remote-User": "alice"}); r.status != http.StatusForbidden {
		t.Fatalf("user header trusted without TRUSTED_PROXIES: %d", r.status)
	}
	// Registered clients are marked as naming themselves.
	t.Setenv("DISABLE_AUTH", "")
	authDo(t, h.app, sharedSession(t), "GET", query, nil, nil)
	if h.rendered["ClientHost"] != "" {
		t.Fatalf("a registered client was shown as verified: %v", h.rendered["ClientHost"])
	}
}

// cookieValue returns the value of a cookie set in a response.
func cookieValue(header http.Header, name string) string {
	for _, c := range header.Values("Set-Cookie") {
		if strings.HasPrefix(c, name+"=") {
			return strings.TrimPrefix(strings.SplitN(c, ";", 2)[0], name+"=")
		}
	}
	return ""
}
