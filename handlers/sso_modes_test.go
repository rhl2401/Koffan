package handlers

import (
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"testing"

	"shopping-list/db"
	"shopping-list/oidc"
)

// ssoFlow finishes a login or link that start began: provider, callback.
// session, when set, is the browser's Koffan session cookie at the callback.
func ssoFlow(t *testing.T, idp *fakeIDP, start authResult, session string) authResult {
	t.Helper()
	if start.status != http.StatusFound {
		t.Fatalf("start: %d %q %s", start.status, start.location, start.body)
	}
	flow := cookieValue(start.header, oidc.FlowCookieName)
	code, state := idp.authorize(t, start.location, testRedirectURI)
	cookie := oidc.FlowCookieName + "=" + flow
	if session != "" {
		cookie += "; " + SessionCookieName + "=" + session
	}
	return authDo(t, ssoApp(), "", "GET", "/auth/oidc/callback?code="+code+"&state="+state, nil, map[string]string{"Cookie": cookie})
}

func TestSSOWithoutAccountsGivesTheSharedSession(t *testing.T) {
	idp := newFakeIDP(t)
	ssoEnv(t, idp)
	t.Setenv("MULTI_USER", "false")
	initTestDatabase(t)
	app := ssoApp()

	if !OIDCEnabled() || len(SSOProviders("")) != 1 {
		t.Fatal("single sign-on must work without accounts")
	}
	idp.set("sub-anyone", map[string]interface{}{"preferred_username": "anyone", "name": "Anyone"}, nil)
	session := sessionUser(t, ssoLogin(t, app, idp))
	if session.UserID != 0 {
		t.Fatalf("without accounts the session must be the shared one: %#v", session)
	}
	if db.CountUsers() != 0 {
		t.Fatalf("no account may be created without accounts, got %d", db.CountUsers())
	}
	// The shared session opens the app like the password does.
	if r := authDo(t, app, session.ID, "GET", "/api/history", nil, nil); r.status != http.StatusOK {
		t.Fatalf("shared session from single sign-on refused: %d %q", r.status, r.location)
	}
	// ...and the password still works next to it.
	t.Setenv("APP_PASSWORD", "shared password")
	if r := authDo(t, app, "", "POST", "/login", url.Values{"password": {"shared password"}}, nil); r.status != http.StatusFound || r.location != "/" {
		t.Fatalf("password login: %d %q", r.status, r.location)
	}
}

func TestSSOAllowListsDecideWhoGetsIn(t *testing.T) {
	idp := newFakeIDP(t)
	ssoEnv(t, idp)
	t.Setenv("MULTI_USER", "false")
	t.Setenv(oidc.EnvAllowedEmails, "@family.example, guest@other.example")
	t.Setenv(oidc.EnvAllowedGroups, "koffan")
	initTestDatabase(t)
	app := ssoApp()

	refused := func(claims map[string]interface{}) {
		t.Helper()
		idp.set("sub-x", claims, nil)
		r := ssoLogin(t, app, idp)
		if r.status != http.StatusFound || r.location != "/login?error=oidc_not_allowed" || cookieValue(r.header, SessionCookieName) != "" {
			t.Fatalf("%v was let in: %d %q", claims, r.status, r.location)
		}
	}
	allowed := func(claims map[string]interface{}) {
		t.Helper()
		idp.set("sub-y", claims, nil)
		sessionUser(t, ssoLogin(t, app, idp))
	}
	refused(map[string]interface{}{"email": "stranger@elsewhere.example", "email_verified": true})
	refused(map[string]interface{}{"email": "mum@family.example"}) // not verified
	refused(map[string]interface{}{"email": "mum@notfamily.example", "email_verified": true})
	refused(map[string]interface{}{"groups": []string{"others"}})
	allowed(map[string]interface{}{"email": "mum@family.example", "email_verified": true})
	allowed(map[string]interface{}{"email": "Guest@Other.example", "email_verified": "true"})
	allowed(map[string]interface{}{"groups": []string{"others", "koffan"}})
}

func TestSSOReturnsToTheRequestedPageOnly(t *testing.T) {
	idp := newFakeIDP(t)
	ssoEnv(t, idp)
	initTestDatabase(t)
	bootstrapAdmin(t)
	app := ssoApp()
	idp.set("sub-next", map[string]interface{}{"preferred_username": "nextuser"}, nil)

	next := "/oauth/authorize?client_id=abc&state=xyz"
	r := ssoFlow(t, idp, authDo(t, app, "", "GET", "/auth/oidc/start?next="+url.QueryEscape(next), nil, nil), "")
	if r.status != http.StatusFound || r.location != next {
		t.Fatalf("not sent back to the consent page: %d %q", r.status, r.location)
	}
	for _, evil := range []string{"//evil.example/x", "https://evil.example", "/\\evil.example", "javascript:alert(1)", "/ok\r\nSet-Cookie: x=y"} {
		r := ssoFlow(t, idp, authDo(t, app, "", "GET", "/auth/oidc/start?next="+url.QueryEscape(evil), nil, nil), "")
		if r.location != "/" {
			t.Fatalf("next=%q sent the browser to %q", evil, r.location)
		}
	}
}

func TestPasswordLoginReturnsToTheRequestedPage(t *testing.T) {
	t.Setenv("MULTI_USER", "false")
	t.Setenv("APP_PASSWORD", "shared password")
	initTestDatabase(t)
	app := ssoApp()
	next := "/oauth/authorize?client_id=abc"
	r := authDo(t, app, "", "POST", "/login", url.Values{"password": {"shared password"}, "next": {next}}, nil)
	if r.status != http.StatusFound || r.location != next {
		t.Fatalf("login: %d %q", r.status, r.location)
	}
	r = authDo(t, app, "", "POST", "/login", url.Values{"password": {"wrong"}, "next": {next}}, nil)
	if !strings.HasPrefix(r.location, "/login?error=1&next=") {
		t.Fatalf("a failed login forgot where it was going: %q", r.location)
	}
	r = authDo(t, app, "", "POST", "/login", url.Values{"password": {"shared password"}, "next": {"https://evil.example"}}, nil)
	if r.location != "/" {
		t.Fatalf("login followed an external next: %q", r.location)
	}
	// A visitor without a session who opens a consent page is sent to sign in
	// and comes back.
	r = authDo(t, app, "", "GET", "/oauth/authorize?client_id=abc&state=1", nil, nil)
	if r.status != http.StatusFound || r.location != "/login?next=%2Foauth%2Fauthorize%3Fclient_id%3Dabc%26state%3D1" {
		t.Fatalf("authorize without session: %d %q", r.status, r.location)
	}
}

func unlinkForm(issuer, subject string) url.Values {
	return url.Values{"issuer": {issuer}, "subject": {subject}}
}

func TestSSOAccountLinkingWhenAutomaticLinkingIsOff(t *testing.T) {
	idp := newFakeIDP(t)
	ssoEnv(t, idp)
	t.Setenv(oidc.EnvAutoLinkUsers, "false")
	initTestDatabase(t)
	bootstrapAdmin(t)
	bob, err := db.CreateUser("bob", "Bob", "correct horse battery", false)
	if err != nil {
		t.Fatal(err)
	}
	if err := db.AddMember(db.DefaultWorkspaceID, bob.ID, db.RoleMember); err != nil {
		t.Fatal(err)
	}
	app := ssoApp()
	issuer := idp.srv.URL

	// The same username at the provider does not take over bob's account: a
	// separate single-sign-on account is created, which then gets a
	// workspace of its own.
	idp.set("sub-bob", map[string]interface{}{"preferred_username": "bob", "email": "bob@work.example", "email_verified": true}, nil)
	first := sessionUser(t, ssoLogin(t, app, idp))
	if first.UserID == bob.ID {
		t.Fatal("automatic linking happened with OIDC_AUTO_LINK_USERS=false")
	}
	ssoOnly, _ := db.GetUserByID(first.UserID)
	side, err := db.CreateWorkspace("Side", "", ssoOnly.ID)
	if err != nil {
		t.Fatal(err)
	}

	// Bob links that identity while signed in with his password. It belongs
	// to an account without a password, which he just proved is his too, so
	// that account is merged into his.
	bobSession := sessionFor(t, bob, db.DefaultWorkspaceID)
	r := ssoFlow(t, idp, authDo(t, app, bobSession, "POST", "/account/sso/link", nil, nil), bobSession)
	if r.location != "/workspaces?notice=sso_merged" {
		t.Fatalf("merge: %q", r.location)
	}
	if _, err := db.GetUserByID(ssoOnly.ID); err == nil {
		t.Fatal("the merged account still exists")
	}
	if db.MemberRole(side.ID, bob.ID) != db.RoleOwner {
		t.Fatal("the merged account's workspace did not move to bob")
	}
	if s := sessionUser(t, ssoLogin(t, app, idp)); s.UserID != bob.ID {
		t.Fatalf("the moved identity does not sign bob in: %#v", s)
	}
	ids, _ := db.OIDCIdentitiesFor(bob.ID)
	if len(ids) != 1 || ids[0].Email != "bob@work.example" {
		t.Fatalf("identities = %#v", ids)
	}

	// A second identity with another address links too: both sign bob in.
	idp.set("sub-bob-home", map[string]interface{}{"preferred_username": "robert", "email": "robert@home.example", "email_verified": true}, nil)
	r = ssoFlow(t, idp, authDo(t, app, bobSession, "POST", "/account/sso/link", nil, nil), bobSession)
	if r.location != "/workspaces?notice=sso_linked" {
		t.Fatalf("second link: %q", r.location)
	}
	if s := sessionUser(t, ssoLogin(t, app, idp)); s.UserID != bob.ID {
		t.Fatalf("second identity: %#v", s)
	}
	if ids, _ := db.OIDCIdentitiesFor(bob.ID); len(ids) != 2 {
		t.Fatalf("bob has %d identities", len(ids))
	}

	// An identity that belongs to an account with a password stays there.
	carol, _ := db.CreateUser("carol", "Carol", "correct horse battery", false)
	db.AddMember(db.DefaultWorkspaceID, carol.ID, db.RoleMember)
	db.LinkOIDCIdentity(carol.ID, issuer, "sub-carol")
	idp.set("sub-carol", map[string]interface{}{}, nil)
	r = ssoFlow(t, idp, authDo(t, app, bobSession, "POST", "/account/sso/link", nil, nil), bobSession)
	if r.location != "/workspaces?error=sso_link_taken" {
		t.Fatalf("taking a password account's identity: %q", r.location)
	}
	if owner, _ := db.UserByOIDCIdentity(issuer, "sub-carol"); owner == nil || owner.ID != carol.ID {
		t.Fatal("carol lost her identity")
	}

	// A link finished in a browser that is no longer bob's is refused.
	alice, _ := db.CreateUser("alice", "Alice", "correct horse battery", false)
	db.AddMember(db.DefaultWorkspaceID, alice.ID, db.RoleMember)
	idp.set("sub-other", map[string]interface{}{}, nil)
	r = ssoFlow(t, idp, authDo(t, app, bobSession, "POST", "/account/sso/link", nil, nil), sessionFor(t, alice, db.DefaultWorkspaceID))
	if r.location != "/login?error=oidc_state" || db.UserHasOIDCIdentity(alice.ID, "") {
		t.Fatalf("cross-account link: %q", r.location)
	}

	// Unlinking is per identity.
	if r := authDo(t, app, bobSession, "POST", "/account/sso/unlink", unlinkForm(issuer, "sub-bob"), nil); r.location != "/workspaces?notice=sso_unlinked" {
		t.Fatalf("unlink: %q", r.location)
	}
	if ids, _ := db.OIDCIdentitiesFor(bob.ID); len(ids) != 1 || ids[0].Subject != "sub-bob-home" {
		t.Fatalf("after unlink: %#v", ids)
	}
	// Another account's identity cannot be unlinked through bob.
	authDo(t, app, bobSession, "POST", "/account/sso/unlink", unlinkForm(issuer, "sub-carol"), nil)
	if !db.UserHasOIDCIdentity(carol.ID, "") {
		t.Fatal("bob unlinked carol's identity")
	}

	// An account that only signs in through single sign-on keeps its last
	// sign-in, but may drop one of two.
	idp.set("sub-dora", map[string]interface{}{"preferred_username": "dora"}, nil)
	dora := sessionUser(t, ssoLogin(t, app, idp))
	doraUser, _ := db.GetUserByID(dora.UserID)
	db.AddMember(db.DefaultWorkspaceID, doraUser.ID, db.RoleMember)
	if r := authDo(t, app, dora.ID, "POST", "/account/sso/unlink", unlinkForm(issuer, "sub-dora"), nil); r.location != "/workspaces?error=sso_unlink_no_password" {
		t.Fatalf("last sign-in removed: %q", r.location)
	}
	idp.set("sub-dora-2", map[string]interface{}{}, nil)
	if r := ssoFlow(t, idp, authDo(t, app, dora.ID, "POST", "/account/sso/link", nil, nil), dora.ID); r.location != "/workspaces?notice=sso_linked" {
		t.Fatalf("sso-only account linking a second sign-in: %q", r.location)
	}
	if r := authDo(t, app, dora.ID, "POST", "/account/sso/unlink", unlinkForm(issuer, "sub-dora"), nil); r.location != "/workspaces?notice=sso_unlinked" {
		t.Fatalf("dropping one of two: %q", r.location)
	}

	// Administrators can remove another account's sign-ins, if it has a password.
	admin, _ := db.GetUserByUsername("admin")
	db.AddMember(db.DefaultWorkspaceID, admin.ID, db.RoleOwner)
	adminSession := sessionFor(t, admin, db.DefaultWorkspaceID)
	if r := authDo(t, app, adminSession, "POST", "/admin/users/"+strconv.FormatInt(carol.ID, 10)+"/sso/unlink", nil, nil); r.location != "/workspaces?notice=sso_unlinked" || db.UserHasOIDCIdentity(carol.ID, "") {
		t.Fatalf("admin unlink: %q", r.location)
	}
	if r := authDo(t, app, adminSession, "POST", "/admin/users/"+strconv.FormatInt(doraUser.ID, 10)+"/sso/unlink", nil, nil); r.location != "/workspaces?error=sso_unlink_no_password" {
		t.Fatalf("admin unlinked a password-less account: %q", r.location)
	}
	if r := authDo(t, app, bobSession, "POST", "/admin/users/"+strconv.FormatInt(doraUser.ID, 10)+"/sso/unlink", nil, nil); r.status != http.StatusForbidden && r.status != http.StatusNotFound {
		t.Fatalf("a non-administrator used admin unlink: %d %q", r.status, r.location)
	}
}

func TestSSOPendingLinkNeedsPasswordAndConfirmation(t *testing.T) {
	idp := newFakeIDP(t)
	ssoEnv(t, idp)
	t.Setenv(oidc.EnvAutoCreateUsers, "false")
	initTestDatabase(t)
	bootstrapAdmin(t)
	erin, _ := db.CreateUser("erin", "Erin", "correct horse battery", false)
	db.AddMember(db.DefaultWorkspaceID, erin.ID, db.RoleMember)
	app := ssoApp()

	// Erin's identity at the provider has another name and address.
	idp.set("sub-erin", map[string]interface{}{"preferred_username": "e.smith", "email": "e.smith@corp.example", "email_verified": true}, nil)
	r := ssoLogin(t, app, idp)
	pending := cookieValue(r.header, pendingLinkCookie)
	if r.location != "/login?error=oidc_link_pending" || pending == "" || cookieValue(r.header, SessionCookieName) != "" {
		t.Fatalf("unknown identity: %q pending=%q", r.location, pending)
	}
	// She signs in with her password and is shown the waiting sign-in;
	// nothing is linked until she confirms.
	login := authDo(t, app, "", "POST", "/login", url.Values{"username": {"erin"}, "password": {"correct horse battery"}},
		map[string]string{"Cookie": pendingLinkCookie + "=" + pending})
	if login.location != "/workspaces" || db.UserHasOIDCIdentity(erin.ID, "") {
		t.Fatalf("password login with a pending link: %q", login.location)
	}
	session := cookieValue(login.header, SessionCookieName)
	cookies := map[string]string{"Cookie": pendingLinkCookie + "=" + pending + "; " + SessionCookieName + "=" + session}
	r = authDo(t, app, "", "POST", "/account/sso/pending/link", nil, cookies)
	if r.location != "/workspaces?notice=sso_linked" || !db.UserHasOIDCIdentity(erin.ID, "") {
		t.Fatalf("confirm: %q", r.location)
	}
	if s := sessionUser(t, ssoLogin(t, app, idp)); s.UserID != erin.ID {
		t.Fatalf("linked sign-in: %#v", s)
	}
	// The pending sign-in is used up.
	if p, _ := db.GetPendingLink(pending); p != nil {
		t.Fatal("pending link still stored")
	}
	// Discarding forgets it without linking.
	idp.set("sub-stranger", map[string]interface{}{"email": "x@y.example"}, nil)
	pending = cookieValue(ssoLogin(t, app, idp).header, pendingLinkCookie)
	cookies = map[string]string{"Cookie": pendingLinkCookie + "=" + pending + "; " + SessionCookieName + "=" + session}
	authDo(t, app, "", "POST", "/account/sso/pending/discard", nil, cookies)
	if p, _ := db.GetPendingLink(pending); p != nil {
		t.Fatal("discarded pending link still stored")
	}
	if ids, _ := db.OIDCIdentitiesFor(erin.ID); len(ids) != 1 {
		t.Fatalf("discard linked something: %#v", ids)
	}
}

func TestPublicProvidersNeedAnAllowList(t *testing.T) {
	for _, c := range []struct {
		issuer string
		public bool
	}{
		{"https://accounts.google.com", true},
		{"https://login.microsoftonline.com/common/v2.0", true},
		{"https://login.microsoftonline.com/0a1b2c3d-1111-2222-3333-444455556666/v2.0", false},
		{"https://appleid.apple.com", true},
		{"https://dev-123.us.auth0.com/", true},
		{"https://id.example.com", false},
		{"http://localhost:1411", false},
		{"https://auth.home.lan/application/o/koffan/", false},
	} {
		if got := oidc.PublicProvider(c.issuer); got != c.public {
			t.Errorf("PublicProvider(%q) = %v", c.issuer, got)
		}
	}
	cfg := oidc.Config{IssuerURL: "https://accounts.google.com"}
	t.Setenv(oidc.EnvAllowAnyUser, "")
	if !cfg.Closed() {
		t.Error("Google without an allow-list must be closed")
	}
	cfg.AllowedEmails = []string{"@family.example"}
	if cfg.Closed() {
		t.Error("an allow-list opens it")
	}
	cfg.AllowedEmails = nil
	t.Setenv(oidc.EnvAllowAnyUser, "true")
	if cfg.Closed() {
		t.Error("OIDC_ALLOW_ANY_USER=true opens it")
	}
	t.Setenv(oidc.EnvAllowAnyUser, "false")
	if !(oidc.Config{IssuerURL: "https://id.example.com"}).Closed() {
		t.Error("OIDC_ALLOW_ANY_USER=false requires a list everywhere")
	}
}

func TestPublicProviderClosedWithoutAccountsAndCreatesNoAccounts(t *testing.T) {
	idp := newFakeIDP(t)
	ssoEnv(t, idp)
	// The fake provider counts as public through OIDC_ALLOW_ANY_USER=false.
	t.Setenv(oidc.EnvAllowAnyUser, "false")
	t.Setenv("MULTI_USER", "false")
	initTestDatabase(t)
	app := ssoApp()
	if OIDCEnabled() || len(SSOProviders("")) != 0 {
		t.Fatal("a closed provider is offered without accounts")
	}
	if r := authDo(t, app, "", "GET", "/auth/oidc/start", nil, nil); r.status != http.StatusNotFound {
		t.Fatalf("start: %d", r.status)
	}
	// With accounts it stays for linked accounts, but creates none.
	t.Setenv("MULTI_USER", "true")
	bootstrapAdmin(t)
	if !OIDCEnabled() {
		t.Fatal("with accounts linked people must still sign in")
	}
	idp.set("sub-new", map[string]interface{}{"preferred_username": "newcomer"}, nil)
	r := ssoLogin(t, app, idp)
	if r.location != "/login?error=oidc_link_pending" || db.CountUsers() != 1 {
		t.Fatalf("a closed provider created an account: %q, %d accounts", r.location, db.CountUsers())
	}
	admin, _ := db.GetUserByUsername("admin")
	db.LinkOIDCIdentity(admin.ID, idp.srv.URL, "sub-admin")
	idp.set("sub-admin", map[string]interface{}{}, nil)
	if s := sessionUser(t, ssoLogin(t, app, idp)); s.UserID != admin.ID {
		t.Fatalf("a linked account was refused: %#v", s)
	}
}

func TestSSOAutomaticLinkingNeverTakesALinkedAccount(t *testing.T) {
	idp := newFakeIDP(t)
	ssoEnv(t, idp)
	initTestDatabase(t)
	bootstrapAdmin(t)
	bob, _ := db.CreateUser("bob", "Bob", "correct horse battery", false)
	app := ssoApp()
	idp.set("sub-bob", map[string]interface{}{"preferred_username": "bob"}, nil)
	if s := sessionUser(t, ssoLogin(t, app, idp)); s.UserID != bob.ID {
		t.Fatal("bob was not linked")
	}
	// Another subject that claims the same username gets its own account.
	idp.set("sub-impostor", map[string]interface{}{"preferred_username": "bob"}, nil)
	if s := sessionUser(t, ssoLogin(t, app, idp)); s.UserID == bob.ID {
		t.Fatal("a second subject took over bob's account")
	}
	if owner, err := db.UserByOIDCIdentity(idp.srv.URL, "sub-bob"); err != nil || owner.ID != bob.ID {
		t.Fatalf("bob lost his link: %v %v", owner, err)
	}
}

func TestSSOEndpointConfigurationModes(t *testing.T) {
	idp := newFakeIDP(t)
	ssoEnv(t, idp)
	t.Setenv("MULTI_USER", "false")
	initTestDatabase(t)
	app := ssoApp()
	idp.set("sub-modes", map[string]interface{}{"name": "Modes"}, nil)
	issuer := idp.srv.URL

	login := func(label string) {
		t.Helper()
		oidc.Reset()
		sessionUser(t, ssoLogin(t, app, idp))
	}

	// 1. Every endpoint by hand: no discovery request at all.
	t.Setenv(oidc.EnvAuthURL, issuer+"/authorize")
	t.Setenv(oidc.EnvTokenURL, issuer+"/token")
	t.Setenv(oidc.EnvJWKSURL, issuer+"/keys")
	t.Setenv(oidc.EnvUserInfoURL, issuer+"/userinfo")
	before := idp.discoveries
	login("manual")
	if idp.discoveries != before {
		t.Fatal("manual endpoints still fetched the discovery document")
	}

	// 2. A discovery document at its own address, issuer taken from it.
	for _, name := range []string{oidc.EnvAuthURL, oidc.EnvTokenURL, oidc.EnvJWKSURL, oidc.EnvUserInfoURL, oidc.EnvIssuerURL} {
		t.Setenv(name, "")
	}
	t.Setenv(oidc.EnvDiscoveryURL, issuer+"/.well-known/openid-configuration")
	login("discovery url")

	// 3. Standard discovery with one endpoint replaced.
	t.Setenv(oidc.EnvDiscoveryURL, "")
	t.Setenv(oidc.EnvIssuerURL, issuer)
	t.Setenv(oidc.EnvUserInfoURL, issuer+"/userinfo")
	login("override")

	// Incomplete hand configuration is explained, not half used.
	t.Setenv(oidc.EnvIssuerURL, "")
	t.Setenv(oidc.EnvUserInfoURL, "")
	t.Setenv(oidc.EnvAuthURL, issuer+"/authorize")
	if cfg := oidc.Load(); cfg.Configured() || cfg.Problem() == "" {
		t.Fatalf("incomplete endpoints accepted: %#v", cfg)
	}
}

// A public provider without allow-list neither creates nor links accounts:
// someone who names themselves after an existing account at the provider
// must not get that account (security review finding).
func TestClosedProviderNeverLinksByUsername(t *testing.T) {
	idp := newFakeIDP(t)
	ssoEnv(t, idp)
	t.Setenv(oidc.EnvAllowAnyUser, "false") // the fake provider counts as public
	initTestDatabase(t)
	bootstrapAdmin(t)
	alice, _ := db.CreateUser("alice", "Alice", "correct horse battery", true)
	app := ssoApp()

	for _, claims := range []map[string]interface{}{
		{"preferred_username": "alice"},
		{"preferred_username": "ALICE"},
		{"preferred_username": "attacker", "email": "alice", "email_verified": true},
	} {
		idp.set("sub-attacker", claims, nil)
		r := ssoLogin(t, app, idp)
		if r.location != "/login?error=oidc_link_pending" || cookieValue(r.header, SessionCookieName) != "" || db.UserHasOIDCIdentity(alice.ID, "") {
			t.Fatalf("%v reached alice's account: %q", claims, r.location)
		}
	}
}

// At a public provider with an allow-list, allowed people still cannot take
// over accounts by choosing a username there: only verified e-mail links.
func TestPublicProviderLinksOnlyByVerifiedEmail(t *testing.T) {
	idp := newFakeIDP(t)
	ssoEnv(t, idp)
	t.Setenv(oidc.EnvAllowAnyUser, "false")
	t.Setenv(oidc.EnvAllowedEmails, "@example.com")
	initTestDatabase(t)
	bootstrapAdmin(t)
	alice, _ := db.CreateUser("alice", "Alice", "correct horse battery", true)
	bob, _ := db.CreateUser("bob@example.com", "Bob", "correct horse battery", false)
	app := ssoApp()

	idp.set("sub-mallory", map[string]interface{}{"preferred_username": "alice", "email": "mallory@example.com", "email_verified": true}, nil)
	if s := sessionUser(t, ssoLogin(t, app, idp)); s.UserID == alice.ID || db.UserHasOIDCIdentity(alice.ID, "") {
		t.Fatal("an allowed user took over alice's account by username")
	}
	idp.set("sub-bob", map[string]interface{}{"preferred_username": "bobby", "email": "bob@example.com", "email_verified": true}, nil)
	if s := sessionUser(t, ssoLogin(t, app, idp)); s.UserID != bob.ID {
		t.Fatalf("a verified e-mail did not link: %#v", s)
	}
}

// An unverified e-mail never links, also when the username claim is the
// e-mail address (OIDC_USERNAME_CLAIM=email).
func TestUnverifiedEmailNeverLinksEvenAsUsername(t *testing.T) {
	idp := newFakeIDP(t)
	ssoEnv(t, idp)
	t.Setenv(oidc.EnvUsernameClaim, "email")
	initTestDatabase(t)
	bootstrapAdmin(t)
	carol, _ := db.CreateUser("carol@example.com", "Carol", "correct horse battery", false)
	app := ssoApp()

	idp.set("sub-evil", map[string]interface{}{"email": "carol@example.com"}, nil)
	if s := sessionUser(t, ssoLogin(t, app, idp)); s.UserID == carol.ID || db.UserHasOIDCIdentity(carol.ID, "") {
		t.Fatal("an unverified e-mail claimed as username linked carol's account")
	}
	idp.set("sub-carol", map[string]interface{}{"email": "carol@example.com", "email_verified": true}, nil)
	if s := sessionUser(t, ssoLogin(t, app, idp)); s.UserID != carol.ID {
		t.Fatalf("verified e-mail did not link: %#v", s)
	}
}
