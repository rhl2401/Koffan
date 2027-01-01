package handlers

import (
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"encoding/hex"
	"errors"
	"log"
	"net/url"
	"shopping-list/db"
	"shopping-list/oidc"
	"strconv"
	"strings"
	"time"

	"github.com/gofiber/fiber/v2"
)

// Single sign-on through an OpenID Connect provider.
//
// With accounts (MULTI_USER=true) a verified identity is mapped to an account,
// which then gets an ordinary session in its workspace. Without accounts the
// provider stands in for the shared password: whoever it signs in (and the
// allow-lists admit) gets the same session the password would give.

// The routes carry the provider's name so that more providers can be added
// without changing what operators register at their identity provider.
const (
	OIDCStartPath    = "/auth/:provider/start"
	OIDCCallbackPath = "/auth/:provider/callback"
)

// SSOProvider is what the login page needs for one sign-in button.
type SSOProvider struct {
	Name     string
	Label    string // "" shows the translated default label
	StartURL string
}

// SSOProviders lists the configured providers for the login page. next is
// the local page to return to after signing in ("" for the home page).
func SSOProviders(next string) []SSOProvider {
	if !OIDCEnabled() {
		return nil
	}
	var out []SSOProvider
	for _, cfg := range usableConfigs() {
		start := "/auth/" + cfg.Name + "/start"
		if next != "" {
			start += "?next=" + url.QueryEscape(next)
		}
		out = append(out, SSOProvider{Name: cfg.Name, Label: cfg.ButtonLabel, StartURL: start})
	}
	return out
}

// errNoSSOAccount is returned when the identity has no account and accounts
// are not created automatically.
var errNoSSOAccount = errors.New("no account for this identity")

// oidcErrors are the codes the login page has a message for.
var oidcErrors = map[string]bool{
	"oidc_failed": true, "oidc_state": true, "oidc_unavailable": true, "oidc_no_account": true, "oidc_not_allowed": true,
	"oidc_link_pending": true,
}

// pendingLinkCookie carries a sign-in that no account uses yet until the
// person signs in with their password and confirms linking it.
const pendingLinkCookie = "oidc_pending"

// usable reports whether a provider may be used in the current mode. A
// public provider (Google, ...) without an allow-list would admit anyone on
// the internet: without accounts that switches it off; with accounts it still
// signs in accounts that are already linked, but creates none.
func usable(cfg oidc.Config) bool {
	return MultiUser() || !cfg.Closed()
}

func usableConfigs() []oidc.Config {
	var out []oidc.Config
	for _, cfg := range oidc.Configs() {
		if usable(cfg) {
			out = append(out, cfg)
		}
	}
	return out
}

func lookupUsable(name string) (oidc.Config, bool) {
	cfg, ok := oidc.Lookup(name)
	return cfg, ok && usable(cfg)
}

// OIDCEnabled reports whether single sign-on is configured, switched on and
// usable. It works with and without accounts; only DISABLE_AUTH, which needs
// no sign-in at all, turns it off.
func OIDCEnabled() bool {
	return !isAuthDisabled() && len(usableConfigs()) > 0
}

// PasswordLoginAllowed reports whether the password form is offered. It can
// only be switched off while single sign-on is configured, so a
// misconfiguration cannot lock everyone out.
func PasswordLoginAllowed() bool {
	return !OIDCEnabled() || !oidc.PasswordLoginDisabled()
}

// safeNext returns next when it is a path on this site, and "" otherwise, so
// a crafted login link cannot send people elsewhere after they sign in.
func safeNext(next string) string {
	if next == "" || !strings.HasPrefix(next, "/") || strings.HasPrefix(next, "//") || strings.HasPrefix(next, "/\\") {
		return ""
	}
	if strings.ContainsAny(next, "\r\n\t") {
		return ""
	}
	parsed, err := url.Parse(next)
	if err != nil || parsed.Scheme != "" || parsed.Host != "" || parsed.User != nil {
		return ""
	}
	return next
}

// publicOrigin is the scheme and host the browser uses for this site:
// PUBLIC_URL when set, otherwise derived from the request (honouring the
// X-Forwarded-Proto and X-Forwarded-Host headers of a reverse proxy).
func publicOrigin(c *fiber.Ctx) string {
	if configured := PublicURL(); configured != "" {
		return configured
	}
	scheme := "http"
	if isSecureConnection(c) {
		scheme = "https"
	}
	host := c.Hostname()
	if !forwardedHeadersTrusted(c) {
		host = string(c.Context().Host())
	}
	if forwarded, _, _ := strings.Cut(c.Get(fiber.HeaderXForwardedHost), ","); strings.TrimSpace(forwarded) != "" && forwardedHeadersTrusted(c) {
		host = strings.TrimSpace(forwarded)
	}
	return scheme + "://" + host
}

// oidcRedirectURL is the callback registered at the identity provider:
// OIDC_REDIRECT_URL when set, otherwise derived from the public address.
func oidcRedirectURL(c *fiber.Ctx, cfg oidc.Config) string {
	if cfg.RedirectURL != "" {
		return cfg.RedirectURL
	}
	return publicOrigin(c) + "/auth/" + cfg.Name + "/callback"
}

func oidcLoginError(c *fiber.Ctx, code string) error {
	return c.Redirect("/login?error=" + url.QueryEscape(code))
}

func setFlowCookie(c *fiber.Ctx, value string, expires time.Time) {
	c.Cookie(&fiber.Cookie{
		Name:     oidc.FlowCookieName,
		Value:    value,
		Expires:  expires,
		HTTPOnly: true,
		Secure:   isSecureConnection(c),
		SameSite: "Lax",
		Path:     "/auth/",
	})
}

// startFlow remembers state, nonce and PKCE verifier in a short-lived cookie
// and sends the browser to the identity provider.
func startFlow(c *fiber.Ctx, name string, prepare func(*oidc.Flow)) error {
	provider, err := oidc.Get(c.Context(), name)
	if err != nil {
		log.Printf("[OIDC] %v", err)
		return oidcLoginError(c, "oidc_unavailable")
	}
	flow, err := oidc.NewFlow(name)
	if err != nil {
		log.Printf("[OIDC] cannot start login: %v", err)
		return oidcLoginError(c, "oidc_failed")
	}
	if prepare != nil {
		prepare(flow)
	}
	setFlowCookie(c, flow.Encode(), time.Now().Add(oidc.FlowMaxAge))
	return c.Redirect(provider.AuthCodeURL(oidcRedirectURL(c, provider.Config()), flow))
}

// OIDCStart begins a login.
func OIDCStart(c *fiber.Ctx) error {
	name := c.Params("provider")
	if _, ok := lookupUsable(name); !ok || !OIDCEnabled() {
		return notFound(c)
	}
	next := safeNext(c.Query("next"))
	return startFlow(c, name, func(f *oidc.Flow) { f.Next = next })
}

// OIDCCallback completes a login (or a link): it checks the state against the
// flow cookie, exchanges the code and verifies the id_token.
func OIDCCallback(c *fiber.Ctx) error {
	name := c.Params("provider")
	if _, ok := lookupUsable(name); !ok || !OIDCEnabled() {
		return notFound(c)
	}
	cookie := c.Cookies(oidc.FlowCookieName)
	setFlowCookie(c, "", time.Now().Add(-time.Hour))
	flow, err := oidc.DecodeFlow(cookie)
	if err != nil {
		log.Printf("[OIDC] callback without a valid login attempt: %v", err)
		return oidcLoginError(c, "oidc_state")
	}
	if flow.Provider != name {
		log.Printf("[OIDC] callback for %q but the login started at %q", name, flow.Provider)
		return oidcLoginError(c, "oidc_state")
	}
	if subtle.ConstantTimeCompare([]byte(c.Query("state")), []byte(flow.State)) != 1 {
		log.Printf("[OIDC] callback state mismatch")
		return oidcLoginError(c, "oidc_state")
	}
	if problem := c.Query("error"); problem != "" {
		log.Printf("[OIDC] the identity provider refused the login: %s %s", problem, c.Query("error_description"))
		return oidcLoginError(c, "oidc_failed")
	}
	code := c.Query("code")
	if code == "" {
		return oidcLoginError(c, "oidc_failed")
	}
	provider, err := oidc.Get(c.Context(), name)
	if err != nil {
		log.Printf("[OIDC] %v", err)
		return oidcLoginError(c, "oidc_unavailable")
	}
	identity, err := provider.Exchange(c.Context(), code, oidcRedirectURL(c, provider.Config()), flow)
	if err != nil {
		log.Printf("[OIDC] %v", err)
		return oidcLoginError(c, "oidc_failed")
	}
	cfg := provider.Config()
	// The issuer discovery found decides too: a discovery document may point
	// at a public provider even when the configured address does not.
	closed := cfg.ClosedFor(identity.Issuer) || cfg.Closed()
	if closed && !MultiUser() {
		log.Printf("[OIDC] %s is a public sign-in service: set %s or %s (or %s=true) to choose who may sign in", identity.Issuer, oidc.EnvAllowedEmails, oidc.EnvAllowedGroups, oidc.EnvAllowAnyUser)
		return oidcLoginError(c, "oidc_not_allowed")
	}
	if !cfg.Allows(identity) {
		log.Printf("[OIDC] subject %q (e-mail %q) is not in %s or %s", identity.Subject, identity.Email, oidc.EnvAllowedGroups, oidc.EnvAllowedEmails)
		return oidcLoginError(c, "oidc_not_allowed")
	}

	if flow.LinkUserID != 0 {
		return finishSSOLink(c, flow, identity)
	}

	next := safeNext(flow.Next)
	if next == "" {
		next = "/"
	}
	if !MultiUser() {
		// No accounts: the provider vouches instead of the shared password.
		if err := startSession(c, nil); err != nil {
			return err
		}
		log.Printf("[AUTH] Shared session created by single sign-on for subject %q", identity.Subject)
		return c.Redirect(next)
	}

	// A closed provider (public, no allow-list) neither creates nor links
	// accounts: unknown people go through the confirmed pending link.
	user, err := resolveSSOUser(cfg, identity, cfg.AutoCreateUsers && !closed, cfg.AutoLinkUsers && !closed)
	if err != nil {
		if errors.Is(err, errNoSSOAccount) {
			log.Printf("[OIDC] no account for subject %q (username %q) and none is created automatically", identity.Subject, identity.Username)
			if PasswordLoginAllowed() {
				return rememberPendingLink(c, identity)
			}
			return oidcLoginError(c, "oidc_no_account")
		}
		log.Printf("[OIDC] cannot map identity %q to an account: %v", identity.Subject, err)
		return oidcLoginError(c, "oidc_failed")
	}
	db.TouchOIDCIdentity(identity.Issuer, identity.Subject, identity.Email, identity.Username)
	if err := startSession(c, user); err != nil {
		return err
	}
	log.Printf("[AUTH] Session created by single sign-on for %q", user.Username)
	return c.Redirect(next)
}

// AccountSSOLink starts linking the signed-in account to its identity at the
// provider, for people who had a password account before single sign-on.
func AccountSSOLink(c *fiber.Ctx) error {
	user := CurrentUser(c)
	configs := usableConfigs()
	if user == nil || !OIDCEnabled() || len(configs) == 0 {
		return notFound(c)
	}
	return startFlow(c, configs[0].Name, func(f *oidc.Flow) { f.LinkUserID = user.ID })
}

// finishSSOLink attaches a verified identity to the account that started the
// link. The browser must still be signed in as that account. An identity that
// belongs to an account without a password (one single sign-on created on an
// earlier visit) is moved over and that account merged in: the person just
// proved they control both. An identity of an account with a password stays
// where it is, as that may well be someone else.
func finishSSOLink(c *fiber.Ctx, flow *oidc.Flow, identity *oidc.Identity) error {
	session, err := currentSession(c)
	if err != nil || session.UserID != flow.LinkUserID || !MultiUser() {
		log.Printf("[OIDC] link for account %d finished without that account's session", flow.LinkUserID)
		return oidcLoginError(c, "oidc_state")
	}
	notice := "sso_linked"
	owner, err := db.UserByOIDCIdentity(identity.Issuer, identity.Subject)
	switch {
	case err == nil && owner.ID != flow.LinkUserID:
		if db.HasPassword(owner.ID) {
			log.Printf("[OIDC] subject %q already belongs to %q; not linking it to account %d", identity.Subject, owner.Username, flow.LinkUserID)
			return c.Redirect("/workspaces?error=sso_link_taken")
		}
		if err := db.MergeSSOAccount(owner.ID, flow.LinkUserID); err != nil {
			log.Printf("[OIDC] merging account %q into %d failed: %v", owner.Username, flow.LinkUserID, err)
			return c.Redirect("/workspaces?error=failed")
		}
		log.Printf("[OIDC] account %q (single sign-on only) merged into account %d at its owner's request", owner.Username, flow.LinkUserID)
		notice = "sso_merged"
	case err != nil && !errors.Is(err, sql.ErrNoRows):
		return c.Redirect("/workspaces?error=failed")
	}
	if err := db.LinkOIDCIdentity(flow.LinkUserID, identity.Issuer, identity.Subject); err != nil {
		return c.Redirect("/workspaces?error=failed")
	}
	db.TouchOIDCIdentity(identity.Issuer, identity.Subject, identity.Email, identity.Username)
	log.Printf("[OIDC] account %d linked to subject %q at its own request", flow.LinkUserID, identity.Subject)
	return c.Redirect("/workspaces?notice=" + notice)
}

// canDropSignIn reports whether an account keeps a way to sign in after
// losing one linked identity.
func canDropSignIn(userID int64) bool {
	ids, _ := db.OIDCIdentitiesFor(userID)
	return db.HasPassword(userID) || len(ids) > 1
}

// AccountSSOUnlink removes one of the signed-in account's linked sign-ins
// (issuer and subject from the form). The last way to sign in stays.
func AccountSSOUnlink(c *fiber.Ctx) error {
	user := CurrentUser(c)
	if user == nil {
		return notFound(c)
	}
	if !canDropSignIn(user.ID) {
		return c.Redirect("/workspaces?error=sso_unlink_no_password")
	}
	removed, err := db.UnlinkOIDCIdentity(user.ID, c.FormValue("issuer"), c.FormValue("subject"))
	if err != nil {
		return c.Redirect("/workspaces?error=failed")
	}
	if removed {
		log.Printf("[OIDC] account %q unlinked subject %q", user.Username, c.FormValue("subject"))
	}
	return c.Redirect("/workspaces?notice=sso_unlinked")
}

// AdminSSOUnlink removes every linked sign-in of another account, for
// support cases (a lost or changed identity at the provider). The account
// must have a password, or it could no longer sign in.
func AdminSSOUnlink(c *fiber.Ctx) error {
	id, err := strconv.ParseInt(c.Params("id"), 10, 64)
	if err != nil {
		return notFound(c)
	}
	if !db.HasPassword(id) {
		return c.Redirect("/workspaces?error=sso_unlink_no_password")
	}
	if err := db.UnlinkOIDCIdentities(id); err != nil {
		return c.Redirect("/workspaces?error=failed")
	}
	log.Printf("[OIDC] administrator %q removed the single sign-on links of account %d", CurrentUser(c).Username, id)
	return c.Redirect("/workspaces?notice=sso_unlinked")
}

// rememberPendingLink keeps a sign-in no account uses yet, so the person can
// sign in with their password and link it (accounts whose e-mail or username
// differ at the provider).
func rememberPendingLink(c *fiber.Ctx, identity *oidc.Identity) error {
	token := randomSecret("")
	if err := db.SavePendingLink(token, db.PendingLink{Issuer: identity.Issuer, Subject: identity.Subject, Email: identity.Email, Username: identity.Username}); err != nil {
		return oidcLoginError(c, "oidc_failed")
	}
	c.Cookie(&fiber.Cookie{Name: pendingLinkCookie, Value: token, Path: "/", HTTPOnly: true, Secure: isSecureConnection(c),
		SameSite: "Lax", Expires: time.Now().Add(10 * time.Minute)})
	return oidcLoginError(c, "oidc_link_pending")
}

// pendingLink returns the sign-in waiting in this browser, if any.
func pendingLink(c *fiber.Ctx) *db.PendingLink {
	token := c.Cookies(pendingLinkCookie)
	if token == "" || !MultiUser() {
		return nil
	}
	p, err := db.GetPendingLink(token)
	if err != nil {
		return nil
	}
	return p
}

func clearPendingLink(c *fiber.Ctx) {
	if token := c.Cookies(pendingLinkCookie); token != "" {
		db.DeletePendingLink(token)
	}
	c.Cookie(&fiber.Cookie{Name: pendingLinkCookie, Value: "", Path: "/", HTTPOnly: true, Expires: time.Now().Add(-time.Hour)})
}

// AccountSSOPendingLink links the waiting sign-in to the signed-in account,
// after the person confirmed it on the Workspaces page. It is not done on
// password sign-in by itself: on a shared computer the next person to sign in
// would otherwise get someone else's sign-in linked to their account.
func AccountSSOPendingLink(c *fiber.Ctx) error {
	user := CurrentUser(c)
	p := pendingLink(c)
	if user == nil || p == nil {
		clearPendingLink(c)
		return c.Redirect("/workspaces")
	}
	clearPendingLink(c)
	if owner, err := db.UserByOIDCIdentity(p.Issuer, p.Subject); err == nil && owner.ID != user.ID {
		return c.Redirect("/workspaces?error=sso_link_taken")
	}
	if err := db.LinkOIDCIdentity(user.ID, p.Issuer, p.Subject); err != nil {
		return c.Redirect("/workspaces?error=failed")
	}
	db.TouchOIDCIdentity(p.Issuer, p.Subject, p.Email, p.Username)
	log.Printf("[OIDC] account %q linked to subject %q after signing in with its password", user.Username, p.Subject)
	return c.Redirect("/workspaces?notice=sso_linked")
}

// AccountSSOPendingDiscard forgets the waiting sign-in.
func AccountSSOPendingDiscard(c *fiber.Ctx) error {
	clearPendingLink(c)
	return c.Redirect("/workspaces")
}

// currentSession returns the browser's valid session, if any.
func currentSession(c *fiber.Ctx) (*db.Session, error) {
	sessionID := c.Cookies(SessionCookieName)
	if sessionID == "" {
		return nil, sql.ErrNoRows
	}
	session, err := db.GetSession(sessionID)
	if err != nil {
		return nil, err
	}
	if session.ExpiresAt <= time.Now().Unix() {
		return nil, sql.ErrNoRows
	}
	return session, nil
}

// resolveSSOUser finds the account for a verified identity:
//  1. the account this subject signed in with before;
//  2. otherwise, when allowLink (OIDC_AUTO_LINK_USERS, and not a public
//     provider without allow-list), the account whose username matches the
//     username claim or the verified e-mail address, which links an account
//     an administrator created ahead of time, or an existing password
//     account, to its identity (see ssoLinkCandidates for what counts);
//  3. otherwise a new account, when allowCreate.
//
// On every login the display name follows the provider and, when
// OIDC_ADMIN_GROUP is set, so does the administrator flag.
func resolveSSOUser(cfg oidc.Config, identity *oidc.Identity, allowCreate, allowLink bool) (*db.User, error) {
	user, err := db.UserByOIDCIdentity(identity.Issuer, identity.Subject)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return nil, err
	}
	if user == nil && allowLink {
		for _, candidate := range ssoLinkCandidates(cfg, identity) {
			existing, err := db.GetUserByUsername(candidate)
			if err == nil {
				// Never take over an account that already belongs to
				// another subject at this provider.
				if db.UserHasOIDCIdentity(existing.ID, identity.Issuer) {
					continue
				}
				user = existing
				break
			}
			if !errors.Is(err, sql.ErrNoRows) {
				return nil, err
			}
		}
		if user != nil {
			if err := db.LinkOIDCIdentity(user.ID, identity.Issuer, identity.Subject); err != nil {
				return nil, err
			}
			log.Printf("[OIDC] linked account %q to subject %q", user.Username, identity.Subject)
		}
	}
	if user == nil {
		if !allowCreate {
			return nil, errNoSSOAccount
		}
		user, err = createSSOUser(cfg, identity)
		if err != nil {
			return nil, err
		}
		return user, nil
	}
	syncSSOProfile(cfg, identity, user)
	return user, nil
}

// ssoUsernameCandidates lists, in order of preference, the usernames an
// identity could have: the configured claim, then the e-mail address.
func ssoUsernameCandidates(identity *oidc.Identity) []string {
	var out []string
	for _, candidate := range []string{identity.Username, identity.Email} {
		candidate = strings.TrimSpace(candidate)
		if candidate != "" && len(candidate) <= MaxUsernameLength && ValidUsername(candidate) {
			out = append(out, candidate)
		}
	}
	return out
}

// ssoLinkCandidates is ssoUsernameCandidates for linking to an existing
// account, where a match hands over that account, so only names the
// provider vouches for count:
//   - an e-mail address only when the provider marked it verified, also when
//     the username claim is the e-mail address;
//   - the username claim only at a provider you run yourself. At a public
//     service (GitLab.com, Twitch, ...) people choose their own username, so
//     anyone could name themselves after an existing account.
func ssoLinkCandidates(cfg oidc.Config, identity *oidc.Identity) []string {
	email := strings.TrimSpace(identity.Email)
	usernameTrusted := !oidc.PublicProvider(identity.Issuer) && !cfg.AllowListRequiredFor(identity.Issuer) && !cfg.AllowListRequired()
	var out []string
	for _, candidate := range ssoUsernameCandidates(identity) {
		isEmail := email != "" && strings.EqualFold(candidate, email)
		switch {
		case isEmail && !identity.EmailVerified:
			continue
		case !isEmail && !usernameTrusted:
			continue
		}
		out = append(out, candidate)
	}
	return out
}

// createSSOUser makes the account for a first login. When neither the username
// claim nor the e-mail is usable, or the name is taken, a name derived from
// the subject is used.
func createSSOUser(cfg oidc.Config, identity *oidc.Identity) (*db.User, error) {
	displayName := cleanDisplayName(identity.Name)
	if len(displayName) > MaxDisplayNameLength {
		displayName = displayName[:MaxDisplayNameLength]
	}
	isAdmin := cfg.AdminGroup != "" && identity.InGroup(cfg.AdminGroup)
	candidates := append(ssoUsernameCandidates(identity), ssoFallbackUsername(identity))
	var user *db.User
	for _, candidate := range candidates {
		created, err := db.CreateSSOUser(candidate, displayName, isAdmin)
		if err == nil {
			user = created
			break
		}
		if !errors.Is(err, db.ErrUserExists) {
			return nil, err
		}
	}
	if user == nil {
		return nil, db.ErrUserExists
	}
	if err := db.LinkOIDCIdentity(user.ID, identity.Issuer, identity.Subject); err != nil {
		return nil, err
	}
	if cfg.DefaultWorkspaceID > 0 {
		if _, err := db.GetWorkspace(cfg.DefaultWorkspaceID); err == nil {
			db.AddMember(cfg.DefaultWorkspaceID, user.ID, db.RoleMember)
		} else {
			log.Printf("[OIDC] OIDC_DEFAULT_WORKSPACE_ID=%d: that workspace does not exist; %q starts without a workspace", cfg.DefaultWorkspaceID, user.Username)
		}
	}
	log.Printf("[OIDC] created account %q for subject %q (administrator: %t)", user.Username, identity.Subject, isAdmin)
	return user, nil
}

// ssoFallbackUsername is stable for a subject and never collides with a name
// someone could type by accident.
func ssoFallbackUsername(identity *oidc.Identity) string {
	sum := sha256.Sum256([]byte(identity.Issuer + "\x00" + identity.Subject))
	return "sso-" + hex.EncodeToString(sum[:])[:12]
}

// syncSSOProfile copies the display name from the provider and, with
// OIDC_ADMIN_GROUP, the administrator flag. The last administrator is never
// demoted, so a group mistake at the provider cannot leave Koffan unmanaged.
func syncSSOProfile(cfg oidc.Config, identity *oidc.Identity, user *db.User) {
	if name := cleanDisplayName(identity.Name); name != "" && name != user.DisplayName && len(name) <= MaxDisplayNameLength {
		if err := db.UpdateDisplayName(user.ID, name); err == nil {
			user.DisplayName = name
		}
	}
	if cfg.AdminGroup == "" {
		return
	}
	want := identity.InGroup(cfg.AdminGroup)
	if want == user.IsAdmin {
		return
	}
	changed, err := db.SetAdmin(user.ID, want)
	switch {
	case err != nil:
		log.Printf("[OIDC] cannot update administrator flag of %q: %v", user.Username, err)
	case !changed:
		log.Printf("[OIDC] %q left group %q but stays an administrator: it is the last one", user.Username, cfg.AdminGroup)
	default:
		user.IsAdmin = want
		log.Printf("[OIDC] %q is now administrator=%t (group %q)", user.Username, want, cfg.AdminGroup)
	}
}

// ssoButtonLabel is the configured provider's button text, or "" for the
// translated default.
func ssoButtonLabel() string {
	if configs := oidc.Configs(); len(configs) > 0 {
		return configs[0].ButtonLabel
	}
	return ""
}

// SSOIdentityView is one linked sign-in as the account page shows it.
type SSOIdentityView struct {
	Issuer, Subject, Label, LinkedAt string
}

func ssoIdentityViews(userID int64) []SSOIdentityView {
	ids, _ := db.OIDCIdentitiesFor(userID)
	out := make([]SSOIdentityView, 0, len(ids))
	for _, id := range ids {
		label := id.Email
		if label == "" {
			label = id.Username
		}
		if label == "" {
			label = id.Subject
		}
		out = append(out, SSOIdentityView{Issuer: id.Issuer, Subject: id.Subject, Label: label, LinkedAt: formatDate(id.CreatedAt)})
	}
	return out
}
