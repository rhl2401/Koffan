package db

import (
	"database/sql"
	"encoding/json"
	"errors"
	"log"
	"time"
)

// Koffan is its own OAuth 2.1 authorization server for the MCP endpoint.
//
//   - A client is an application that may ask for access (Claude, an MCP
//     inspector...). Clients register themselves (dynamic registration) or
//     are identified by the URL of their metadata document.
//   - A grant is one approval on the consent page: this client may act for
//     this account in this workspace (or, without accounts, in the shared
//     workspace) until it is revoked. "Connected apps" lists grants.
//   - Codes and tokens belong to a grant. Only their SHA-256 hashes are
//     stored, so a copy of the database does not hand out access.

// OAuthClient is a registered application.
type OAuthClient struct {
	ID           string
	SecretHash   string // "" for public clients
	Name         string
	RedirectURIs []string
	// MetadataURL is set for clients identified by a metadata document:
	// their ID is that URL and the stored copy is refreshed from it.
	MetadataURL string
	CreatedAt   int64
}

// OAuthGrant is one approval. UserID is 0 for the shared workspace (no accounts).
type OAuthGrant struct {
	ID          int64
	ClientID    string
	ClientName  string
	UserID      int64
	WorkspaceID int64
	Scope       string
	CreatedAt   int64
	LastUsedAt  int64
}

// OAuthCode is an authorization code waiting to be exchanged.
type OAuthCode struct {
	GrantID       int64
	ClientID      string
	RedirectURI   string
	CodeChallenge string
	Resource      string
	ExpiresAt     int64
}

// OAuthToken is a stored access or refresh token.
type OAuthToken struct {
	GrantID   int64
	Kind      string // "access" or "refresh"
	Resource  string
	ExpiresAt int64
	// UsedAt is set when a refresh token was exchanged. A second exchange
	// of the same token means it leaked, and the whole grant is revoked.
	UsedAt int64
}

const (
	TokenAccess  = "access"
	TokenRefresh = "refresh"
)

// ErrCodeUsed is returned when an authorization code is presented twice.
var ErrCodeUsed = errors.New("oauth: authorization code already used")

func migrateOAuth() {
	stmts := []string{
		`CREATE TABLE IF NOT EXISTS oauth_clients (
			id TEXT PRIMARY KEY,
			secret_hash TEXT NOT NULL DEFAULT '',
			name TEXT NOT NULL DEFAULT '',
			redirect_uris TEXT NOT NULL DEFAULT '[]',
			metadata_url TEXT NOT NULL DEFAULT '',
			created_at INTEGER NOT NULL DEFAULT (strftime('%s', 'now'))
		)`,
		`CREATE TABLE IF NOT EXISTS oauth_grants (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			client_id TEXT NOT NULL REFERENCES oauth_clients(id) ON DELETE CASCADE,
			user_id INTEGER REFERENCES users(id) ON DELETE CASCADE,
			workspace_id INTEGER NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
			scope TEXT NOT NULL DEFAULT '',
			created_at INTEGER NOT NULL DEFAULT (strftime('%s', 'now')),
			last_used_at INTEGER NOT NULL DEFAULT 0
		)`,
		`CREATE INDEX IF NOT EXISTS idx_oauth_grants_user ON oauth_grants(user_id)`,
		`CREATE TABLE IF NOT EXISTS oauth_codes (
			hash TEXT PRIMARY KEY,
			grant_id INTEGER NOT NULL REFERENCES oauth_grants(id) ON DELETE CASCADE,
			client_id TEXT NOT NULL,
			redirect_uri TEXT NOT NULL,
			code_challenge TEXT NOT NULL,
			resource TEXT NOT NULL DEFAULT '',
			expires_at INTEGER NOT NULL,
			used INTEGER NOT NULL DEFAULT 0
		)`,
		`CREATE TABLE IF NOT EXISTS oauth_tokens (
			hash TEXT PRIMARY KEY,
			grant_id INTEGER NOT NULL REFERENCES oauth_grants(id) ON DELETE CASCADE,
			kind TEXT NOT NULL,
			resource TEXT NOT NULL DEFAULT '',
			expires_at INTEGER NOT NULL,
			used_at INTEGER NOT NULL DEFAULT 0
		)`,
		`CREATE INDEX IF NOT EXISTS idx_oauth_tokens_grant ON oauth_tokens(grant_id)`,
	}
	for _, stmt := range stmts {
		if _, err := DB.Exec(stmt); err != nil {
			log.Fatal("OAuth migration failed:", err)
		}
	}
}

// SaveOAuthClient stores a client, replacing an earlier copy with the same id
// (a metadata document that changed).
func SaveOAuthClient(c *OAuthClient) error {
	uris, err := json.Marshal(c.RedirectURIs)
	if err != nil {
		return err
	}
	_, err = DB.Exec(`INSERT INTO oauth_clients (id, secret_hash, name, redirect_uris, metadata_url) VALUES (?, ?, ?, ?, ?)
		ON CONFLICT(id) DO UPDATE SET name = excluded.name, redirect_uris = excluded.redirect_uris, metadata_url = excluded.metadata_url`,
		c.ID, c.SecretHash, c.Name, string(uris), c.MetadataURL)
	return err
}

// GetOAuthClient returns a client, or sql.ErrNoRows.
func GetOAuthClient(id string) (*OAuthClient, error) {
	var c OAuthClient
	var uris string
	err := DB.QueryRow(`SELECT id, secret_hash, name, redirect_uris, metadata_url, created_at FROM oauth_clients WHERE id = ?`, id).
		Scan(&c.ID, &c.SecretHash, &c.Name, &uris, &c.MetadataURL, &c.CreatedAt)
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal([]byte(uris), &c.RedirectURIs); err != nil {
		return nil, err
	}
	return &c, nil
}

// CreateOAuthGrant records an approval and returns its id.
func CreateOAuthGrant(clientID string, userID, workspaceID int64, scope string) (int64, error) {
	var user interface{}
	if userID != 0 {
		user = userID
	}
	res, err := DB.Exec(`INSERT INTO oauth_grants (client_id, user_id, workspace_id, scope) VALUES (?, ?, ?, ?)`,
		clientID, user, workspaceID, scope)
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

// GetOAuthGrant returns a grant, or sql.ErrNoRows when it was revoked.
func GetOAuthGrant(id int64) (*OAuthGrant, error) {
	var g OAuthGrant
	err := DB.QueryRow(`SELECT g.id, g.client_id, c.name, COALESCE(g.user_id, 0), g.workspace_id, g.scope, g.created_at, g.last_used_at
		FROM oauth_grants g JOIN oauth_clients c ON c.id = g.client_id WHERE g.id = ?`, id).
		Scan(&g.ID, &g.ClientID, &g.ClientName, &g.UserID, &g.WorkspaceID, &g.Scope, &g.CreatedAt, &g.LastUsedAt)
	if err != nil {
		return nil, err
	}
	return &g, nil
}

// OAuthGrantsFor lists the approvals of an account (userID 0: the shared
// workspace's), most recently used first.
func OAuthGrantsFor(userID int64) ([]OAuthGrant, error) {
	query := `SELECT g.id, g.client_id, c.name, COALESCE(g.user_id, 0), g.workspace_id, g.scope, g.created_at, g.last_used_at
		FROM oauth_grants g JOIN oauth_clients c ON c.id = g.client_id WHERE `
	var rows *sql.Rows
	var err error
	if userID == 0 {
		rows, err = DB.Query(query + `g.user_id IS NULL ORDER BY MAX(g.last_used_at, g.created_at) DESC`)
	} else {
		rows, err = DB.Query(query+`g.user_id = ? ORDER BY MAX(g.last_used_at, g.created_at) DESC`, userID)
	}
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []OAuthGrant
	for rows.Next() {
		var g OAuthGrant
		if err := rows.Scan(&g.ID, &g.ClientID, &g.ClientName, &g.UserID, &g.WorkspaceID, &g.Scope, &g.CreatedAt, &g.LastUsedAt); err != nil {
			return nil, err
		}
		out = append(out, g)
	}
	return out, rows.Err()
}

// DeleteOAuthGrant revokes an approval with all its codes and tokens.
func DeleteOAuthGrant(id int64) error {
	_, err := DB.Exec(`DELETE FROM oauth_grants WHERE id = ?`, id)
	return err
}

// TouchOAuthGrant records that the grant was used, at most once a minute.
func TouchOAuthGrant(id int64) {
	DB.Exec(`UPDATE oauth_grants SET last_used_at = strftime('%s', 'now') WHERE id = ? AND last_used_at < strftime('%s', 'now') - 60`, id)
}

// SaveOAuthCode stores an authorization code.
func SaveOAuthCode(code string, c OAuthCode) error {
	_, err := DB.Exec(`INSERT INTO oauth_codes (hash, grant_id, client_id, redirect_uri, code_challenge, resource, expires_at) VALUES (?, ?, ?, ?, ?, ?, ?)`,
		HashSecret(code), c.GrantID, c.ClientID, c.RedirectURI, c.CodeChallenge, c.Resource, c.ExpiresAt)
	return err
}

// ConsumeOAuthCode marks a code as used and returns it. A code presented a
// second time revokes its grant (RFC 6749 section 4.1.2: the first exchange
// may have been an attacker's) and answers ErrCodeUsed.
func ConsumeOAuthCode(code string) (*OAuthCode, error) {
	hash := HashSecret(code)
	tx, err := DB.Begin()
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	var c OAuthCode
	var used bool
	err = tx.QueryRow(`SELECT grant_id, client_id, redirect_uri, code_challenge, resource, expires_at, used FROM oauth_codes WHERE hash = ?`, hash).
		Scan(&c.GrantID, &c.ClientID, &c.RedirectURI, &c.CodeChallenge, &c.Resource, &c.ExpiresAt, &used)
	if err != nil {
		return nil, err
	}
	if used {
		if _, err := tx.Exec(`DELETE FROM oauth_grants WHERE id = ?`, c.GrantID); err != nil {
			return nil, err
		}
		if err := tx.Commit(); err != nil {
			return nil, err
		}
		return nil, ErrCodeUsed
	}
	if _, err := tx.Exec(`UPDATE oauth_codes SET used = 1 WHERE hash = ?`, hash); err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return &c, nil
}

// SaveOAuthToken stores an access or refresh token.
func SaveOAuthToken(token string, t OAuthToken) error {
	_, err := DB.Exec(`INSERT INTO oauth_tokens (hash, grant_id, kind, resource, expires_at) VALUES (?, ?, ?, ?, ?)`,
		HashSecret(token), t.GrantID, t.Kind, t.Resource, t.ExpiresAt)
	return err
}

// GetOAuthToken looks a token up by its value.
func GetOAuthToken(token string) (*OAuthToken, error) {
	var t OAuthToken
	err := DB.QueryRow(`SELECT grant_id, kind, resource, expires_at, used_at FROM oauth_tokens WHERE hash = ?`, HashSecret(token)).
		Scan(&t.GrantID, &t.Kind, &t.Resource, &t.ExpiresAt, &t.UsedAt)
	if err != nil {
		return nil, err
	}
	return &t, nil
}

// UseRefreshToken marks a refresh token as exchanged. It reports false when
// it already was, which callers treat as theft.
func UseRefreshToken(token string) (bool, error) {
	res, err := DB.Exec(`UPDATE oauth_tokens SET used_at = strftime('%s', 'now') WHERE hash = ? AND kind = ? AND used_at = 0`,
		HashSecret(token), TokenRefresh)
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	return n == 1, nil
}

// DeleteOAuthToken removes one token (revocation of a single token).
func DeleteOAuthToken(token string) error {
	_, err := DB.Exec(`DELETE FROM oauth_tokens WHERE hash = ?`, HashSecret(token))
	return err
}

// CleanExpiredOAuth removes expired codes and tokens, approvals that have
// no usable token left, and registered clients that never got an approval
// within a day (abandoned registrations).
func CleanExpiredOAuth() {
	now := time.Now().Unix()
	DB.Exec(`DELETE FROM oauth_codes WHERE expires_at < ?`, now-3600)
	DB.Exec(`DELETE FROM oauth_tokens WHERE expires_at < ?`, now)
	// An approval whose tokens have all run out can no longer be used: the
	// app has to be approved again, so it no longer counts as connected.
	DB.Exec(`DELETE FROM oauth_grants WHERE created_at < ? AND
		NOT EXISTS (SELECT 1 FROM oauth_tokens t WHERE t.grant_id = oauth_grants.id) AND
		NOT EXISTS (SELECT 1 FROM oauth_codes c WHERE c.grant_id = oauth_grants.id AND c.expires_at >= ?)`, now-3600, now)
	DB.Exec(`DELETE FROM oauth_clients WHERE created_at < ? AND NOT EXISTS (SELECT 1 FROM oauth_grants g WHERE g.client_id = oauth_clients.id)`, now-86400)
}

// CountOAuthClients is used to cap open registration.
func CountOAuthClients() int {
	var n int
	DB.QueryRow(`SELECT COUNT(*) FROM oauth_clients`).Scan(&n)
	return n
}
