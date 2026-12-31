package db

import (
	"database/sql"
	"errors"
	"log"
	"strings"
)

// Single sign-on links an account to the subject the identity provider gives
// it. The link is keyed by issuer and subject: pointing Koffan at another
// identity provider must not silently hand existing accounts to its users.

// migrateOIDC adds the identity links. It is idempotent and only adds
// structure, so an older release keeps working on the same database.
func migrateOIDC() {
	stmts := []string{
		`CREATE TABLE IF NOT EXISTS oidc_identities (
			issuer TEXT NOT NULL,
			subject TEXT NOT NULL,
			user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
			created_at INTEGER NOT NULL DEFAULT (strftime('%s', 'now')),
			PRIMARY KEY (issuer, subject)
		)`,
		`CREATE INDEX IF NOT EXISTS idx_oidc_identities_user ON oidc_identities(user_id)`,
		// Identities waiting to be linked: someone signed in at the provider
		// but no account uses that sign-in yet. They link it by signing in
		// with their password and confirming.
		`CREATE TABLE IF NOT EXISTS oidc_pending_links (
			hash TEXT PRIMARY KEY,
			issuer TEXT NOT NULL,
			subject TEXT NOT NULL,
			email TEXT NOT NULL DEFAULT '',
			username TEXT NOT NULL DEFAULT '',
			expires_at INTEGER NOT NULL
		)`,
	}
	for _, stmt := range stmts {
		if _, err := DB.Exec(stmt); err != nil {
			log.Fatal("Single sign-on migration failed:", err)
		}
	}
	// What the provider said about the identity, so people can tell their
	// linked sign-ins apart. Added later; ignore "duplicate column".
	for _, col := range []string{
		`ALTER TABLE oidc_identities ADD COLUMN email TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE oidc_identities ADD COLUMN username TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE oidc_identities ADD COLUMN last_login_at INTEGER NOT NULL DEFAULT 0`,
	} {
		if _, err := DB.Exec(col); err != nil && !strings.Contains(err.Error(), "duplicate column") {
			log.Fatal("Single sign-on migration failed:", err)
		}
	}
}

// UserByOIDCIdentity returns the account linked to a subject at an issuer, or
// sql.ErrNoRows when no account was linked yet.
func UserByOIDCIdentity(issuer, subject string) (*User, error) {
	var u User
	err := DB.QueryRow(`SELECT u.id, u.username, u.display_name, u.is_admin
		FROM oidc_identities i JOIN users u ON u.id = i.user_id
		WHERE i.issuer = ? AND i.subject = ?`, issuer, subject).
		Scan(&u.ID, &u.Username, &u.DisplayName, &u.IsAdmin)
	if err != nil {
		return nil, err
	}
	return &u, nil
}

// LinkOIDCIdentity attaches a subject at an issuer to an account. A subject
// that is already linked to another account is moved, which only happens
// when an administrator deleted and recreated the account in between.
func LinkOIDCIdentity(userID int64, issuer, subject string) error {
	_, err := DB.Exec(`INSERT INTO oidc_identities (issuer, subject, user_id) VALUES (?, ?, ?)
		ON CONFLICT(issuer, subject) DO UPDATE SET user_id = excluded.user_id`, issuer, subject, userID)
	return err
}

// OIDCLinkedUsers returns the ids of every account that has signed in with
// single sign-on, for the accounts list.
func OIDCLinkedUsers() map[int64]bool {
	rows, err := DB.Query(`SELECT DISTINCT user_id FROM oidc_identities`)
	if err != nil {
		return nil
	}
	defer rows.Close()
	out := map[int64]bool{}
	for rows.Next() {
		var id int64
		if rows.Scan(&id) == nil {
			out[id] = true
		}
	}
	return out
}

// CreateSSOUser creates an account that has no password: it can only sign in
// through the identity provider until an administrator sets a password.
func CreateSSOUser(username, displayName string, isAdmin bool) (*User, error) {
	username = strings.TrimSpace(username)
	displayName = strings.TrimSpace(displayName)
	if displayName == "" {
		displayName = username
	}
	res, err := DB.Exec(`INSERT INTO users (username, display_name, password_hash, is_admin) VALUES (?, ?, '', ?)`,
		username, displayName, isAdmin)
	if err != nil {
		if strings.Contains(err.Error(), "UNIQUE") {
			return nil, ErrUserExists
		}
		return nil, err
	}
	id, _ := res.LastInsertId()
	return &User{ID: id, Username: username, DisplayName: displayName, IsAdmin: isAdmin}, nil
}

// HasPassword reports whether an account can sign in with a password at all.
func HasPassword(userID int64) bool {
	var hash string
	if err := DB.QueryRow(`SELECT password_hash FROM users WHERE id = ?`, userID).Scan(&hash); err != nil {
		return false
	}
	return hash != ""
}

// SetAdmin grants or revokes administrator rights. Revoking never leaves the
// instance without an administrator: in that case the account stays one and
// the result is false.
func SetAdmin(userID int64, isAdmin bool) (bool, error) {
	if isAdmin {
		_, err := DB.Exec(`UPDATE users SET is_admin = TRUE WHERE id = ?`, userID)
		return err == nil, err
	}
	res, err := DB.Exec(`UPDATE users SET is_admin = FALSE WHERE id = ? AND
		(is_admin = FALSE OR EXISTS (SELECT 1 FROM users o WHERE o.is_admin = TRUE AND o.id <> ?))`, userID, userID)
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	return n > 0, nil
}

// UpdateDisplayName changes the shown name of an account.
func UpdateDisplayName(userID int64, displayName string) error {
	displayName = strings.TrimSpace(displayName)
	if displayName == "" {
		return nil
	}
	_, err := DB.Exec(`UPDATE users SET display_name = ? WHERE id = ?`, displayName, userID)
	return err
}

// UserHasOIDCIdentity reports whether an account is linked to some subject
// at the issuer, or at any issuer when issuer is "".
func UserHasOIDCIdentity(userID int64, issuer string) bool {
	var n int
	var err error
	if issuer == "" {
		err = DB.QueryRow(`SELECT COUNT(*) FROM oidc_identities WHERE user_id = ?`, userID).Scan(&n)
	} else {
		err = DB.QueryRow(`SELECT COUNT(*) FROM oidc_identities WHERE user_id = ? AND issuer = ?`, userID, issuer).Scan(&n)
	}
	return err == nil && n > 0
}

// UnlinkOIDCIdentities removes every identity link of an account.
func UnlinkOIDCIdentities(userID int64) error {
	_, err := DB.Exec(`DELETE FROM oidc_identities WHERE user_id = ?`, userID)
	return err
}

// OIDCIdentity is one linked sign-in of an account.
type OIDCIdentity struct {
	Issuer      string
	Subject     string
	Email       string
	Username    string
	CreatedAt   int64
	LastLoginAt int64
}

// TouchOIDCIdentity records what the provider said about an identity and
// when it was last used to sign in.
func TouchOIDCIdentity(issuer, subject, email, username string) {
	DB.Exec(`UPDATE oidc_identities SET email = ?, username = ?, last_login_at = strftime('%s', 'now') WHERE issuer = ? AND subject = ?`,
		email, username, issuer, subject)
}

// OIDCIdentitiesFor lists the sign-ins linked to an account, oldest first.
func OIDCIdentitiesFor(userID int64) ([]OIDCIdentity, error) {
	rows, err := DB.Query(`SELECT issuer, subject, email, username, created_at, last_login_at FROM oidc_identities WHERE user_id = ? ORDER BY created_at, subject`, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []OIDCIdentity
	for rows.Next() {
		var id OIDCIdentity
		if err := rows.Scan(&id.Issuer, &id.Subject, &id.Email, &id.Username, &id.CreatedAt, &id.LastLoginAt); err != nil {
			return nil, err
		}
		out = append(out, id)
	}
	return out, rows.Err()
}

// UnlinkOIDCIdentity removes one linked sign-in of an account.
func UnlinkOIDCIdentity(userID int64, issuer, subject string) (bool, error) {
	res, err := DB.Exec(`DELETE FROM oidc_identities WHERE user_id = ? AND issuer = ? AND subject = ?`, userID, issuer, subject)
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	return n > 0, nil
}

// MergeSSOAccount folds an account that only signs in through single sign-on
// (no password) into another account, after the person proved they control
// both: its sign-ins, workspace memberships (keeping the stronger role),
// connected apps and administrator flag move over, and it is deleted.
func MergeSSOAccount(fromID, intoID int64) error {
	if fromID == intoID {
		return nil
	}
	tx, err := DB.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var hash string
	var isAdmin bool
	if err := tx.QueryRow(`SELECT password_hash, is_admin FROM users WHERE id = ?`, fromID).Scan(&hash, &isAdmin); err != nil {
		return err
	}
	if hash != "" {
		return errors.New("only accounts without a password can be merged")
	}
	rows, err := tx.Query(`SELECT workspace_id, role FROM workspace_members WHERE user_id = ?`, fromID)
	if err != nil {
		return err
	}
	type membership struct {
		workspace int64
		role      string
	}
	var memberships []membership
	for rows.Next() {
		var m membership
		if err := rows.Scan(&m.workspace, &m.role); err != nil {
			rows.Close()
			return err
		}
		memberships = append(memberships, m)
	}
	rows.Close()
	for _, m := range memberships {
		var current string
		err := tx.QueryRow(`SELECT role FROM workspace_members WHERE workspace_id = ? AND user_id = ?`, m.workspace, intoID).Scan(&current)
		switch {
		case err == sql.ErrNoRows:
			if _, err := tx.Exec(`INSERT INTO workspace_members (workspace_id, user_id, role) VALUES (?, ?, ?)`, m.workspace, intoID, m.role); err != nil {
				return err
			}
		case err != nil:
			return err
		case m.role == RoleOwner && current != RoleOwner:
			if _, err := tx.Exec(`UPDATE workspace_members SET role = ? WHERE workspace_id = ? AND user_id = ?`, RoleOwner, m.workspace, intoID); err != nil {
				return err
			}
		}
	}
	for _, stmt := range []string{
		`UPDATE oidc_identities SET user_id = ? WHERE user_id = ?`,
		`UPDATE oauth_grants SET user_id = ? WHERE user_id = ?`,
	} {
		if _, err := tx.Exec(stmt, intoID, fromID); err != nil {
			return err
		}
	}
	if isAdmin {
		if _, err := tx.Exec(`UPDATE users SET is_admin = TRUE WHERE id = ?`, intoID); err != nil {
			return err
		}
	}
	if _, err := tx.Exec(`DELETE FROM sessions WHERE user_id = ?`, fromID); err != nil {
		return err
	}
	if _, err := tx.Exec(`DELETE FROM users WHERE id = ?`, fromID); err != nil {
		return err
	}
	return tx.Commit()
}

// PendingLink is an identity waiting to be linked to an account.
type PendingLink struct {
	Issuer, Subject, Email, Username string
}

// SavePendingLink remembers an identity for ten minutes under token.
func SavePendingLink(token string, p PendingLink) error {
	DB.Exec(`DELETE FROM oidc_pending_links WHERE expires_at < strftime('%s', 'now')`)
	_, err := DB.Exec(`INSERT INTO oidc_pending_links (hash, issuer, subject, email, username, expires_at) VALUES (?, ?, ?, ?, ?, strftime('%s', 'now') + 600)`,
		HashSecret(token), p.Issuer, p.Subject, p.Email, p.Username)
	return err
}

// GetPendingLink returns a pending identity that has not expired.
func GetPendingLink(token string) (*PendingLink, error) {
	var p PendingLink
	err := DB.QueryRow(`SELECT issuer, subject, email, username FROM oidc_pending_links WHERE hash = ? AND expires_at >= strftime('%s', 'now')`, HashSecret(token)).
		Scan(&p.Issuer, &p.Subject, &p.Email, &p.Username)
	if err != nil {
		return nil, err
	}
	return &p, nil
}

// DeletePendingLink forgets a pending identity.
func DeletePendingLink(token string) {
	DB.Exec(`DELETE FROM oidc_pending_links WHERE hash = ?`, HashSecret(token))
}
