package handlers

import (
	"log"
	"shopping-list/db"
	"strconv"

	"github.com/gofiber/fiber/v2"
)

// ConnectedApp is one approval as the Connected apps page shows it.
type ConnectedApp struct {
	ID          int64
	Name        string
	Workspace   string
	ApprovedAt  string
	LastUsedAt  string
	LastUsedRaw int64
}

// connectedAppsOwner is whose approvals the visitor manages: their own with
// accounts, the shared workspace's without.
func connectedAppsOwner(c *fiber.Ctx) int64 {
	if user := CurrentUser(c); user != nil && MultiUser() {
		return user.ID
	}
	return 0
}

// GetConnectedAppsPage lists the applications allowed to use the lists
// through MCP, with the address to paste into a new one.
func GetConnectedAppsPage(c *fiber.Ctx) error {
	if !MCPEnabled() {
		return c.Redirect("/")
	}
	grants, err := db.OAuthGrantsFor(connectedAppsOwner(c))
	if err != nil {
		return sendError(c, 500, "error.fetch_failed")
	}
	names := map[int64]string{}
	if MultiUser() {
		if user := CurrentUser(c); user != nil {
			workspaces, _ := db.WorkspacesForUser(user.ID)
			for _, w := range workspaces {
				names[w.ID] = w.Icon + " " + w.Name
			}
		}
	}
	apps := make([]ConnectedApp, 0, len(grants))
	for _, g := range grants {
		app := ConnectedApp{ID: g.ID, Name: g.ClientName, Workspace: names[g.WorkspaceID], ApprovedAt: formatDate(g.CreatedAt), LastUsedRaw: g.LastUsedAt}
		if g.LastUsedAt > 0 {
			app.LastUsedAt = formatDate(g.LastUsedAt)
		}
		apps = append(apps, app)
	}
	return c.Render("connected_apps", withPageI18n(c, fiber.Map{
		"Apps":         apps,
		"MCPURL":       mcpResourceURL(c),
		"OAuthEnabled": MCPOAuthEnabled(),
		"MultiUser":    MultiUser(),
		"Notice":       knownCode(map[string]bool{"revoked": true}, c.Query("notice")),
	}))
}

// RevokeConnectedApp ends one approval of the visitor's.
func RevokeConnectedApp(c *fiber.Ctx) error {
	if crossOriginRequest(c) {
		return sendError(c, fiber.StatusForbidden, "error.forbidden")
	}
	id, err := strconv.ParseInt(c.Params("id"), 10, 64)
	if err != nil {
		return notFound(c)
	}
	grant, err := db.GetOAuthGrant(id)
	if err != nil || grant.UserID != connectedAppsOwner(c) {
		return c.Redirect("/connected-apps")
	}
	if err := db.DeleteOAuthGrant(id); err != nil {
		return sendError(c, 500, "error.delete_failed")
	}
	log.Printf("[OAUTH] approval %d for client %q revoked from Connected apps", id, grant.ClientName)
	return c.Redirect("/connected-apps?notice=revoked")
}
