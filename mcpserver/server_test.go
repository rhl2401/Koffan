package mcpserver

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"shopping-list/db"
	"shopping-list/handlers"
	"shopping-list/i18n"

	"github.com/gofiber/fiber/v2"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

type bearer struct {
	token string
	base  http.RoundTripper
}

func (b bearer) RoundTrip(r *http.Request) (*http.Response, error) {
	r = r.Clone(r.Context())
	r.Header.Set("Authorization", "Bearer "+b.token)
	return b.base.RoundTrip(r)
}

// startServer runs Koffan's MCP route on a local port.
func startServer(t *testing.T) string {
	t.Helper()
	app := fiber.New()
	app.All(handlers.MCPPath, Handler("test"))
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go app.Listener(ln)
	t.Cleanup(func() { app.Shutdown() })
	return "http://" + ln.Addr().String()
}

func setup(t *testing.T, multiUser bool) string {
	t.Helper()
	if err := i18n.Init(); err != nil {
		t.Fatal(err)
	}
	t.Setenv("MULTI_USER", map[bool]string{true: "true", false: "false"}[multiUser])
	t.Setenv("DISABLE_AUTH", "")
	t.Setenv(handlers.EnvMCPEnabled, "true")
	t.Setenv(handlers.EnvMCPOAuthEnabled, "")
	t.Setenv(handlers.EnvMCPAllowAPIToken, "true")
	t.Setenv(handlers.EnvPublicURL, "")
	t.Setenv("API_TOKEN", "test-api-token")
	t.Setenv("DB_PATH", filepath.Join(t.TempDir(), "mcp.db"))
	db.Init()
	t.Cleanup(db.Close)
	return startServer(t)
}

func connect(t *testing.T, base, token string) *mcp.ClientSession {
	t.Helper()
	client := mcp.NewClient(&mcp.Implementation{Name: "koffan-test", Version: "1"}, nil)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	session, err := client.Connect(ctx, &mcp.StreamableClientTransport{
		Endpoint:   base + handlers.MCPPath,
		HTTPClient: &http.Client{Transport: bearer{token: token, base: http.DefaultTransport}},
	}, nil)
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	t.Cleanup(func() { session.Close() })
	return session
}

// call runs a tool and decodes its structured result into out. It fails the
// test on tool errors unless wantError is set, and returns the error text.
func call(t *testing.T, s *mcp.ClientSession, name string, args map[string]any, out any) string {
	t.Helper()
	res, err := s.CallTool(context.Background(), &mcp.CallToolParams{Name: name, Arguments: args})
	if err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	if res.IsError {
		var text []string
		for _, c := range res.Content {
			if tc, ok := c.(*mcp.TextContent); ok {
				text = append(text, tc.Text)
			}
		}
		return strings.Join(text, " ")
	}
	if out != nil {
		b, _ := json.Marshal(res.StructuredContent)
		if err := json.Unmarshal(b, out); err != nil {
			t.Fatalf("%s: decode %s: %v", name, b, err)
		}
	}
	return ""
}

func mustCall(t *testing.T, s *mcp.ClientSession, name string, args map[string]any, out any) {
	t.Helper()
	if msg := call(t, s, name, args, out); msg != "" {
		t.Fatalf("%s failed: %s", name, msg)
	}
}

func TestUnauthenticatedRequestsGetAChallenge(t *testing.T) {
	base := setup(t, false)
	for _, token := range []string{"", "wrong-token", "kfa_not-a-real-token"} {
		req, _ := http.NewRequest("POST", base+handlers.MCPPath, strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Accept", "application/json, text/event-stream")
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		challenge := resp.Header.Get("WWW-Authenticate")
		if resp.StatusCode != http.StatusUnauthorized || !strings.Contains(challenge, `resource_metadata="http://`) ||
			!strings.Contains(challenge, "/.well-known/oauth-protected-resource/mcp") {
			t.Fatalf("token %q: %d %q", token, resp.StatusCode, challenge)
		}
	}
}

func TestToolsAreListedWithHints(t *testing.T) {
	base := setup(t, false)
	s := connect(t, base, "test-api-token")
	res, err := s.ListTools(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]bool{"list_lists": true, "get_list": true, "create_list": true, "update_list": true, "delete_list": true, "reorder_lists": true,
		"create_section": true, "update_section": true, "delete_section": true, "reorder_sections": true, "add_items": true, "update_item": true,
		"check_items": true, "uncheck_items": true, "delete_items": true, "clear_bought": true, "move_items": true, "reorder_items": true}
	for _, tool := range res.Tools {
		if !want[tool.Name] {
			t.Errorf("unexpected tool %q", tool.Name)
		}
		delete(want, tool.Name)
		if tool.Annotations == nil || tool.Description == "" || tool.InputSchema == nil {
			t.Errorf("%s lacks annotations, description or schema", tool.Name)
		}
		if strings.HasPrefix(tool.Name, "delete_") && (tool.Annotations.DestructiveHint == nil || !*tool.Annotations.DestructiveHint) {
			t.Errorf("%s is not marked destructive", tool.Name)
		}
		if (tool.Name == "list_lists" || tool.Name == "get_list") && !tool.Annotations.ReadOnlyHint {
			t.Errorf("%s is not marked read-only", tool.Name)
		}
	}
	if len(want) != 0 {
		t.Errorf("missing tools: %v", want)
	}
}

func TestToolsWorkOnAList(t *testing.T) {
	base := setup(t, false)
	s := connect(t, base, "test-api-token")

	var created listOut
	mustCall(t, s, "create_list", map[string]any{"name": "Weekly", "icon": "Birthday", "sections": []any{
		map[string]any{"name": "Produce", "items": []any{map[string]any{"name": "Bananas", "quantity": 6}, map[string]any{"name": "Spinach", "note": "baby"}}},
		map[string]any{"name": "Dairy", "items": []any{map[string]any{"name": "Milk", "quantity": 2}}},
	}}, &created)
	if created.List.Name != "Weekly" || created.List.Icon != "🎂" || len(created.Sections) != 2 || len(created.Sections[0].Items) != 2 || created.List.Items != 3 {
		t.Fatalf("create_list: %+v", created)
	}
	if msg := call(t, s, "create_list", map[string]any{"name": "Weekly"}, nil); !strings.Contains(msg, "already exists") {
		t.Fatalf("duplicate list name: %q", msg)
	}
	listID := created.List.ID
	produce, dairy := created.Sections[0], created.Sections[1]
	bananas, spinach, milk := produce.Items[0], produce.Items[1], dairy.Items[0]

	var lists listListsOut
	mustCall(t, s, "list_lists", nil, &lists)
	if len(lists.Lists) != 1 || lists.Lists[0].ID != listID {
		t.Fatalf("list_lists: %+v", lists)
	}

	// Mark milk bought, then add items: new, open duplicate, bought duplicate,
	// new section, and the default first section.
	mustCall(t, s, "check_items", map[string]any{"item_ids": []int64{milk.ID}}, nil)
	var added addItemsOut
	mustCall(t, s, "add_items", map[string]any{"list_name": "WEEKLY", "items": []any{
		map[string]any{"name": "bananas"},
		map[string]any{"name": "Milk", "quantity": 3},
		map[string]any{"name": "Bread", "section": "Bakery", "note": "rye"},
		map[string]any{"name": "Apples"},
		map[string]any{"name": "Croissants", "section": "bakery"},
	}}, &added)
	statuses := []string{}
	for _, r := range added.Results {
		statuses = append(statuses, r.Name+":"+r.Status+":"+r.Section)
	}
	got := strings.Join(statuses, ",")
	want := "bananas:already_on_list:Produce,Milk:unchecked:Dairy,Bread:added:Bakery,Apples:added:Produce,Croissants:added:Bakery"
	if got != want || len(added.CreatedSections) != 1 || added.CreatedSections[0] != "Bakery" {
		t.Fatalf("add_items:\n got %s %v\nwant %s", got, added.CreatedSections, want)
	}
	if added.Results[1].Item.Bought || added.Results[1].Item.Quantity != 3 {
		t.Fatalf("milk was not put back with the new quantity: %+v", added.Results[1].Item)
	}

	// update_item changes only what is given.
	var item itemOut
	mustCall(t, s, "update_item", map[string]any{"item_id": spinach.ID, "quantity": 2, "uncertain": true}, &item)
	if item.Name != "Spinach" || item.Note != "baby" || item.Quantity != 2 || !item.Uncertain {
		t.Fatalf("update_item: %+v", item)
	}
	item = itemOut{}
	mustCall(t, s, "update_item", map[string]any{"item_id": spinach.ID, "note": ""}, &item)
	if item.Note != "" || item.Quantity != 2 {
		t.Fatalf("clearing the note: %+v", item)
	}

	// check / uncheck are idempotent.
	var items itemsOut
	mustCall(t, s, "check_items", map[string]any{"item_ids": []int64{bananas.ID, bananas.ID}}, &items)
	mustCall(t, s, "check_items", map[string]any{"item_ids": []int64{bananas.ID}}, &items)
	if len(items.Items) != 1 || !items.Items[0].Bought {
		t.Fatalf("check_items: %+v", items)
	}
	mustCall(t, s, "uncheck_items", map[string]any{"item_ids": []int64{bananas.ID}}, &items)
	if items.Items[0].Bought {
		t.Fatal("uncheck_items left it bought")
	}

	// Reorder items in a manual section; alphabetical sections refuse.
	var section sectionOut
	apples := added.Results[3].Item
	mustCall(t, s, "reorder_items", map[string]any{"section_id": produce.ID, "item_ids": []int64{apples.ID, spinach.ID}}, &section)
	order := []string{}
	for _, i := range section.Items {
		order = append(order, i.Name)
	}
	if strings.Join(order, ",") != "Apples,Spinach,Bananas" {
		t.Fatalf("reorder_items: %v", order)
	}
	if msg := call(t, s, "reorder_items", map[string]any{"section_id": produce.ID, "item_ids": []int64{milk.ID}}, nil); !strings.Contains(msg, "not in section") {
		t.Fatalf("reordering a foreign item: %q", msg)
	}
	var sec sectionSummary
	mustCall(t, s, "update_section", map[string]any{"section_id": produce.ID, "sort_mode": "alphabetical", "name": "Fruit & veg"}, &sec)
	if sec.Name != "Fruit & veg" || sec.SortMode != "alphabetical" {
		t.Fatalf("update_section: %+v", sec)
	}
	if msg := call(t, s, "reorder_items", map[string]any{"section_id": produce.ID, "item_ids": []int64{apples.ID}}, nil); !strings.Contains(msg, "sort_mode manual") {
		t.Fatalf("reorder in an alphabetical section: %q", msg)
	}
	if msg := call(t, s, "update_section", map[string]any{"section_id": produce.ID, "sort_mode": "random"}, nil); msg == "" {
		t.Fatal("invalid sort mode accepted")
	}

	// Move items between sections, refusing name clashes.
	bakeryID := added.Results[2].Item.SectionID
	mustCall(t, s, "move_items", map[string]any{"item_ids": []int64{apples.ID}, "section_id": bakeryID}, &items)
	if items.Items[0].SectionID != bakeryID {
		t.Fatalf("move_items: %+v", items)
	}
	mustCall(t, s, "add_items", map[string]any{"list_id": listID, "items": []any{map[string]any{"name": "Rolls", "section": "Dairy"}}}, &added)
	mustCall(t, s, "create_section", map[string]any{"list_id": listID, "name": "Freezer"}, &sec)
	if msg := call(t, s, "create_section", map[string]any{"list_id": listID, "name": "freezer"}, nil); !strings.Contains(msg, "already has") {
		t.Fatalf("duplicate section: %q", msg)
	}

	// Reorder sections: Freezer first.
	var full listOut
	mustCall(t, s, "reorder_sections", map[string]any{"list_id": listID, "section_ids": []int64{sec.ID, dairy.ID}}, &full)
	names := []string{}
	for _, sct := range full.Sections {
		names = append(names, sct.Name)
	}
	if strings.Join(names, ",") != "Freezer,Dairy,Fruit & veg,Bakery" {
		t.Fatalf("reorder_sections: %v", names)
	}

	// get_list can leave bought items out.
	mustCall(t, s, "check_items", map[string]any{"item_ids": []int64{bananas.ID}}, nil)
	mustCall(t, s, "get_list", map[string]any{"list_id": listID, "include_bought": false}, &full)
	for _, sct := range full.Sections {
		for _, i := range sct.Items {
			if i.Bought {
				t.Fatalf("bought item %q listed", i.Name)
			}
		}
	}
	var cleared deletedItemsOut
	mustCall(t, s, "clear_bought", map[string]any{"list_id": listID}, &cleared)
	if strings.Join(cleared.Deleted, ",") != "Bananas" {
		t.Fatalf("clear_bought: %v", cleared.Deleted)
	}
	mustCall(t, s, "delete_items", map[string]any{"item_ids": []int64{spinach.ID}}, &cleared)
	if msg := call(t, s, "delete_items", map[string]any{"item_ids": []int64{spinach.ID}}, nil); !strings.Contains(msg, "not found") {
		t.Fatalf("deleting twice: %q", msg)
	}
	var deleted deletedOut
	mustCall(t, s, "delete_section", map[string]any{"section_id": bakeryID}, &deleted)
	if deleted.Deleted != "Bakery" || deleted.Items != 3 {
		t.Fatalf("delete_section: %+v", deleted)
	}

	// A second list, reorder lists, rename, delete.
	var second listOut
	mustCall(t, s, "create_list", map[string]any{"name": "Party"}, &second)
	mustCall(t, s, "reorder_lists", map[string]any{"list_ids": []int64{second.List.ID}}, &lists)
	if lists.Lists[0].Name != "Party" || lists.Lists[1].Name != "Weekly" {
		t.Fatalf("reorder_lists: %+v", lists)
	}
	var summary listSummary
	mustCall(t, s, "update_list", map[string]any{"list_id": second.List.ID, "name": "Birthday", "icon": "gift"}, &summary)
	if summary.Name != "Birthday" || summary.Icon != "🎁" {
		t.Fatalf("update_list: %+v", summary)
	}
	if msg := call(t, s, "update_list", map[string]any{"list_id": second.List.ID, "name": "Weekly"}, nil); !strings.Contains(msg, "already exists") {
		t.Fatalf("rename onto another list: %q", msg)
	}
	mustCall(t, s, "delete_list", map[string]any{"list_id": listID}, &deleted)
	if deleted.Deleted != "Weekly" {
		t.Fatalf("delete_list: %+v", deleted)
	}
	// An empty list gets a default section on the first add.
	mustCall(t, s, "add_items", map[string]any{"list_id": second.List.ID, "items": []any{map[string]any{"name": "Cake"}}}, &added)
	if added.Results[0].Section != i18n.T(i18n.GetDefaultLang(), "sections.default") || len(added.CreatedSections) != 1 {
		t.Fatalf("default section: %+v", added)
	}
	// Validation.
	for name, args := range map[string]map[string]any{
		"empty name":   {"list_id": second.List.ID, "items": []any{map[string]any{"name": "  "}}},
		"long name":    {"list_id": second.List.ID, "items": []any{map[string]any{"name": strings.Repeat("x", 201)}}},
		"bad quantity": {"list_id": second.List.ID, "items": []any{map[string]any{"name": "x", "quantity": -1}}},
		"no list":      {"items": []any{map[string]any{"name": "x"}}},
		"unknown list": {"list_name": "Nope", "items": []any{map[string]any{"name": "x"}}},
		"no items":     {"list_id": second.List.ID, "items": []any{}},
	} {
		if msg := call(t, s, "add_items", args, nil); msg == "" {
			t.Errorf("%s accepted", name)
		}
	}
}

func TestToolsStayInsideTheWorkspace(t *testing.T) {
	base := setup(t, true)
	alice, _ := db.CreateUser("alice", "Alice", "correct horse battery", false)
	bob, _ := db.CreateUser("bob", "Bob", "correct horse battery", false)
	wa, _ := db.CreateWorkspace("Alice home", "", alice.ID)
	wb, _ := db.CreateWorkspace("Bob home", "", bob.ID)
	listB, _ := db.CreateList(wb.ID, "Bob list", "")
	sectionB, _ := db.CreateSectionForList(listB.ID, "Bob section")
	itemB, _ := db.CreateItem(sectionB.ID, "Bob milk", "", 0)
	listA, _ := db.CreateList(wa.ID, "Alice list", "")
	sectionA, _ := db.CreateSectionForList(listA.ID, "Alice section")

	// An OAuth approval for Alice in her workspace.
	if err := db.SaveOAuthClient(&db.OAuthClient{ID: "client-1", Name: "Claude", RedirectURIs: []string{"https://claude.ai/cb"}}); err != nil {
		t.Fatal(err)
	}
	grant, _ := db.CreateOAuthGrant("client-1", alice.ID, wa.ID, handlers.MCPScope)
	token := "kfa_alice-token-for-tests"
	db.SaveOAuthToken(token, db.OAuthToken{GrantID: grant, Kind: db.TokenAccess, ExpiresAt: time.Now().Add(time.Hour).Unix()})
	s := connect(t, base, token)

	var lists listListsOut
	mustCall(t, s, "list_lists", nil, &lists)
	if len(lists.Lists) != 1 || lists.Lists[0].Name != "Alice list" {
		t.Fatalf("Alice sees: %+v", lists)
	}
	for name, args := range map[string]map[string]any{
		"get_list":       {"list_id": listB.ID},
		"delete_list":    {"list_id": listB.ID},
		"check_items":    {"item_ids": []int64{itemB.ID}},
		"delete_items":   {"item_ids": []int64{itemB.ID}},
		"update_item":    {"item_id": itemB.ID, "name": "stolen"},
		"move_items":     {"item_ids": []int64{itemB.ID}, "section_id": sectionA.ID},
		"delete_section": {"section_id": sectionB.ID},
		"create_section": {"list_id": listB.ID, "name": "x"},
		"add_items":      {"list_name": "Bob list", "items": []any{map[string]any{"name": "x"}}},
		"reorder_lists":  {"list_ids": []int64{listB.ID}},
	} {
		if msg := call(t, s, name, args, nil); msg == "" {
			t.Errorf("%s reached Bob's workspace", name)
		}
	}
	// Moving Alice's item into Bob's section is refused too.
	itemA, _ := db.CreateItem(sectionA.ID, "Alice bread", "", 0)
	if msg := call(t, s, "move_items", map[string]any{"item_ids": []int64{itemA.ID}, "section_id": sectionB.ID}, nil); msg == "" {
		t.Error("moved into Bob's section")
	}
	if item, _ := db.GetItemByID(itemB.ID); item.Name != "Bob milk" || item.Completed {
		t.Fatalf("Bob's item changed: %+v", item)
	}

	// Once the approval is revoked the same connection stops working.
	db.DeleteOAuthGrant(grant)
	if _, err := s.CallTool(context.Background(), &mcp.CallToolParams{Name: "list_lists"}); err == nil {
		t.Fatal("revoked token still answered")
	}
}
