package mcpserver

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"shopping-list/api"
	"shopping-list/db"
	"shopping-list/handlers"
	"shopping-list/i18n"
	"shopping-list/webhook"
	"strings"
	"unicode/utf8"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// ==================== shapes ====================

type itemOut struct {
	ID        int64  `json:"id"`
	Name      string `json:"name"`
	Note      string `json:"note,omitempty"`
	Quantity  int    `json:"quantity,omitempty"`
	Bought    bool   `json:"bought"`
	Uncertain bool   `json:"uncertain,omitempty"`
	SectionID int64  `json:"section_id"`
}

type sectionOut struct {
	ID       int64     `json:"id"`
	Name     string    `json:"name"`
	SortMode string    `json:"sort_mode"`
	Items    []itemOut `json:"items"`
}

type listSummary struct {
	ID     int64  `json:"id"`
	Name   string `json:"name"`
	Icon   string `json:"icon"`
	Items  int    `json:"items"`
	Bought int    `json:"bought"`
}

func toItem(i db.Item) itemOut {
	return itemOut{ID: i.ID, Name: i.Name, Note: i.Description, Quantity: i.Quantity, Bought: i.Completed, Uncertain: i.Uncertain, SectionID: i.SectionID}
}

func toSummary(l db.List) listSummary {
	return listSummary{ID: l.ID, Name: l.Name, Icon: l.Icon, Items: l.Stats.TotalItems, Bought: l.Stats.CompletedItems}
}

// ==================== scope checks ====================

var errNotFound = errors.New("not found")

func ownedList(p *handlers.MCPPrincipal, id int64) (*db.List, error) {
	if id <= 0 || db.WorkspaceOfList(id) != p.WorkspaceID {
		return nil, fmt.Errorf("list %d %w", id, errNotFound)
	}
	return db.GetListByID(id)
}

func ownedSection(p *handlers.MCPPrincipal, id int64) (*db.Section, error) {
	if id <= 0 || db.WorkspaceOfSection(id) != p.WorkspaceID {
		return nil, fmt.Errorf("section %d %w", id, errNotFound)
	}
	return db.GetSectionByID(id)
}

func ownedItem(p *handlers.MCPPrincipal, id int64) (*db.Item, error) {
	if id <= 0 || db.WorkspaceOfItem(id) != p.WorkspaceID {
		return nil, fmt.Errorf("item %d %w", id, errNotFound)
	}
	return db.GetItemByID(id)
}

// ListRef names a list by id or by name.
type ListRef struct {
	ListID   int64  `json:"list_id,omitempty" jsonschema:"the list's id (from list_lists); give this or list_name"`
	ListName string `json:"list_name,omitempty" jsonschema:"the list's name, matched without regard to case; give this or list_id"`
}

func resolveList(p *handlers.MCPPrincipal, ref ListRef) (*db.List, error) {
	if ref.ListID != 0 {
		return ownedList(p, ref.ListID)
	}
	name := clean(ref.ListName)
	if name == "" {
		return nil, errors.New("give list_id or list_name")
	}
	lists, err := db.GetAllLists(p.WorkspaceID)
	if err != nil {
		return nil, err
	}
	for i := range lists {
		if strings.EqualFold(lists[i].Name, name) {
			return &lists[i], nil
		}
	}
	return nil, fmt.Errorf("no list named %q; call list_lists to see the lists", name)
}

// ==================== validation ====================

func checkName(what, name string, max int) error {
	switch {
	case name == "":
		return fmt.Errorf("%s name is required", what)
	case len(name) > max:
		return fmt.Errorf("%s name is longer than %d characters", what, max)
	case name == "[HISTORY]":
		return fmt.Errorf("%q is reserved", name)
	}
	return nil
}

func checkNote(note string) error {
	if len(note) > api.MaxDescriptionLength {
		return fmt.Errorf("note is longer than %d characters", api.MaxDescriptionLength)
	}
	return nil
}

func checkQuantity(q int) error {
	if q < 0 || q > 9999 {
		return errors.New("quantity must be between 0 and 9999 (0 means no quantity)")
	}
	return nil
}

func checkIDs(what string, ids []int64) error {
	if len(ids) == 0 {
		return fmt.Errorf("give at least one %s id", what)
	}
	if len(ids) > 500 {
		return fmt.Errorf("at most 500 %s ids at a time", what)
	}
	return nil
}

const iconHelp = "Icons are an emoji, or one of the aliases cart, home, gift, birthday, christmas, food, salad, medicine, pet, cleaning, package, travel, fitness, books, tools, work."

func normalizeIcon(icon string) string {
	icon = strings.TrimSpace(icon)
	if icon == "" || utf8.RuneCountInString(icon) == 0 {
		return ""
	}
	if lower := strings.ToLower(icon); api.NormalizeIcon(lower) != api.DefaultIcon || lower == "cart" || lower == "shopping" {
		return api.NormalizeIcon(lower)
	}
	return api.NormalizeIcon(icon)
}

// ==================== annotations ====================

func boolPtr(b bool) *bool { return &b }

var (
	readOnly    = &mcp.ToolAnnotations{ReadOnlyHint: true, OpenWorldHint: boolPtr(false)}
	additive    = &mcp.ToolAnnotations{DestructiveHint: boolPtr(false), OpenWorldHint: boolPtr(false)}
	idempotent  = &mcp.ToolAnnotations{DestructiveHint: boolPtr(false), IdempotentHint: true, OpenWorldHint: boolPtr(false)}
	destructive = &mcp.ToolAnnotations{DestructiveHint: boolPtr(true), IdempotentHint: true, OpenWorldHint: boolPtr(false)}
)

// ==================== tools ====================

func registerTools(s *mcp.Server) {
	mcp.AddTool(s, &mcp.Tool{Name: "list_lists", Title: "List shopping lists", Annotations: readOnly,
		Description: "List every shopping list with its id, icon and how many items it has and how many are bought."}, listLists)
	mcp.AddTool(s, &mcp.Tool{Name: "get_list", Title: "Show a list", Annotations: readOnly,
		Description: "Show one list with its sections and items (ids, names, notes, quantities, bought and uncertain flags), in the order the app shows them."}, getList)
	mcp.AddTool(s, &mcp.Tool{Name: "create_list", Title: "Create a list", Annotations: additive,
		Description: "Create a new shopping list, optionally with sections and items in one go."}, createList)
	mcp.AddTool(s, &mcp.Tool{Name: "update_list", Title: "Rename a list", Annotations: idempotent,
		Description: "Change a list's name or icon. " + iconHelp}, updateList)
	mcp.AddTool(s, &mcp.Tool{Name: "delete_list", Title: "Delete a list", Annotations: destructive,
		Description: "Delete a list with all its sections and items. This cannot be undone: confirm with the user first."}, deleteList)
	mcp.AddTool(s, &mcp.Tool{Name: "reorder_lists", Title: "Reorder lists", Annotations: idempotent,
		Description: "Put lists in a new order. Give list ids in the wanted order; lists not mentioned keep their order after them."}, reorderLists)

	mcp.AddTool(s, &mcp.Tool{Name: "create_section", Title: "Add a section", Annotations: additive,
		Description: "Add a section (e.g. Produce, Dairy) at the end of a list."}, createSection)
	mcp.AddTool(s, &mcp.Tool{Name: "update_section", Title: "Change a section", Annotations: idempotent,
		Description: "Rename a section, or change how its items are sorted: manual (your own order), alphabetical, or alphabetical_desc."}, updateSection)
	mcp.AddTool(s, &mcp.Tool{Name: "delete_section", Title: "Delete a section", Annotations: destructive,
		Description: "Delete a section together with all its items. This cannot be undone: confirm with the user first."}, deleteSection)
	mcp.AddTool(s, &mcp.Tool{Name: "reorder_sections", Title: "Reorder sections", Annotations: idempotent,
		Description: "Put a list's sections in a new order. Give section ids in the wanted order; sections not mentioned keep their order after them."}, reorderSections)

	mcp.AddTool(s, &mcp.Tool{Name: "add_items", Title: "Add items", Annotations: additive,
		Description: "Add items to a list. Each item goes to the section you name (found by name, created if missing) or, without one, to the list's first section. " +
			"An item already on the list is not added twice: if it was bought it is put back on the list (status \"unchecked\"), otherwise it is left alone (status \"already_on_list\")."}, addItems)
	mcp.AddTool(s, &mcp.Tool{Name: "update_item", Title: "Change an item", Annotations: idempotent,
		Description: "Change an item's name, note, quantity or uncertain flag. Only the fields you give change; an empty note removes it, quantity 0 removes the quantity."}, updateItem)
	mcp.AddTool(s, &mcp.Tool{Name: "check_items", Title: "Mark items bought", Annotations: idempotent,
		Description: "Mark items as bought (check them off)."}, checkItems)
	mcp.AddTool(s, &mcp.Tool{Name: "uncheck_items", Title: "Put items back on the list", Annotations: idempotent,
		Description: "Mark bought items as not bought again."}, uncheckItems)
	mcp.AddTool(s, &mcp.Tool{Name: "delete_items", Title: "Delete items", Annotations: destructive,
		Description: "Delete items from their lists."}, deleteItems)
	mcp.AddTool(s, &mcp.Tool{Name: "clear_bought", Title: "Remove bought items", Annotations: destructive,
		Description: "Delete every bought item from a list, leaving the items still to buy."}, clearBought)
	mcp.AddTool(s, &mcp.Tool{Name: "move_items", Title: "Move items to a section", Annotations: idempotent,
		Description: "Move items to another section (of the same or another list). They are placed at the end of that section."}, moveItems)
	mcp.AddTool(s, &mcp.Tool{Name: "reorder_items", Title: "Reorder items", Annotations: idempotent,
		Description: "Put a section's items in a new order. Give item ids in the wanted order; items not mentioned keep their order after them. " +
			"Bought items are always shown last. Only works for sections sorted manually: change the sort mode with update_section first if needed."}, reorderItems)
}

// ---------- lists ----------

type listListsOut struct {
	Lists []listSummary `json:"lists"`
}

func listLists(_ context.Context, req *mcp.CallToolRequest, _ struct{}) (*mcp.CallToolResult, listListsOut, error) {
	p, err := principalFrom(req)
	if err != nil {
		return nil, listListsOut{}, err
	}
	lists, err := db.GetAllLists(p.WorkspaceID)
	if err != nil {
		return nil, listListsOut{}, err
	}
	out := listListsOut{Lists: []listSummary{}}
	for _, l := range lists {
		out.Lists = append(out.Lists, toSummary(l))
	}
	return nil, out, nil
}

type getListIn struct {
	ListRef
	IncludeBought *bool `json:"include_bought,omitempty" jsonschema:"include bought items (default true)"`
}

type listOut struct {
	List     listSummary  `json:"list"`
	Sections []sectionOut `json:"sections"`
}

func listWithSections(list *db.List, includeBought bool) (listOut, error) {
	sections, err := db.GetSectionsByList(list.ID)
	if err != nil {
		return listOut{}, err
	}
	stats := db.GetListStats(list.ID)
	list.Stats = stats
	out := listOut{List: toSummary(*list), Sections: []sectionOut{}}
	for _, s := range sections {
		so := sectionOut{ID: s.ID, Name: s.Name, SortMode: s.SortMode, Items: []itemOut{}}
		for _, i := range s.Items {
			if !includeBought && i.Completed {
				continue
			}
			so.Items = append(so.Items, toItem(i))
		}
		out.Sections = append(out.Sections, so)
	}
	return out, nil
}

func getList(_ context.Context, req *mcp.CallToolRequest, in getListIn) (*mcp.CallToolResult, listOut, error) {
	p, err := principalFrom(req)
	if err != nil {
		return nil, listOut{}, err
	}
	list, err := resolveList(p, in.ListRef)
	if err != nil {
		return nil, listOut{}, err
	}
	out, err := listWithSections(list, in.IncludeBought == nil || *in.IncludeBought)
	return nil, out, err
}

type newItem struct {
	Name     string `json:"name" jsonschema:"what to buy"`
	Quantity int    `json:"quantity,omitempty" jsonschema:"how many (0 or omitted: no quantity)"`
	Note     string `json:"note,omitempty" jsonschema:"a short note, e.g. brand or size"`
}

type newSection struct {
	Name  string    `json:"name" jsonschema:"section name, e.g. Produce"`
	Items []newItem `json:"items,omitempty"`
}

type createListIn struct {
	Name     string       `json:"name" jsonschema:"the new list's name; must be unique"`
	Icon     string       `json:"icon,omitempty" jsonschema:"an emoji, or an alias: cart, home, gift, birthday, christmas, food, salad, medicine, pet, cleaning, package, travel, fitness, books, tools, work"`
	Sections []newSection `json:"sections,omitempty" jsonschema:"sections to create, each with optional items"`
}

func createList(_ context.Context, req *mcp.CallToolRequest, in createListIn) (*mcp.CallToolResult, listOut, error) {
	p, err := principalFrom(req)
	if err != nil {
		return nil, listOut{}, err
	}
	name := clean(in.Name)
	if err := checkName("list", name, api.MaxListNameLength); err != nil {
		return nil, listOut{}, err
	}
	if len(in.Icon) > api.MaxIconLength*4 {
		return nil, listOut{}, errors.New("icon is too long")
	}
	if len(in.Sections) > 50 {
		return nil, listOut{}, errors.New("at most 50 sections at a time")
	}
	total := 0
	for i := range in.Sections {
		in.Sections[i].Name = clean(in.Sections[i].Name)
		if err := checkName("section", in.Sections[i].Name, api.MaxSectionNameLength); err != nil {
			return nil, listOut{}, err
		}
		for j := range in.Sections[i].Items {
			it := &in.Sections[i].Items[j]
			it.Name, it.Note = clean(it.Name), strings.TrimSpace(it.Note)
			if err := checkName("item", it.Name, api.MaxItemNameLength); err != nil {
				return nil, listOut{}, err
			}
			if err := checkNote(it.Note); err != nil {
				return nil, listOut{}, err
			}
			if err := checkQuantity(it.Quantity); err != nil {
				return nil, listOut{}, err
			}
			total++
		}
	}
	if total > 500 {
		return nil, listOut{}, errors.New("at most 500 items at a time")
	}
	exists, err := db.ListNameExists(p.WorkspaceID, name, 0)
	if err != nil {
		return nil, listOut{}, err
	}
	if exists {
		return nil, listOut{}, fmt.Errorf("a list named %q already exists", name)
	}
	icon := normalizeIcon(in.Icon)
	if icon == "" {
		icon = api.DefaultIcon
	}

	tx, err := db.DB.Begin()
	if err != nil {
		return nil, listOut{}, err
	}
	defer tx.Rollback()
	list, err := db.CreateListTx(tx, p.WorkspaceID, name, icon)
	if err != nil {
		return nil, listOut{}, err
	}
	var items []db.Item
	for si, s := range in.Sections {
		section, err := db.CreateSectionForListTx(tx, list.ID, s.Name, si)
		if err != nil {
			return nil, listOut{}, err
		}
		seen := map[string]bool{}
		for ii, it := range s.Items {
			key := strings.ToLower(it.Name)
			if seen[key] {
				continue
			}
			seen[key] = true
			item, err := db.CreateItemTx(tx, section.ID, it.Name, it.Note, it.Quantity, ii)
			if err != nil {
				return nil, listOut{}, err
			}
			items = append(items, *item)
			db.SaveItemHistoryTx(tx, p.WorkspaceID, it.Name, section.ID)
		}
	}
	if err := tx.Commit(); err != nil {
		return nil, listOut{}, err
	}
	created, err := db.GetListByID(list.ID)
	if err != nil {
		return nil, listOut{}, err
	}
	handlers.BroadcastToWorkspace(p.WorkspaceID, "list_created", created)
	handlers.NotifyItemWebhooks(webhook.EventItemCreated, items)
	out, err := listWithSections(created, true)
	return nil, out, err
}

type updateListIn struct {
	ListID int64   `json:"list_id" jsonschema:"the list to change"`
	Name   *string `json:"name,omitempty" jsonschema:"new name"`
	Icon   *string `json:"icon,omitempty" jsonschema:"new icon: an emoji, or an alias: cart, home, gift, birthday, christmas, food, salad, medicine, pet, cleaning, package, travel, fitness, books, tools, work"`
}

func updateList(_ context.Context, req *mcp.CallToolRequest, in updateListIn) (*mcp.CallToolResult, listSummary, error) {
	p, err := principalFrom(req)
	if err != nil {
		return nil, listSummary{}, err
	}
	list, err := ownedList(p, in.ListID)
	if err != nil {
		return nil, listSummary{}, err
	}
	name, icon := list.Name, list.Icon
	if in.Name != nil {
		name = clean(*in.Name)
		if err := checkName("list", name, api.MaxListNameLength); err != nil {
			return nil, listSummary{}, err
		}
		exists, err := db.ListNameExists(p.WorkspaceID, name, list.ID)
		if err != nil {
			return nil, listSummary{}, err
		}
		if exists {
			return nil, listSummary{}, fmt.Errorf("a list named %q already exists", name)
		}
	}
	if in.Icon != nil {
		if icon = normalizeIcon(strings.TrimSpace(*in.Icon)); icon == "" {
			icon = api.DefaultIcon
		}
	}
	updated, err := db.UpdateList(list.ID, name, icon)
	if err != nil {
		return nil, listSummary{}, err
	}
	updated.Stats = db.GetListStats(updated.ID)
	handlers.BroadcastToWorkspace(p.WorkspaceID, "list_updated", updated)
	return nil, toSummary(*updated), nil
}

type idIn struct {
	ListID int64 `json:"list_id" jsonschema:"the list's id"`
}

type deletedOut struct {
	Deleted string `json:"deleted"`
	Items   int    `json:"items_deleted"`
}

func deleteList(_ context.Context, req *mcp.CallToolRequest, in idIn) (*mcp.CallToolResult, deletedOut, error) {
	p, err := principalFrom(req)
	if err != nil {
		return nil, deletedOut{}, err
	}
	list, err := ownedList(p, in.ListID)
	if err != nil {
		return nil, deletedOut{}, err
	}
	prepared := handlers.PrepareListItemWebhooks(webhook.EventItemDeleted, list.ID)
	items := len(handlers.SnapshotListItems(list.ID))
	if err := db.DeleteList(list.ID); err != nil {
		return nil, deletedOut{}, err
	}
	handlers.BroadcastToWorkspace(p.WorkspaceID, "list_deleted", map[string]int64{"id": list.ID})
	handlers.NotifyPreparedItemWebhooks(webhook.EventItemDeleted, prepared)
	return nil, deletedOut{Deleted: list.Name, Items: items}, nil
}

type reorderListsIn struct {
	ListIDs []int64 `json:"list_ids" jsonschema:"list ids in the wanted order"`
}

func reorderLists(_ context.Context, req *mcp.CallToolRequest, in reorderListsIn) (*mcp.CallToolResult, listListsOut, error) {
	p, err := principalFrom(req)
	if err != nil {
		return nil, listListsOut{}, err
	}
	if err := checkIDs("list", in.ListIDs); err != nil {
		return nil, listListsOut{}, err
	}
	if err := db.SetListOrder(p.WorkspaceID, in.ListIDs); err != nil {
		if errors.Is(err, db.ErrNotInParent) {
			return nil, listListsOut{}, fmt.Errorf("unknown list id: %w", err)
		}
		return nil, listListsOut{}, err
	}
	handlers.BroadcastToWorkspace(p.WorkspaceID, "lists_reordered", nil)
	return listLists(context.Background(), req, struct{}{})
}

// ---------- sections ----------

type createSectionIn struct {
	ListRef
	Name string `json:"name" jsonschema:"the section's name, e.g. Bakery"`
}

type sectionSummary struct {
	ID       int64  `json:"id"`
	ListID   int64  `json:"list_id"`
	Name     string `json:"name"`
	SortMode string `json:"sort_mode"`
}

func toSectionSummary(s *db.Section) sectionSummary {
	return sectionSummary{ID: s.ID, ListID: s.ListID, Name: s.Name, SortMode: s.SortMode}
}

func findSection(listID int64, name string) (*db.Section, error) {
	sections, err := db.GetSectionsByList(listID)
	if err != nil {
		return nil, err
	}
	for i := range sections {
		if strings.EqualFold(sections[i].Name, name) {
			return &sections[i], nil
		}
	}
	return nil, nil
}

func createSection(_ context.Context, req *mcp.CallToolRequest, in createSectionIn) (*mcp.CallToolResult, sectionSummary, error) {
	p, err := principalFrom(req)
	if err != nil {
		return nil, sectionSummary{}, err
	}
	list, err := resolveList(p, in.ListRef)
	if err != nil {
		return nil, sectionSummary{}, err
	}
	name := clean(in.Name)
	if err := checkName("section", name, api.MaxSectionNameLength); err != nil {
		return nil, sectionSummary{}, err
	}
	if existing, err := findSection(list.ID, name); err != nil {
		return nil, sectionSummary{}, err
	} else if existing != nil {
		return nil, sectionSummary{}, fmt.Errorf("the list already has a section named %q (id %d)", existing.Name, existing.ID)
	}
	section, err := db.CreateSectionForList(list.ID, name)
	if err != nil {
		return nil, sectionSummary{}, err
	}
	handlers.BroadcastToWorkspace(p.WorkspaceID, "section_created", section)
	return nil, toSectionSummary(section), nil
}

type updateSectionIn struct {
	SectionID int64   `json:"section_id" jsonschema:"the section to change"`
	Name      *string `json:"name,omitempty" jsonschema:"new name"`
	SortMode  *string `json:"sort_mode,omitempty" jsonschema:"manual, alphabetical or alphabetical_desc"`
}

func updateSection(_ context.Context, req *mcp.CallToolRequest, in updateSectionIn) (*mcp.CallToolResult, sectionSummary, error) {
	p, err := principalFrom(req)
	if err != nil {
		return nil, sectionSummary{}, err
	}
	section, err := ownedSection(p, in.SectionID)
	if err != nil {
		return nil, sectionSummary{}, err
	}
	if in.SortMode != nil {
		mode := strings.TrimSpace(*in.SortMode)
		if mode != "manual" && mode != "alphabetical" && mode != "alphabetical_desc" {
			return nil, sectionSummary{}, errors.New("sort_mode must be manual, alphabetical or alphabetical_desc")
		}
	}
	if in.Name != nil {
		name := clean(*in.Name)
		if err := checkName("section", name, api.MaxSectionNameLength); err != nil {
			return nil, sectionSummary{}, err
		}
		if existing, err := findSection(section.ListID, name); err != nil {
			return nil, sectionSummary{}, err
		} else if existing != nil && existing.ID != section.ID {
			return nil, sectionSummary{}, fmt.Errorf("the list already has a section named %q", existing.Name)
		}
		if section, err = db.UpdateSection(section.ID, name); err != nil {
			return nil, sectionSummary{}, err
		}
		handlers.BroadcastToWorkspace(p.WorkspaceID, "section_updated", section)
	}
	if in.SortMode != nil && strings.TrimSpace(*in.SortMode) != section.SortMode {
		mode := strings.TrimSpace(*in.SortMode)
		if section, err = db.UpdateSectionSortMode(section.ID, mode); err != nil {
			return nil, sectionSummary{}, err
		}
		handlers.BroadcastToWorkspace(p.WorkspaceID, "section_sort_changed", map[string]interface{}{"section_id": section.ID, "sort_mode": mode})
	}
	return nil, toSectionSummary(section), nil
}

type sectionIDIn struct {
	SectionID int64 `json:"section_id" jsonschema:"the section's id"`
}

func deleteSection(_ context.Context, req *mcp.CallToolRequest, in sectionIDIn) (*mcp.CallToolResult, deletedOut, error) {
	p, err := principalFrom(req)
	if err != nil {
		return nil, deletedOut{}, err
	}
	section, err := ownedSection(p, in.SectionID)
	if err != nil {
		return nil, deletedOut{}, err
	}
	prepared := handlers.PrepareItemWebhooks(webhook.EventItemDeleted, section.Items)
	if err := db.DeleteSection(section.ID); err != nil {
		return nil, deletedOut{}, err
	}
	handlers.BroadcastToWorkspace(p.WorkspaceID, "section_deleted", map[string]int64{"id": section.ID})
	handlers.NotifyPreparedItemWebhooks(webhook.EventItemDeleted, prepared)
	return nil, deletedOut{Deleted: section.Name, Items: len(section.Items)}, nil
}

type reorderSectionsIn struct {
	ListID     int64   `json:"list_id" jsonschema:"the list whose sections to reorder"`
	SectionIDs []int64 `json:"section_ids" jsonschema:"section ids in the wanted order"`
}

func reorderSections(_ context.Context, req *mcp.CallToolRequest, in reorderSectionsIn) (*mcp.CallToolResult, listOut, error) {
	p, err := principalFrom(req)
	if err != nil {
		return nil, listOut{}, err
	}
	list, err := ownedList(p, in.ListID)
	if err != nil {
		return nil, listOut{}, err
	}
	if err := checkIDs("section", in.SectionIDs); err != nil {
		return nil, listOut{}, err
	}
	if err := db.SetSectionOrder(list.ID, in.SectionIDs); err != nil {
		if errors.Is(err, db.ErrNotInParent) {
			return nil, listOut{}, fmt.Errorf("that section is not in list %d: %w", list.ID, err)
		}
		return nil, listOut{}, err
	}
	handlers.BroadcastToWorkspace(p.WorkspaceID, "sections_reordered", nil)
	out, err := listWithSections(list, true)
	return nil, out, err
}

// ---------- items ----------

type addItem struct {
	Name     string `json:"name" jsonschema:"what to buy"`
	Section  string `json:"section,omitempty" jsonschema:"section name; created if the list has none by that name. Omit to use the list's first section"`
	Quantity int    `json:"quantity,omitempty" jsonschema:"how many (0 or omitted: no quantity)"`
	Note     string `json:"note,omitempty" jsonschema:"a short note, e.g. brand or size"`
}

type addItemsIn struct {
	ListRef
	Items []addItem `json:"items" jsonschema:"the items to add"`
}

type addResult struct {
	Name    string  `json:"name"`
	Status  string  `json:"status" jsonschema:"added, unchecked (was bought, now back on the list) or already_on_list"`
	Section string  `json:"section"`
	Item    itemOut `json:"item"`
}

type addItemsOut struct {
	Results         []addResult `json:"results"`
	CreatedSections []string    `json:"created_sections,omitempty"`
}

// findItemInList finds an item by name anywhere in a list.
func findItemInList(sections []db.Section, name string) (*db.Item, *db.Section) {
	for si := range sections {
		for ii := range sections[si].Items {
			if strings.EqualFold(sections[si].Items[ii].Name, name) {
				return &sections[si].Items[ii], &sections[si]
			}
		}
	}
	return nil, nil
}

func addItems(_ context.Context, req *mcp.CallToolRequest, in addItemsIn) (*mcp.CallToolResult, addItemsOut, error) {
	p, err := principalFrom(req)
	if err != nil {
		return nil, addItemsOut{}, err
	}
	list, err := resolveList(p, in.ListRef)
	if err != nil {
		return nil, addItemsOut{}, err
	}
	if len(in.Items) == 0 {
		return nil, addItemsOut{}, errors.New("give at least one item")
	}
	if len(in.Items) > 200 {
		return nil, addItemsOut{}, errors.New("at most 200 items at a time")
	}
	for i := range in.Items {
		it := &in.Items[i]
		it.Name, it.Section, it.Note = clean(it.Name), clean(it.Section), strings.TrimSpace(it.Note)
		if err := checkName("item", it.Name, api.MaxItemNameLength); err != nil {
			return nil, addItemsOut{}, err
		}
		if it.Section != "" {
			if err := checkName("section", it.Section, api.MaxSectionNameLength); err != nil {
				return nil, addItemsOut{}, err
			}
		}
		if err := checkNote(it.Note); err != nil {
			return nil, addItemsOut{}, err
		}
		if err := checkQuantity(it.Quantity); err != nil {
			return nil, addItemsOut{}, err
		}
	}

	out := addItemsOut{Results: []addResult{}}
	for _, it := range in.Items {
		// Reload each time: earlier items may have added sections or items.
		sections, err := db.GetSectionsByList(list.ID)
		if err != nil {
			return nil, out, err
		}
		if existing, section := findItemInList(sections, it.Name); existing != nil {
			if !existing.Completed {
				out.Results = append(out.Results, addResult{Name: it.Name, Status: "already_on_list", Section: section.Name, Item: toItem(*existing)})
				continue
			}
			note, quantity := existing.Description, existing.Quantity
			if it.Note != "" {
				note = it.Note
			}
			if it.Quantity != 0 {
				quantity = it.Quantity
			}
			item, err := db.ReactivateItem(existing.ID, note, quantity)
			if err != nil {
				return nil, out, err
			}
			db.SaveItemHistory(p.WorkspaceID, item.Name, item.SectionID)
			handlers.BroadcastToWorkspace(p.WorkspaceID, "item_toggled", item)
			handlers.NotifyItemWebhook(webhook.EventItemUpdated, item)
			out.Results = append(out.Results, addResult{Name: it.Name, Status: "unchecked", Section: section.Name, Item: toItem(*item)})
			continue
		}

		var target *db.Section
		switch {
		case it.Section != "":
			for i := range sections {
				if strings.EqualFold(sections[i].Name, it.Section) {
					target = &sections[i]
					break
				}
			}
		case len(sections) > 0:
			target = &sections[0]
		}
		if target == nil {
			name := it.Section
			if name == "" {
				name = i18n.T(i18n.GetDefaultLang(), "sections.default")
			}
			created, err := db.CreateSectionForList(list.ID, name)
			if err != nil {
				return nil, out, err
			}
			handlers.BroadcastToWorkspace(p.WorkspaceID, "section_created", created)
			out.CreatedSections = append(out.CreatedSections, created.Name)
			target = created
		}
		item, err := db.CreateItem(target.ID, it.Name, it.Note, it.Quantity)
		if err != nil {
			return nil, out, err
		}
		db.SaveItemHistory(p.WorkspaceID, item.Name, item.SectionID)
		handlers.BroadcastToWorkspace(p.WorkspaceID, "item_created", item)
		handlers.NotifyItemWebhook(webhook.EventItemCreated, item)
		out.Results = append(out.Results, addResult{Name: it.Name, Status: "added", Section: target.Name, Item: toItem(*item)})
	}
	return nil, out, nil
}

type updateItemIn struct {
	ItemID    int64   `json:"item_id" jsonschema:"the item to change"`
	Name      *string `json:"name,omitempty" jsonschema:"new name"`
	Note      *string `json:"note,omitempty" jsonschema:"new note; an empty string removes it"`
	Quantity  *int    `json:"quantity,omitempty" jsonschema:"new quantity; 0 removes it"`
	Uncertain *bool   `json:"uncertain,omitempty" jsonschema:"mark as uncertain (not sure it is needed or available)"`
}

func updateItem(_ context.Context, req *mcp.CallToolRequest, in updateItemIn) (*mcp.CallToolResult, itemOut, error) {
	p, err := principalFrom(req)
	if err != nil {
		return nil, itemOut{}, err
	}
	item, err := ownedItem(p, in.ItemID)
	if err != nil {
		return nil, itemOut{}, err
	}
	name, note, quantity := item.Name, item.Description, item.Quantity
	if in.Name != nil {
		name = clean(*in.Name)
		if err := checkName("item", name, api.MaxItemNameLength); err != nil {
			return nil, itemOut{}, err
		}
	}
	if in.Note != nil {
		note = strings.TrimSpace(*in.Note)
		if err := checkNote(note); err != nil {
			return nil, itemOut{}, err
		}
	}
	if in.Quantity != nil {
		quantity = *in.Quantity
		if err := checkQuantity(quantity); err != nil {
			return nil, itemOut{}, err
		}
	}
	if name != item.Name || note != item.Description || quantity != item.Quantity {
		if item, err = db.UpdateItem(item.ID, name, note, quantity); err != nil {
			return nil, itemOut{}, err
		}
		handlers.BroadcastToWorkspace(p.WorkspaceID, "item_updated", item)
		handlers.NotifyItemWebhook(webhook.EventItemUpdated, item)
	}
	if in.Uncertain != nil && *in.Uncertain != item.Uncertain {
		if item, err = db.ToggleItemUncertain(item.ID); err != nil {
			return nil, itemOut{}, err
		}
		handlers.BroadcastToWorkspace(p.WorkspaceID, "item_updated", item)
		handlers.NotifyItemWebhook(webhook.EventItemUpdated, item)
	}
	return nil, toItem(*item), nil
}

type itemIDsIn struct {
	ItemIDs []int64 `json:"item_ids" jsonschema:"the items' ids"`
}

type itemsOut struct {
	Items []itemOut `json:"items"`
}

// ownedItems checks every id before anything changes, so a mistake in one id
// does not leave half the request done.
func ownedItems(p *handlers.MCPPrincipal, ids []int64) ([]*db.Item, error) {
	if err := checkIDs("item", ids); err != nil {
		return nil, err
	}
	items := make([]*db.Item, 0, len(ids))
	seen := map[int64]bool{}
	for _, id := range ids {
		if seen[id] {
			continue
		}
		seen[id] = true
		item, err := ownedItem(p, id)
		if err != nil {
			return nil, err
		}
		items = append(items, item)
	}
	return items, nil
}

func setBought(req *mcp.CallToolRequest, in itemIDsIn, bought bool) (*mcp.CallToolResult, itemsOut, error) {
	p, err := principalFrom(req)
	if err != nil {
		return nil, itemsOut{}, err
	}
	items, err := ownedItems(p, in.ItemIDs)
	if err != nil {
		return nil, itemsOut{}, err
	}
	out := itemsOut{Items: []itemOut{}}
	for _, item := range items {
		updated, changed, err := db.SetItemCompleted(item.ID, bought)
		if err != nil {
			return nil, out, err
		}
		if changed {
			handlers.BroadcastToWorkspace(p.WorkspaceID, "item_toggled", updated)
			event := webhook.EventItemUpdated
			if updated.Completed {
				event = webhook.EventItemCompleted
			}
			handlers.NotifyItemWebhook(event, updated)
		}
		out.Items = append(out.Items, toItem(*updated))
	}
	return nil, out, nil
}

func checkItems(_ context.Context, req *mcp.CallToolRequest, in itemIDsIn) (*mcp.CallToolResult, itemsOut, error) {
	return setBought(req, in, true)
}

func uncheckItems(_ context.Context, req *mcp.CallToolRequest, in itemIDsIn) (*mcp.CallToolResult, itemsOut, error) {
	return setBought(req, in, false)
}

type deletedItemsOut struct {
	Deleted []string `json:"deleted"`
}

func deleteItems(_ context.Context, req *mcp.CallToolRequest, in itemIDsIn) (*mcp.CallToolResult, deletedItemsOut, error) {
	p, err := principalFrom(req)
	if err != nil {
		return nil, deletedItemsOut{}, err
	}
	items, err := ownedItems(p, in.ItemIDs)
	if err != nil {
		return nil, deletedItemsOut{}, err
	}
	out := deletedItemsOut{Deleted: []string{}}
	for _, item := range items {
		if err := db.DeleteItem(item.ID); err != nil {
			return nil, out, err
		}
		handlers.BroadcastToWorkspace(p.WorkspaceID, "item_deleted", map[string]int64{"id": item.ID, "section_id": item.SectionID})
		handlers.NotifyItemWebhook(webhook.EventItemDeleted, item)
		out.Deleted = append(out.Deleted, item.Name)
	}
	return nil, out, nil
}

func clearBought(_ context.Context, req *mcp.CallToolRequest, in ListRef) (*mcp.CallToolResult, deletedItemsOut, error) {
	p, err := principalFrom(req)
	if err != nil {
		return nil, deletedItemsOut{}, err
	}
	list, err := resolveList(p, in)
	if err != nil {
		return nil, deletedItemsOut{}, err
	}
	deleted, err := db.DeleteCompletedItemsInList(list.ID)
	if err != nil {
		return nil, deletedItemsOut{}, err
	}
	out := deletedItemsOut{Deleted: []string{}}
	for _, item := range deleted {
		out.Deleted = append(out.Deleted, item.Name)
	}
	if len(deleted) > 0 {
		handlers.BroadcastToWorkspace(p.WorkspaceID, "completed_items_deleted", map[string]int64{"count": int64(len(deleted))})
		handlers.NotifyItemWebhooks(webhook.EventItemDeleted, deleted)
	}
	return nil, out, nil
}

type moveItemsIn struct {
	ItemIDs   []int64 `json:"item_ids" jsonschema:"the items to move"`
	SectionID int64   `json:"section_id" jsonschema:"the section to move them to"`
}

func moveItems(_ context.Context, req *mcp.CallToolRequest, in moveItemsIn) (*mcp.CallToolResult, itemsOut, error) {
	p, err := principalFrom(req)
	if err != nil {
		return nil, itemsOut{}, err
	}
	target, err := ownedSection(p, in.SectionID)
	if err != nil {
		return nil, itemsOut{}, err
	}
	items, err := ownedItems(p, in.ItemIDs)
	if err != nil {
		return nil, itemsOut{}, err
	}
	out := itemsOut{Items: []itemOut{}}
	for _, item := range items {
		if item.SectionID == target.ID {
			out.Items = append(out.Items, toItem(*item))
			continue
		}
		if clash, err := db.FindItemByNameInSection(target.ID, item.Name); err != nil {
			return nil, out, err
		} else if clash != nil {
			return nil, out, fmt.Errorf("section %q already has an item named %q (id %d); delete one of them first", target.Name, clash.Name, clash.ID)
		}
		from := item.SectionID
		moved, err := db.MoveItemToSection(item.ID, target.ID)
		if err != nil {
			return nil, out, err
		}
		handlers.BroadcastToWorkspace(p.WorkspaceID, "item_moved", map[string]interface{}{"id": moved.ID, "section_id": moved.SectionID, "from_section_id": from})
		handlers.NotifyItemWebhook(webhook.EventItemUpdated, moved)
		out.Items = append(out.Items, toItem(*moved))
	}
	return nil, out, nil
}

type reorderItemsIn struct {
	SectionID int64   `json:"section_id" jsonschema:"the section whose items to reorder"`
	ItemIDs   []int64 `json:"item_ids" jsonschema:"item ids in the wanted order"`
}

func reorderItems(_ context.Context, req *mcp.CallToolRequest, in reorderItemsIn) (*mcp.CallToolResult, sectionOut, error) {
	p, err := principalFrom(req)
	if err != nil {
		return nil, sectionOut{}, err
	}
	section, err := ownedSection(p, in.SectionID)
	if err != nil {
		return nil, sectionOut{}, err
	}
	if section.SortMode != "manual" {
		return nil, sectionOut{}, fmt.Errorf("section %q is sorted %s, so its order cannot be set; call update_section with sort_mode manual first", section.Name, strings.ReplaceAll(section.SortMode, "_", " "))
	}
	if err := checkIDs("item", in.ItemIDs); err != nil {
		return nil, sectionOut{}, err
	}
	if err := db.SetItemOrder(section.ID, in.ItemIDs); err != nil {
		if errors.Is(err, db.ErrNotInParent) {
			return nil, sectionOut{}, fmt.Errorf("that item is not in section %d: %w", section.ID, err)
		}
		return nil, sectionOut{}, err
	}
	handlers.BroadcastToWorkspace(p.WorkspaceID, "items_reordered", map[string]int64{"section_id": section.ID})
	items, err := db.GetItemsBySection(section.ID)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return nil, sectionOut{}, err
	}
	out := sectionOut{ID: section.ID, Name: section.Name, SortMode: section.SortMode, Items: []itemOut{}}
	for _, i := range items {
		out.Items = append(out.Items, toItem(i))
	}
	return nil, out, nil
}
