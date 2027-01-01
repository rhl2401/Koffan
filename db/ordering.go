package db

import (
	"database/sql"
	"errors"
	"fmt"
)

// Setting a whole order at once ("Milk, then Bread, then Eggs"), for the MCP
// tools: an assistant knows the order it wants, not a series of moves up
// and down. The IDs given come first, in that order; anything not mentioned
// keeps its relative order after them. Every ID must belong to the parent.

// ErrNotInParent is returned when an ID belongs to another parent (or does
// not exist).
var ErrNotInParent = errors.New("not part of this parent")

func applyOrder(tx *sql.Tx, table, parentColumn string, parentID int64, ids []int64) error {
	rows, err := tx.Query(fmt.Sprintf(`SELECT id FROM %s WHERE %s = ? ORDER BY sort_order ASC, id ASC`, table, parentColumn), parentID)
	if err != nil {
		return err
	}
	var current []int64
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			rows.Close()
			return err
		}
		current = append(current, id)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	present := make(map[int64]bool, len(current))
	for _, id := range current {
		present[id] = true
	}
	seen := make(map[int64]bool, len(ids))
	order := make([]int64, 0, len(current))
	for _, id := range ids {
		if !present[id] {
			return fmt.Errorf("%w: %d", ErrNotInParent, id)
		}
		if seen[id] {
			continue
		}
		seen[id] = true
		order = append(order, id)
	}
	for _, id := range current {
		if !seen[id] {
			order = append(order, id)
		}
	}
	touch := ""
	if table != "lists" {
		touch = ", updated_at = strftime('%s', 'now')"
	}
	stmt, err := tx.Prepare(fmt.Sprintf(`UPDATE %s SET sort_order = ?%s WHERE id = ?`, table, touch))
	if err != nil {
		return err
	}
	defer stmt.Close()
	for position, id := range order {
		if _, err := stmt.Exec(position, id); err != nil {
			return err
		}
	}
	return nil
}

func withOrderTx(fn func(*sql.Tx) error) error {
	tx, err := DB.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err := fn(tx); err != nil {
		return err
	}
	return tx.Commit()
}

// SetListOrder orders the lists of a workspace.
func SetListOrder(workspaceID int64, ids []int64) error {
	return withOrderTx(func(tx *sql.Tx) error { return applyOrder(tx, "lists", "workspace_id", workspaceID, ids) })
}

// SetSectionOrder orders the sections of a list.
func SetSectionOrder(listID int64, ids []int64) error {
	return withOrderTx(func(tx *sql.Tx) error { return applyOrder(tx, "sections", "list_id", listID, ids) })
}

// SetItemOrder orders the items of a section. Bought items are always shown
// after the others, so their place among the unbought ones does not matter.
func SetItemOrder(sectionID int64, ids []int64) error {
	return withOrderTx(func(tx *sql.Tx) error { return applyOrder(tx, "items", "section_id", sectionID, ids) })
}

// DeleteCompletedItemsInList deletes the bought items of one list and returns
// the rows removed.
func DeleteCompletedItemsInList(listID int64) ([]Item, error) {
	rows, err := DB.Query(`
		DELETE FROM items WHERE completed = TRUE AND section_id IN (SELECT id FROM sections WHERE list_id = ?)
		RETURNING id, section_id, name, description, completed, uncertain,
		          COALESCE(quantity, 0), sort_order, created_at, COALESCE(updated_at, 0)
	`, listID)
	if err != nil {
		return nil, err
	}
	return scanItemRows(rows)
}
