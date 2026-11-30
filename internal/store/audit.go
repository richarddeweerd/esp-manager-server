package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"time"
)

// AuditEntry is one line of the audit log.
type AuditEntry struct {
	ID      int64
	At      time.Time
	Actor   string
	Action  string
	Product string
	// Detail is the entry's details as "key: value" pairs, in key order.
	Detail []string
}

// AuditLog returns up to limit entries, newest first, older than the entry with ID before (all
// when before is 0), for one product or all (product ""). more says whether older ones exist.
func AuditLog(ctx context.Context, db *sql.DB, product string, before int64, limit int) (entries []AuditEntry, more bool, err error) {
	q := `SELECT id, at, actor, action, product, detail FROM audit_log WHERE 1 = 1`
	var args []any
	if product != "" {
		q += ` AND product = ?`
		args = append(args, product)
	}
	if before > 0 {
		q += ` AND id < ?`
		args = append(args, before)
	}
	q += ` ORDER BY id DESC LIMIT ?`
	args = append(args, limit+1)
	rows, err := db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, false, err
	}
	defer rows.Close()
	for rows.Next() {
		var e AuditEntry
		var at int64
		var detail string
		if err := rows.Scan(&e.ID, &at, &e.Actor, &e.Action, &e.Product, &detail); err != nil {
			return nil, false, err
		}
		e.At = time.Unix(at, 0)
		e.Detail = detailPairs(detail)
		entries = append(entries, e)
	}
	if err := rows.Err(); err != nil {
		return nil, false, err
	}
	if len(entries) > limit {
		return entries[:limit], true, nil
	}
	return entries, false, nil
}

func detailPairs(detail string) []string {
	var m map[string]any
	if json.Unmarshal([]byte(detail), &m) != nil {
		return []string{detail}
	}
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	out := make([]string, 0, len(keys))
	for _, k := range keys {
		v := m[k]
		switch v := v.(type) {
		case string:
			if v == "" {
				continue
			}
			out = append(out, k+": "+v)
		case []any:
			parts := make([]string, len(v))
			for i, x := range v {
				parts[i] = fmt.Sprint(x)
			}
			out = append(out, k+": "+strings.Join(parts, ", "))
		default:
			out = append(out, fmt.Sprintf("%s: %v", k, v))
		}
	}
	return out
}
