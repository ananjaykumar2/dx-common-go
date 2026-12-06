package sql

import (
	"context"
	"strings"
)

// operationName is the db.operation.name the driver tracer records for a
// statement. A sqlc-generated query starts with its `-- name: GetX :many`
// comment, so it is named GetX: the query name is observable in telemetry
// (GO-SERVICE-STANDARDS S8.10, Lane B). Anything else is named by its first
// keyword (SELECT, INSERT, …), as otelpgx does by default — which, for a sqlc
// query, was the meaningless "--".
func operationName(_ context.Context, stmt string) string {
	s := strings.TrimSpace(stmt)
	if rest, ok := strings.CutPrefix(s, "-- name:"); ok {
		if f := strings.Fields(rest); len(f) > 0 {
			return f[0]
		}
	}
	for _, line := range strings.Split(s, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "--") {
			continue
		}
		if f := strings.Fields(line); len(f) > 0 {
			return strings.ToUpper(f[0])
		}
	}
	return "UNKNOWN"
}
