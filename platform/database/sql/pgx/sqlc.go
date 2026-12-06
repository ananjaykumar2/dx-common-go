package pgx

import (
	"context"
	"strconv"
	"strings"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	dxsql "github.com/datakaveri/dx-common-go/platform/database/sql"
)

// DBTX is the interface sqlc's pgx/v5 generator emits in every generated
// package. SQLC returns one, so a generated package runs on the platform:
//
//	q := sqlcgen.New(pgx.SQLC(db))
//	rows, err := q.ConsentedSubjects(ctx, params)
//
// This is Lane B of the data-access policy (GO-SERVICE-STANDARDS S8.10):
// static joins, CTEs and DISTINCT ON live in checked-in .sql files, typed and
// validated by sqlc against the schema, instead of raw strings in a repository.
type DBTX interface {
	Exec(ctx context.Context, sql string, args ...any) (pgconn.CommandTag, error)
	Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error)
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
}

// SQLC adapts the platform DB to sqlc's DBTX.
//
// Every call resolves dxsql.Conn(ctx, db): inside Manager.Do a generated
// query joins the ambient transaction exactly as Repo[T] does, which handing
// sqlc the raw pool would silently break. Errors keep the platform's SQLSTATE
// mapping (a 23505 is still a Conflict), and the driver tracer names the span
// operation after the sqlc query.
//
// It lives here, in the one package allowed to import pgx, because sqlc's
// generated code is typed in pgx; the service's own repository code imports
// neither (S8.11).
func SQLC(db dxsql.DB) DBTX { return sqlcDB{db: db} }

type sqlcDB struct{ db dxsql.DB }

func (s sqlcDB) Exec(ctx context.Context, sql string, args ...any) (pgconn.CommandTag, error) {
	n, err := dxsql.Conn(ctx, s.db).Exec(ctx, sql, args...)
	if err != nil {
		return pgconn.CommandTag{}, err
	}
	// sqlc's :execrows reads RowsAffected, which parses the tag's last field.
	return pgconn.NewCommandTag(verb(sql) + " " + strconv.FormatInt(n, 10)), nil
}

func (s sqlcDB) Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error) {
	r, err := dxsql.Conn(ctx, s.db).Query(ctx, sql, args...)
	if err != nil {
		return nil, err
	}
	return sqlcRows{Rows: r}, nil
}

func (s sqlcDB) QueryRow(ctx context.Context, sql string, args ...any) pgx.Row {
	return dxsql.Conn(ctx, s.db).QueryRow(ctx, sql, args...)
}

// sqlcRows presents platform Rows as pgx.Rows. Generated code uses only
// Next, Scan, Err and Close; the rest answer what the platform knows.
type sqlcRows struct{ dxsql.Rows }

func (r sqlcRows) CommandTag() pgconn.CommandTag { return pgconn.CommandTag{} }
func (r sqlcRows) RawValues() [][]byte           { return nil }
func (r sqlcRows) Conn() *pgx.Conn               { return nil }

func (r sqlcRows) FieldDescriptions() []pgconn.FieldDescription {
	names := r.Rows.FieldDescriptions()
	out := make([]pgconn.FieldDescription, len(names))
	for i, n := range names {
		out[i] = pgconn.FieldDescription{Name: n}
	}
	return out
}

// verb is a statement's first keyword, skipping sqlc's leading comment.
func verb(sql string) string {
	for _, line := range strings.Split(sql, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "--") {
			continue
		}
		if f := strings.Fields(line); len(f) > 0 {
			return strings.ToUpper(f[0])
		}
	}
	return "EXEC"
}
