package db

import (
	"errors"
	"fmt"
	"strings"
	"testing"
)

type dialectTestNumberError struct {
	Number uint32
}

func (e dialectTestNumberError) Error() string { return "typed database error" }

type dialectTestStateError struct {
	state string
}

func (e dialectTestStateError) Error() string    { return "typed database error" }
func (e dialectTestStateError) SQLState() string { return e.state }

func TestRewriteSQLPlaceholders(t *testing.T) {
	query := `SELECT * FROM items WHERE name = ? AND note = '?' AND quoted = "?" AND bracket = [?] -- ?
AND id = ? /* ? */ AND body = $tag$?$tag$`
	tests := []struct {
		name   string
		driver string
		want   string
	}{
		{
			name:   "postgres aliases",
			driver: "postgresql",
			want:   `SELECT * FROM items WHERE name = $1 AND note = '?' AND quoted = "?" AND bracket = [?] -- ?` + "\n" + `AND id = $2 /* ? */ AND body = $tag$?$tag$`,
		},
		{
			name:   "sqlserver aliases",
			driver: "mssql",
			want:   `SELECT * FROM items WHERE name = @p1 AND note = '?' AND quoted = "?" AND bracket = [?] -- ?` + "\n" + `AND id = @p2 /* ? */ AND body = $tag$@p3$tag$`,
		},
		{name: "mysql unchanged", driver: "mariadb", want: query},
		{name: "sqlite unchanged", driver: "sqlite3", want: query},
		{name: "libsql unchanged", driver: "turso", want: query},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if got := RewriteSQLPlaceholders(query, test.driver); got != test.want {
				t.Fatalf("RewriteSQLPlaceholders() = %q, want %q", got, test.want)
			}
		})
	}
}

func TestRewriteSQLPlaceholdersPreservesEscapedTokens(t *testing.T) {
	query := `SELECT 'it''s ?' AS text, "a""?" AS ident, [a]]?] AS bracket, ?`
	want := `SELECT 'it''s ?' AS text, "a""?" AS ident, [a]]?] AS bracket, $1`
	if got := RewriteSQLPlaceholders(query, "pgx"); got != want {
		t.Fatalf("RewriteSQLPlaceholders() = %q, want %q", got, want)
	}
}

func TestRewriteDatabaseSQLConflictDoNothing(t *testing.T) {
	query := `INSERT INTO form_submissions(session_key,submit_id,state,updated_at) VALUES(?,?,'in_flight',?) ON CONFLICT(session_key,submit_id) DO NOTHING`
	tests := []struct {
		driver string
		want   string
	}{
		{"pgx", query},
		{"mysql", `INSERT IGNORE INTO form_submissions(session_key,submit_id,state,updated_at) VALUES(?,?,'in_flight',?)`},
		{"mariadb", `INSERT IGNORE INTO form_submissions(session_key,submit_id,state,updated_at) VALUES(?,?,'in_flight',?)`},
		{"sqlite", query},
		{"libsql", query},
	}
	for _, test := range tests {
		if got := RewriteDatabaseSQL(query, test.driver); got != test.want {
			t.Errorf("RewriteDatabaseSQL(%q) = %q, want %q", test.driver, got, test.want)
		}
	}
	got := RewriteDatabaseSQL(query, "mssql")
	want := "MERGE form_submissions WITH (HOLDLOCK) AS target USING (SELECT ? AS [session_key], ? AS [submit_id], 'in_flight' AS [state], ? AS [updated_at]) AS source ON target.[session_key] = source.[session_key] AND target.[submit_id] = source.[submit_id] WHEN NOT MATCHED THEN INSERT ([session_key], [submit_id], [state], [updated_at]) VALUES (source.[session_key], source.[submit_id], source.[state], source.[updated_at]);"
	if got != want {
		t.Errorf("RewriteDatabaseSQL(mssql) = %q, want %q", got, want)
	}
	bound := RewriteSQLPlaceholders(got, "sqlserver")
	for _, placeholder := range []string{"@p1", "@p2", "@p3"} {
		if !strings.Contains(bound, placeholder) {
			t.Errorf("MSSQL rewritten query does not contain %s: %q", placeholder, bound)
		}
	}
	if strings.Count(bound, "@p1") != 1 || strings.Count(bound, "@p2") != 1 || strings.Count(bound, "@p3") != 1 {
		t.Errorf("MSSQL query does not bind each argument once: %q", bound)
	}
}

func TestRewriteDatabaseSQLConflictDoUpdate(t *testing.T) {
	query := `INSERT INTO app_secrets(name,value,updated_at) VALUES(?,?,?) ON CONFLICT(name) DO UPDATE SET value=excluded.value,updated_at=excluded.updated_at`
	if got, want := RewriteDatabaseSQL(query, "postgres"), query; got != want {
		t.Errorf("PostgreSQL upsert = %q, want %q", got, want)
	}
	if got, want := RewriteDatabaseSQL(query, "mysql"), `INSERT INTO app_secrets(name,value,updated_at) VALUES(?,?,?) ON DUPLICATE KEY UPDATE value=VALUES(value),updated_at=VALUES(updated_at)`; got != want {
		t.Errorf("MySQL upsert = %q, want %q", got, want)
	}
	if got, want := RewriteDatabaseSQL(query, "mariadb"), `INSERT INTO app_secrets(name,value,updated_at) VALUES(?,?,?) ON DUPLICATE KEY UPDATE value=VALUES(value),updated_at=VALUES(updated_at)`; got != want {
		t.Errorf("MariaDB upsert = %q, want %q", got, want)
	}
	got := RewriteDatabaseSQL(query, "sqlserver")
	want := "MERGE app_secrets WITH (HOLDLOCK) AS target USING (SELECT ? AS [name], ? AS [value], ? AS [updated_at]) AS source ON target.[name] = source.[name] WHEN MATCHED THEN UPDATE SET target.[value] = source.[value], target.[updated_at] = source.[updated_at] WHEN NOT MATCHED THEN INSERT ([name], [value], [updated_at]) VALUES (source.[name], source.[value], source.[updated_at]);"
	if got != want {
		t.Errorf("MSSQL upsert = %q, want %q", got, want)
	}
	bound := RewriteSQLPlaceholders(got, "sqlserver")
	if strings.Count(bound, "@p1") != 1 || strings.Count(bound, "@p2") != 1 || strings.Count(bound, "@p3") != 1 {
		t.Errorf("MSSQL upsert does not bind each argument once: %q", bound)
	}
}

func TestRewriteDatabaseSQLInsertIgnoreAndSQLiteNow(t *testing.T) {
	query := `insert or ignore into config_meta(id,version) values(1,1);`
	if got, want := RewriteDatabaseSQL(query, "postgres"), "INSERT into config_meta(id,version) values(1,1) ON CONFLICT DO NOTHING;"; got != want {
		t.Errorf("PostgreSQL INSERT OR IGNORE = %q, want %q", got, want)
	}
	if got, want := RewriteDatabaseSQL(query, "mysql"), "INSERT IGNORE into config_meta(id,version) values(1,1);"; got != want {
		t.Errorf("MySQL INSERT OR IGNORE = %q, want %q", got, want)
	}
	if got := RewriteDatabaseSQL(query, "mssql"); got != query {
		t.Errorf("MSSQL ambiguous INSERT OR IGNORE = %q, want unchanged query", got)
	}
	clock := `SELECT strftime('%s','now')`
	for driver, want := range map[string]string{
		"postgres": "SELECT EXTRACT(EPOCH FROM CURRENT_TIMESTAMP)::BIGINT",
		"mysql":    "SELECT UNIX_TIMESTAMP()",
		"mariadb":  "SELECT UNIX_TIMESTAMP()",
		"mssql":    "SELECT DATEDIFF_BIG(SECOND, '1970-01-01T00:00:00', SYSUTCDATETIME())",
		"sqlite":   clock,
		"libsql":   clock,
	} {
		if got := RewriteDatabaseSQL(clock, driver); got != want {
			t.Errorf("RewriteDatabaseSQL(%q) = %q, want %q", driver, got, want)
		}
	}
}

func TestDatabaseSQLType(t *testing.T) {
	tests := []struct {
		driver string
		input  string
		want   string
	}{
		{"sqlite", "INTEGER", "INTEGER"},
		{"libsql", "BLOB", "BLOB"},
		{"postgres", "INTEGER", "BIGINT"},
		{"postgresql", "BLOB", "BYTEA"},
		{"mysql", "TIMESTAMP", "DATETIME(6)"},
		{"mariadb", "INTEGER", "BIGINT"},
		{"mssql", "BOOLEAN", "BIT"},
		{"sqlserver", "BLOB", "VARBINARY(MAX)"},
	}
	for _, test := range tests {
		if got := DatabaseSQLType(test.driver, test.input); got != test.want {
			t.Errorf("DatabaseSQLType(%q, %q) = %q, want %q", test.driver, test.input, got, test.want)
		}
	}
}

func TestDatabaseDDLHelpers(t *testing.T) {
	if got, want := CreateTableIfNotExists("sqlite", "items", "id INTEGER PRIMARY KEY"), `CREATE TABLE IF NOT EXISTS "items" (id INTEGER PRIMARY KEY)`; got != want {
		t.Errorf("SQLite table DDL = %q, want %q", got, want)
	}
	if got, want := CreateTableIfNotExists("mssql", "items", "id BIGINT PRIMARY KEY"), "IF OBJECT_ID(N'dbo.items', N'U') IS NULL CREATE TABLE dbo.[items] (id BIGINT PRIMARY KEY)"; got != want {
		t.Errorf("MSSQL table DDL = %q, want %q", got, want)
	}
	if got, want := CreateIndexIfNotExists("pgx", "idx_items_name", "items", `"name"`, true), `CREATE UNIQUE INDEX IF NOT EXISTS "idx_items_name" ON "items" ("name")`; got != want {
		t.Errorf("PostgreSQL index DDL = %q, want %q", got, want)
	}
	if got, want := CreateIndexIfNotExists("mssql", "idx_items_name", "items", "[name]", false), "IF NOT EXISTS (SELECT 1 FROM sys.indexes WHERE name = N'idx_items_name' AND object_id = OBJECT_ID(N'dbo.items')) CREATE INDEX [idx_items_name] ON dbo.[items] ([name])"; got != want {
		t.Errorf("MSSQL index DDL = %q, want %q", got, want)
	}
	if got, want := CreateIndexIfNotExists("mysql", "idx_items_name", "items", "`name`", false), "CREATE INDEX `idx_items_name` ON `items` (`name`)"; got != want {
		t.Errorf("MySQL index DDL = %q, want %q", got, want)
	}
}

func TestDatabaseIndexExistsQuery(t *testing.T) {
	tests := []struct {
		driver string
		part   string
	}{
		{"mysql", "information_schema.statistics"},
		{"postgres", "pg_indexes"},
		{"mssql", "sys.indexes"},
		{"sqlite", "sqlite_master"},
	}
	for _, test := range tests {
		query, args := DatabaseIndexExistsQuery(test.driver, "items", "idx_items_name")
		if !strings.Contains(query, test.part) {
			t.Errorf("DatabaseIndexExistsQuery(%q) = %q, missing %q", test.driver, query, test.part)
		}
		if len(args) != 2 {
			t.Errorf("DatabaseIndexExistsQuery(%q) args = %#v", test.driver, args)
		} else if test.driver == "mssql" {
			if args[0] != "idx_items_name" || args[1] != "dbo.items" {
				t.Errorf("DatabaseIndexExistsQuery(%q) args = %#v", test.driver, args)
			}
		} else if test.driver == "sqlite" {
			if args[0] != "idx_items_name" || args[1] != "items" {
				t.Errorf("DatabaseIndexExistsQuery(%q) args = %#v", test.driver, args)
			}
		} else if args[0] != "items" || args[1] != "idx_items_name" {
			t.Errorf("DatabaseIndexExistsQuery(%q) args = %#v", test.driver, args)
		}
	}
}

func TestIsDuplicateColumnError(t *testing.T) {
	tests := []struct {
		name   string
		driver string
		err    error
		want   bool
	}{
		{"sqlite message", "sqlite", errors.New("duplicate column name: value"), true},
		{"libsql message", "libsql", errors.New("duplicate column name: value"), true},
		{"postgres SQLSTATE", "pgx", dialectTestStateError{state: "42701"}, true},
		{"postgres unrelated SQLSTATE", "pgx", dialectTestStateError{state: "23505"}, false},
		{"mysql number", "mysql", dialectTestNumberError{Number: 1060}, true},
		{"mssql number", "mssql", dialectTestNumberError{Number: 2705}, true},
		{"mysql text is not a code", "mysql", fmt.Errorf("Error 1060: duplicate column"), false},
		{"nil", "pgx", nil, false},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if got := IsDuplicateColumnError(test.driver, test.err); got != test.want {
				t.Fatalf("IsDuplicateColumnError() = %t, want %t", got, test.want)
			}
		})
	}
}

func TestIsDuplicateIndexError(t *testing.T) {
	tests := []struct {
		driver string
		err    error
		want   bool
	}{
		{"sqlite", errors.New("index idx_items_name already exists"), true},
		{"pgx", dialectTestStateError{state: "42P07"}, true},
		{"mysql", dialectTestNumberError{Number: 1061}, true},
		{"mariadb", dialectTestNumberError{Number: 1061}, true},
		{"sqlserver", dialectTestNumberError{Number: 1913}, true},
		{"mysql", fmt.Errorf("Error 1061: duplicate key name"), false},
	}
	for _, test := range tests {
		if got := IsDuplicateIndexError(test.driver, test.err); got != test.want {
			t.Errorf("IsDuplicateIndexError(%q) = %t, want %t", test.driver, got, test.want)
		}
	}
}
