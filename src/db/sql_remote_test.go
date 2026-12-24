package db

import (
	"strings"
	"testing"
)

func TestTransformRemoteColumn(t *testing.T) {
	tests := []struct {
		name   string
		driver string
		column string
		input  string
		want   []string
	}{
		{name: "postgres identity and epoch", driver: "postgres", column: "id", input: "INTEGER PRIMARY KEY AUTOINCREMENT", want: []string{"BIGSERIAL PRIMARY KEY"}},
		{name: "mysql identity and expression default", driver: "mysql", column: "id", input: "INTEGER PRIMARY KEY AUTOINCREMENT", want: []string{"BIGINT AUTO_INCREMENT PRIMARY KEY"}},
		{name: "mysql text default", driver: "mysql", column: "last_error", input: "TEXT NOT NULL DEFAULT ''", want: []string{"LONGTEXT NOT NULL DEFAULT ('')"}},
		{name: "mssql identity", driver: "mssql", column: "id", input: "INTEGER PRIMARY KEY AUTOINCREMENT", want: []string{"BIGINT IDENTITY(1,1) PRIMARY KEY"}},
		{name: "mssql indexed text", driver: "mssql", column: "query", input: "TEXT NOT NULL", want: []string{"NVARCHAR(450) NOT NULL"}},
		{name: "mssql unbounded text", driver: "mssql", column: "raw_whois", input: "TEXT", want: []string{"NVARCHAR(MAX)"}},
		{name: "mssql blob default", driver: "mssql", column: "body_enc", input: "BLOB NOT NULL DEFAULT X''", want: []string{"VARBINARY(MAX) NOT NULL DEFAULT 0x"}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			got := transformRemoteColumn(test.driver, test.column, test.input)
			for _, want := range test.want {
				if !strings.Contains(got, want) {
					t.Errorf("transformRemoteColumn() = %q; missing %q", got, want)
				}
			}
		})
	}
}

func TestTransformRemoteDefinitionQuotesReservedColumnsAndMapsReferences(t *testing.T) {
	for _, driver := range []string{"postgres", "mysql", "mssql"} {
		definition := transformRemoteDefinition(driver, []string{
			"key TEXT PRIMARY KEY",
			"updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP",
			"created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP",
			"owner_id TEXT NOT NULL REFERENCES owners(id)",
			"FOREIGN KEY (task_id) REFERENCES scheduler_tasks(id) ON DELETE CASCADE",
		})
		if !strings.Contains(definition, QuoteDatabaseIdentifier(driver, "key")) {
			t.Errorf("%s schema did not quote reserved key column: %s", driver, definition)
		}
		if !strings.Contains(definition, QuoteDatabaseIdentifier(driver, "srv_scheduler_tasks")) {
			t.Errorf("%s schema did not map referenced table name: %s", driver, definition)
		}
		if !strings.Contains(definition, QuoteDatabaseIdentifier(driver, "srv_owners")) {
			t.Errorf("%s schema did not map inline referenced table name: %s", driver, definition)
		}
		if driver == "mysql" && !strings.Contains(definition, "DEFAULT CURRENT_TIMESTAMP(6)") {
			t.Errorf("MySQL timestamp default did not preserve fractional precision: %s", definition)
		}
		if driver == "mysql" && !strings.Contains(definition, QuoteDatabaseIdentifier(driver, "created_at")+" DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6)") {
			t.Errorf("MySQL timestamp text column was not mapped to a native timestamp: %s", definition)
		}
		if driver == "mssql" && !strings.Contains(definition, QuoteDatabaseIdentifier(driver, "created_at")+" DATETIME2 NOT NULL DEFAULT CURRENT_TIMESTAMP") {
			t.Errorf("MSSQL timestamp text column was not mapped to a native timestamp: %s", definition)
		}
	}
}

func TestSplitSQLDefinitionsKeepsNestedCommas(t *testing.T) {
	got, err := splitSQLDefinitions(`id INTEGER PRIMARY KEY, label TEXT NOT NULL DEFAULT 'a,b', CHECK (label IN ('a,b', 'c'))`)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 3 {
		t.Fatalf("splitSQLDefinitions returned %d parts, want 3: %#v", len(got), got)
	}
	if got[1] != `label TEXT NOT NULL DEFAULT 'a,b'` {
		t.Fatalf("string literal was split: %q", got[1])
	}
}

func TestRemoteDDLParsers(t *testing.T) {
	table := `CREATE TABLE IF NOT EXISTS config_meta (id INTEGER PRIMARY KEY, version INTEGER NOT NULL DEFAULT 1)`
	match := remoteTablePattern.FindStringSubmatch(table)
	if len(match) != 3 || match[1] != "config_meta" {
		t.Fatalf("remote table pattern did not parse statement: %#v", match)
	}
	index := `CREATE UNIQUE INDEX IF NOT EXISTS idx_tokens ON api_tokens(owner_id, name) WHERE kind = 'linked' AND name IS NOT NULL`
	match = remoteIndexPattern.FindStringSubmatch(index)
	if len(match) != 6 || match[1] == "" || match[2] != "idx_tokens" || match[3] != "api_tokens" || match[4] != "owner_id, name" {
		t.Fatalf("remote index pattern did not parse statement: %#v", match)
	}
	if !strings.Contains(match[5], "kind = 'linked'") {
		t.Fatalf("remote index filter was not captured: %#v", match)
	}
}

func TestRemoteAddColumnSQLUsesDialectSyntax(t *testing.T) {
	postgres := remoteAddColumnSQL("postgres", "config", "updated_at", "BIGINT")
	if !strings.Contains(postgres, "ALTER TABLE "+QuoteDatabaseIdentifier("postgres", DatabaseObjectName("postgres", "config"))+" ADD COLUMN IF NOT EXISTS") {
		t.Fatalf("PostgreSQL add-column statement = %q", postgres)
	}
	mysql := remoteAddColumnSQL("mysql", "config", "updated_at", "BIGINT")
	if strings.Contains(mysql, "IF NOT EXISTS") || !strings.Contains(mysql, "ALTER TABLE "+QuoteDatabaseIdentifier("mysql", DatabaseObjectName("mysql", "config"))+" ADD COLUMN") {
		t.Fatalf("MySQL add-column statement = %q", mysql)
	}
	mssql := remoteAddColumnSQL("mssql", "config", "updated_at", "BIGINT")
	qualifiedTable := "dbo." + DatabaseObjectName("mssql", "config")
	if !strings.Contains(mssql, "IF COL_LENGTH(N'"+qualifiedTable+"', N'updated_at') IS NULL") || !strings.Contains(mssql, "ADD [updated_at] BIGINT") || strings.Contains(mssql, "ADD COLUMN") {
		t.Fatalf("MSSQL add-column statement = %q", mssql)
	}
}

func TestRemoteSchemaDDLUsesDatabaseObjectNames(t *testing.T) {
	for _, driver := range []string{"postgres", "mysql", "mssql"} {
		table := DatabaseObjectName(driver, "config_meta")
		if table != "srv_config_meta" {
			t.Errorf("%s config_meta name = %q, want srv_config_meta", driver, table)
		}
		create := CreateTableIfNotExists(driver, "config_meta", "id BIGINT PRIMARY KEY")
		if !strings.Contains(create, table) {
			t.Errorf("%s table DDL does not use mapped name %q: %s", driver, table, create)
		}
		index := CreateIndexIfNotExists(driver, "idx_config_key", "config", "key", false)
		if !strings.Contains(index, DatabaseObjectName(driver, "idx_config_key")) || !strings.Contains(index, DatabaseObjectName(driver, "config")) {
			t.Errorf("%s index DDL does not use mapped names: %s", driver, index)
		}
		quoted := quoteRemoteIndexColumns(driver, "key, updated_at")
		if !strings.Contains(quoted, QuoteDatabaseIdentifier(driver, "key")) || !strings.Contains(quoted, QuoteDatabaseIdentifier(driver, "updated_at")) {
			t.Errorf("%s index columns were not quoted: %s", driver, quoted)
		}
	}
}
