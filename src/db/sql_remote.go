package db

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/base64"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"
)

var (
	remoteTablePattern = regexp.MustCompile(`(?is)^CREATE TABLE IF NOT EXISTS\s+([a-z_][a-z0-9_]*)\s*\((.*)\)\s*$`)
	remoteIndexPattern = regexp.MustCompile(`(?is)^CREATE\s+(UNIQUE\s+)?INDEX IF NOT EXISTS\s+([a-z_][a-z0-9_]*)\s+ON\s+([a-z_][a-z0-9_]*)\s*\(([^)]*)\)(?:\s+WHERE\s+(.+))?\s*$`)
	remoteTextDefault  = regexp.MustCompile(`(?i)\bTEXT\s+NOT NULL\s+DEFAULT\s+('(?:''|[^'])*')`)
	remoteSQLiteNow    = regexp.MustCompile(`(?i)DEFAULT\s*\(\s*strftime\(\s*'%s'\s*,\s*'now'\s*\)\s*\)`)
	remoteCurrentTime  = regexp.MustCompile(`(?i)\bDEFAULT\s+CURRENT_TIMESTAMP\b`)
	remoteIdentity     = regexp.MustCompile(`(?i)\bINTEGER\s+PRIMARY KEY\s+AUTOINCREMENT\b`)
	remoteInteger      = regexp.MustCompile(`(?i)\bINTEGER\b`)
	remoteBlob         = regexp.MustCompile(`(?i)\bBLOB\b`)
	remoteTimestamp    = regexp.MustCompile(`(?i)\bTIMESTAMP\b`)
	remoteEmptyBlob    = regexp.MustCompile(`(?i)DEFAULT\s+X''`)
	remoteTextType     = regexp.MustCompile(`(?i)\bTEXT\b`)
	remoteReferences   = regexp.MustCompile(`(?i)(\bREFERENCES\s+)([a-z_][a-z0-9_]*)`)
)

func isRemoteSQLDriver(driverName string) bool {
	switch NormalizeDriver(driverName) {
	case "postgres", "mysql", "mssql":
		return true
	default:
		return false
	}
}

func (db *DB) ensureRemoteSchema(ctx context.Context, statements []string) error {
	if err := db.preserveLegacyRemoteAPITokens(ctx); err != nil {
		return err
	}
	for _, statement := range statements {
		trimmed := strings.TrimSpace(statement)
		if strings.HasPrefix(strings.ToUpper(trimmed), "CREATE TRIGGER") || strings.HasPrefix(strings.ToUpper(trimmed), "INSERT OR IGNORE") {
			continue
		}
		if tableMatch := remoteTablePattern.FindStringSubmatch(trimmed); tableMatch != nil {
			if err := db.ensureRemoteTable(ctx, tableMatch[1], tableMatch[2]); err != nil {
				return fmt.Errorf("ensure %s table: %w", tableMatch[1], err)
			}
			continue
		}
		if indexMatch := remoteIndexPattern.FindStringSubmatch(trimmed); indexMatch != nil {
			unique := indexMatch[1] != ""
			if err := db.ensureRemoteIndex(ctx, indexMatch[2], indexMatch[3], indexMatch[4], indexMatch[5], unique); err != nil {
				return fmt.Errorf("ensure %s index: %w", indexMatch[2], err)
			}
			continue
		}
		return fmt.Errorf("unrecognized remote schema statement")
	}
	if err := db.ensureRemoteConfigMeta(ctx); err != nil {
		return err
	}
	if err := db.ensureRemoteConfigVersionTrigger(ctx); err != nil {
		return err
	}
	tokens := QuoteDatabaseIdentifier(db.Driver, DatabaseObjectName(db.Driver, "api_tokens"))
	if err := db.ExecWrite(ctx, `UPDATE `+tokens+` SET scope = 'global' WHERE kind = 'primary' AND scope <> 'global'`); err != nil {
		return fmt.Errorf("set primary API token scopes: %w", err)
	}
	if err := db.ensureRemoteLinkedTokenNameIndex(ctx); err != nil {
		return err
	}
	if err := db.initializeRemoteAppSecrets(ctx); err != nil {
		return fmt.Errorf("initialize application secrets: %w", err)
	}
	return db.validateSchemaContract(ctx)
}

func (db *DB) ensureRemoteConfigVersionTrigger(ctx context.Context) error {
	config := QuoteDatabaseIdentifier(db.Driver, DatabaseObjectName(db.Driver, "config"))
	configMeta := QuoteDatabaseIdentifier(db.Driver, DatabaseObjectName(db.Driver, "config_meta"))
	var statements []string
	switch db.Driver {
	case "postgres":
		statements = []string{
			`CREATE OR REPLACE FUNCTION config_version_bump_fn() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN UPDATE ` + configMeta + ` SET version = version + 1, updated_at = EXTRACT(EPOCH FROM CURRENT_TIMESTAMP)::BIGINT WHERE id = 1; RETURN NULL; END $$`,
			`DROP TRIGGER IF EXISTS config_version_bump ON ` + config,
			`CREATE TRIGGER config_version_bump AFTER INSERT OR UPDATE OR DELETE ON ` + config + ` FOR EACH STATEMENT EXECUTE FUNCTION config_version_bump_fn()`,
		}
	case "mysql":
		statements = []string{
			`DROP TRIGGER IF EXISTS config_version_bump_insert`,
			`DROP TRIGGER IF EXISTS config_version_bump_update`,
			`DROP TRIGGER IF EXISTS config_version_bump_delete`,
			`CREATE TRIGGER config_version_bump_insert AFTER INSERT ON ` + config + ` FOR EACH ROW UPDATE ` + configMeta + ` SET version = version + 1, updated_at = UNIX_TIMESTAMP() WHERE id = 1`,
			`CREATE TRIGGER config_version_bump_update AFTER UPDATE ON ` + config + ` FOR EACH ROW UPDATE ` + configMeta + ` SET version = version + 1, updated_at = UNIX_TIMESTAMP() WHERE id = 1`,
			`CREATE TRIGGER config_version_bump_delete AFTER DELETE ON ` + config + ` FOR EACH ROW UPDATE ` + configMeta + ` SET version = version + 1, updated_at = UNIX_TIMESTAMP() WHERE id = 1`,
		}
	case "mssql":
		config = "dbo." + config
		configMeta = "dbo." + configMeta
		statements = []string{
			`IF OBJECT_ID(N'dbo.config_version_bump', N'TR') IS NOT NULL DROP TRIGGER dbo.config_version_bump`,
			`CREATE TRIGGER dbo.config_version_bump ON ` + config + ` AFTER INSERT, UPDATE, DELETE AS BEGIN SET NOCOUNT ON; UPDATE ` + configMeta + ` SET version = version + 1, updated_at = DATEDIFF_BIG(SECOND, '1970-01-01', SYSUTCDATETIME()) WHERE id = 1; END`,
		}
	default:
		return fmt.Errorf("unsupported remote database driver %q", db.Driver)
	}
	for _, statement := range statements {
		if err := db.ExecWrite(ctx, statement); err != nil {
			return fmt.Errorf("configure config version trigger: %w", err)
		}
	}
	return nil
}

func (db *DB) preserveLegacyRemoteAPITokens(ctx context.Context) error {
	exists, err := db.remoteTableExists(ctx, "api_tokens")
	if err != nil || !exists {
		return err
	}
	columns, err := db.schemaColumns(ctx, "api_tokens")
	if err != nil || columns["owner_id"] || !columns["resource_type"] {
		return err
	}
	legacyExists, err := db.remoteTableExists(ctx, "api_tokens_legacy")
	if err != nil {
		return err
	}
	if legacyExists {
		return fmt.Errorf("both legacy api_tokens and api_tokens_legacy exist; refusing to overwrite token data")
	}
	var query string
	oldTable := DatabaseObjectName(db.Driver, "api_tokens")
	newTable := DatabaseObjectName(db.Driver, "api_tokens_legacy")
	switch db.Driver {
	case "mysql":
		query = "RENAME TABLE " + QuoteDatabaseIdentifier(db.Driver, oldTable) + " TO " + QuoteDatabaseIdentifier(db.Driver, newTable)
	case "mssql":
		query = "EXEC sp_rename N'dbo." + oldTable + "', N'" + newTable + "'"
	default:
		query = "ALTER TABLE " + QuoteDatabaseIdentifier(db.Driver, oldTable) + " RENAME TO " + QuoteDatabaseIdentifier(db.Driver, newTable)
	}
	if err := db.ExecWrite(ctx, query); err != nil {
		return fmt.Errorf("preserve legacy API tokens: %w", err)
	}
	return nil
}

func (db *DB) remoteTableExists(ctx context.Context, table string) (bool, error) {
	table = DatabaseObjectName(db.Driver, table)
	var query string
	switch db.Driver {
	case "postgres":
		query = `SELECT COUNT(*) FROM information_schema.tables WHERE table_schema = current_schema() AND table_name = ?`
	case "mysql":
		query = `SELECT COUNT(*) FROM information_schema.tables WHERE table_schema = DATABASE() AND table_name = ?`
	case "mssql":
		query = `SELECT COUNT(*) FROM INFORMATION_SCHEMA.TABLES WHERE TABLE_SCHEMA = 'dbo' AND TABLE_NAME = ?`
	default:
		return false, fmt.Errorf("unsupported remote database driver %q", db.Driver)
	}
	var count int
	if err := db.Read().QueryRowContext(ctx, query, table).Scan(&count); err != nil {
		return false, err
	}
	return count != 0, nil
}

func (db *DB) ensureRemoteLinkedTokenNameIndex(ctx context.Context) error {
	tokens := QuoteDatabaseIdentifier(db.Driver, DatabaseObjectName(db.Driver, "api_tokens"))
	query := `SELECT 1 FROM ` + tokens + `
		WHERE kind = 'linked' AND name IS NOT NULL
		GROUP BY owner_id, name HAVING COUNT(*) > 1 LIMIT 1`
	if db.Driver == "mssql" {
		query = `SELECT TOP 1 1 FROM ` + tokens + `
			WHERE kind = 'linked' AND name IS NOT NULL
			GROUP BY owner_id, name HAVING COUNT(*) > 1`
	}
	rows, err := db.Read().QueryContext(ctx, query)
	if err != nil {
		return fmt.Errorf("check existing linked-token names: %w", err)
	}
	duplicateNames := rows.Next()
	rowsErr := rows.Err()
	closeErr := rows.Close()
	if rowsErr != nil {
		return fmt.Errorf("read existing linked-token names: %w", rowsErr)
	}
	if closeErr != nil {
		return fmt.Errorf("close linked-token name check: %w", closeErr)
	}
	if duplicateNames {
		return fmt.Errorf("existing API token data contains duplicate linked-token names for an owner; resolve duplicate names without deleting tokens, then restart")
	}
	columns := "owner_id, name"
	if db.Driver == "mysql" {
		columns = "owner_id, kind, name"
	}
	if err := db.ensureRemoteIndex(ctx, "idx_api_tokens_linked_owner_name", "api_tokens", columns, `kind = 'linked' AND name IS NOT NULL`, true); err != nil {
		return fmt.Errorf("create unique linked-token name index: %w", err)
	}
	return nil
}

func (db *DB) ensureRemoteTable(ctx context.Context, table, definition string) error {
	columns, err := splitSQLDefinitions(definition)
	if err != nil {
		return err
	}
	if err := db.ExecWrite(ctx, CreateTableIfNotExists(db.Driver, table, transformRemoteDefinition(db.Driver, columns))); err != nil {
		return err
	}
	if err := db.renameRemoteSchedulerColumns(ctx, table); err != nil {
		return err
	}
	existing, err := db.schemaColumns(ctx, table)
	if err != nil {
		return err
	}
	for _, definition := range columns {
		name, columnDefinition, ok := remoteColumnDefinition(definition)
		if !ok || existing[name] {
			continue
		}
		query := remoteAddColumnSQL(db.Driver, table, name, transformRemoteColumn(db.Driver, name, columnDefinition))
		if err := db.ExecWrite(ctx, query); err != nil && !IsDuplicateColumnError(db.Driver, err) {
			return fmt.Errorf("add %s.%s: %w", table, name, err)
		}
	}
	if db.Driver == "mysql" && table == "api_tokens" && !existing["active_primary_owner"] {
		query := `ALTER TABLE ` + QuoteDatabaseIdentifier(db.Driver, DatabaseObjectName(db.Driver, table)) + ` ADD COLUMN active_primary_owner VARCHAR(255) GENERATED ALWAYS AS (CASE WHEN kind = 'primary' AND revoked_at IS NULL THEN owner_id ELSE NULL END) STORED`
		if err := db.ExecWrite(ctx, query); err != nil && !IsDuplicateColumnError(db.Driver, err) {
			return fmt.Errorf("add api_tokens.active_primary_owner: %w", err)
		}
	}
	return nil
}

func (db *DB) renameRemoteSchedulerColumns(ctx context.Context, table string) error {
	var renames []struct{ oldName, newName string }
	switch table {
	case "scheduler_tasks":
		renames = []struct{ oldName, newName string }{{"task_id", "id"}, {"task_name", "name"}}
	case "scheduler_history":
		renames = []struct{ oldName, newName string }{{"ran_at", "started_at"}}
	default:
		return nil
	}
	databaseTable := DatabaseObjectName(db.Driver, table)
	columns, err := db.schemaColumns(ctx, table)
	if err != nil {
		return err
	}
	for _, rename := range renames {
		if !columns[rename.oldName] || columns[rename.newName] {
			continue
		}
		oldColumn := QuoteDatabaseIdentifier(db.Driver, rename.oldName)
		newColumn := QuoteDatabaseIdentifier(db.Driver, rename.newName)
		var query string
		if db.Driver == "mssql" {
			query = fmt.Sprintf("EXEC sp_rename N'dbo.%s.%s', N'%s', N'COLUMN'", databaseTable, rename.oldName, rename.newName)
		} else {
			query = fmt.Sprintf("ALTER TABLE %s RENAME COLUMN %s TO %s", QuoteDatabaseIdentifier(db.Driver, databaseTable), oldColumn, newColumn)
		}
		if err := db.ExecWrite(ctx, query); err != nil {
			return fmt.Errorf("rename %s.%s to %s: %w", table, rename.oldName, rename.newName, err)
		}
		columns[rename.oldName] = false
		columns[rename.newName] = true
	}
	return nil
}

func (db *DB) ensureRemoteIndex(ctx context.Context, index, table, columns, where string, unique bool) error {
	if db.Driver == "mysql" && index == "idx_api_tokens_primary" {
		columns = "active_primary_owner"
		where = ""
	}
	if db.Driver == "mysql" {
		query, args := DatabaseIndexExistsQuery(db.Driver, table, index)
		var exists int
		if err := db.Read().QueryRowContext(ctx, query, args...).Scan(&exists); err != nil {
			return err
		}
		if exists != 0 {
			return nil
		}
	}
	query := CreateIndexIfNotExists(db.Driver, index, table, quoteRemoteIndexColumns(db.Driver, columns), unique)
	if where != "" && db.Driver != "mysql" {
		query += " WHERE " + where
	}
	if err := db.ExecWrite(ctx, query); err != nil && !IsDuplicateIndexError(db.Driver, err) {
		return err
	}
	return nil
}

func (db *DB) ensureRemoteConfigMeta(ctx context.Context) error {
	var exists int
	meta := QuoteDatabaseIdentifier(db.Driver, DatabaseObjectName(db.Driver, "config_meta"))
	if err := db.Read().QueryRowContext(ctx, `SELECT 1 FROM `+meta+` WHERE id = 1`).Scan(&exists); err == nil {
		return nil
	} else if !errors.Is(err, sql.ErrNoRows) {
		return fmt.Errorf("read config metadata row: %w", err)
	}
	if err := db.insertRemoteConfigMeta(ctx); err != nil {
		return fmt.Errorf("initialize config metadata row: %w", err)
	}
	return nil
}

func (db *DB) insertRemoteConfigMeta(ctx context.Context) error {
	meta := QuoteDatabaseIdentifier(db.Driver, DatabaseObjectName(db.Driver, "config_meta"))
	query := `INSERT INTO ` + meta + ` (id, version) VALUES (1, 1)`
	switch db.Driver {
	case "postgres":
		query += ` ON CONFLICT (id) DO NOTHING`
	case "mysql":
		query = `INSERT IGNORE INTO ` + meta + ` (id, version) VALUES (1, 1)`
	case "mssql":
		query = `IF NOT EXISTS (SELECT 1 FROM dbo.` + meta + ` WITH (UPDLOCK, HOLDLOCK) WHERE id = 1) INSERT INTO dbo.` + meta + ` (id, version) VALUES (1, 1)`
	}
	return db.ExecWrite(ctx, query)
}

func (db *DB) initializeRemoteAppSecrets(ctx context.Context) error {
	secrets := QuoteDatabaseIdentifier(db.Driver, DatabaseObjectName(db.Driver, "app_secrets"))
	return db.Write(ctx, func(tx *sql.Tx) error {
		for name, value := range db.initialAppSecrets {
			if name == "" || value == "" {
				continue
			}
			if err := insertRemoteSecretIfMissing(ctx, tx, db.Driver, name, value); err != nil {
				return fmt.Errorf("import legacy %s: %w", name, err)
			}
		}
		if db.skipGeneratedAppSecrets {
			return nil
		}
		for _, name := range []string{"installation_secret", "cookie_signing_key", "csrf_token_secret"} {
			var exists int
			err := tx.QueryRowContext(ctx, `SELECT 1 FROM `+secrets+` WHERE name = ?`, name).Scan(&exists)
			if err == nil {
				continue
			}
			if !errors.Is(err, sql.ErrNoRows) {
				return fmt.Errorf("check %s: %w", name, err)
			}
			randomValue := make([]byte, 32)
			if _, err := rand.Read(randomValue); err != nil {
				return fmt.Errorf("generate %s: %w", name, err)
			}
			if err := insertRemoteSecretIfMissing(ctx, tx, db.Driver, name, base64.StdEncoding.EncodeToString(randomValue)); err != nil {
				return fmt.Errorf("store %s: %w", name, err)
			}
		}
		return nil
	})
}

func insertRemoteSecretIfMissing(ctx context.Context, tx *sql.Tx, driverName, name, value string) error {
	secrets := QuoteDatabaseIdentifier(driverName, DatabaseObjectName(driverName, "app_secrets"))
	query := `INSERT INTO ` + secrets + ` (name, value, updated_at) VALUES (?, ?, ?)`
	switch driverName {
	case "postgres":
		query += ` ON CONFLICT (name) DO NOTHING`
	case "mysql":
		query = `INSERT IGNORE INTO ` + secrets + ` (name, value, updated_at) VALUES (?, ?, ?)`
	case "mssql":
		query = `IF NOT EXISTS (SELECT 1 FROM dbo.` + secrets + ` WITH (UPDLOCK, HOLDLOCK) WHERE name = ?) INSERT INTO dbo.` + secrets + ` (name, value, updated_at) VALUES (?, ?, ?)`
		_, err := tx.ExecContext(ctx, query, name, name, value, time.Now().UTC().Format(time.RFC3339))
		return err
	}
	_, err := tx.ExecContext(ctx, query, name, value, time.Now().UTC().Format(time.RFC3339))
	return err
}

func (db *DB) remoteColumns(ctx context.Context, table string) (map[string]bool, error) {
	table = DatabaseObjectName(db.Driver, table)
	var query string
	switch db.Driver {
	case "postgres":
		query = `SELECT column_name FROM information_schema.columns WHERE table_schema = current_schema() AND table_name = ?`
	case "mysql":
		query = `SELECT column_name FROM information_schema.columns WHERE table_schema = DATABASE() AND table_name = ?`
	case "mssql":
		query = `SELECT COLUMN_NAME FROM INFORMATION_SCHEMA.COLUMNS WHERE TABLE_SCHEMA = 'dbo' AND TABLE_NAME = ?`
	default:
		return nil, fmt.Errorf("unsupported remote database driver %q", db.Driver)
	}
	rows, err := db.Read().QueryContext(ctx, query, table)
	if err != nil {
		return nil, fmt.Errorf("inspect %s columns: %w", table, err)
	}
	defer func() { _ = rows.Close() }()
	columns := make(map[string]bool)
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			return nil, fmt.Errorf("read %s columns: %w", table, err)
		}
		columns[name] = true
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate %s columns: %w", table, err)
	}
	return columns, nil
}

func remoteAddColumnSQL(driverName, table, column, definition string) string {
	table = DatabaseObjectName(driverName, table)
	tableName := QuoteDatabaseIdentifier(driverName, table)
	columnName := QuoteDatabaseIdentifier(driverName, column)
	if driverName == "mssql" {
		return fmt.Sprintf("IF COL_LENGTH(N'dbo.%s', N'%s') IS NULL ALTER TABLE dbo.%s ADD %s %s", table, column, tableName, columnName, definition)
	}
	query := fmt.Sprintf("ALTER TABLE %s ADD COLUMN %s %s", tableName, columnName, definition)
	if driverName == "postgres" {
		query = fmt.Sprintf("ALTER TABLE %s ADD COLUMN IF NOT EXISTS %s %s", tableName, columnName, definition)
	}
	return query
}

func transformRemoteDefinition(driverName string, definitions []string) string {
	transformed := make([]string, 0, len(definitions))
	for _, definition := range definitions {
		definition = remoteReferences.ReplaceAllStringFunc(definition, func(match string) string {
			parts := remoteReferences.FindStringSubmatch(match)
			return parts[1] + QuoteDatabaseIdentifier(driverName, DatabaseObjectName(driverName, parts[2]))
		})
		if column, body, ok := remoteColumnDefinition(definition); ok {
			transformed = append(transformed, transformRemoteColumn(driverName, column, body))
		} else {
			transformed = append(transformed, transformRemoteTypes(driverName, definition))
		}
	}
	return strings.Join(transformed, ",\n")
}

func transformRemoteColumn(driverName, name, definition string) string {
	definition = remoteIdentity.ReplaceAllStringFunc(definition, func(value string) string {
		switch driverName {
		case "postgres":
			return "BIGSERIAL PRIMARY KEY"
		case "mysql":
			return "BIGINT AUTO_INCREMENT PRIMARY KEY"
		case "mssql":
			return "BIGINT IDENTITY(1,1) PRIMARY KEY"
		default:
			return value
		}
	})
	definition = transformRemoteTypes(driverName, definition)
	if driverName == "mysql" {
		definition = remoteTextDefault.ReplaceAllString(definition, `TEXT NOT NULL DEFAULT ($1)`)
	}
	if (driverName == "mysql" || driverName == "mssql") && (strings.EqualFold(name, "created_at") || strings.EqualFold(name, "updated_at")) && strings.Contains(strings.ToUpper(definition), "DEFAULT CURRENT_TIMESTAMP") && strings.Contains(strings.ToUpper(definition), "TEXT") {
		timestampType := "DATETIME2"
		if driverName == "mysql" {
			timestampType = "DATETIME(6)"
		}
		definition = remoteTextType.ReplaceAllString(definition, timestampType)
	}
	if driverName == "mysql" || driverName == "mssql" {
		indexedText := map[string]bool{
			"id": true, "key": true, "name": true, "session_key": true, "submit_id": true, "event_key": true,
			"category": true, "task_id": true, "query": true, "token_hash": true, "token_prefix": true,
			"owner_id": true, "filename": true, "tracking_id": true, "kind": true, "status": true,
			"scope": true, "type": true, "channel": true, "created_at": true, "current_version": true, "latest_version": true,
			"registrant_name": true, "registrant_org": true, "registrant_email": true, "registrant_country": true,
			"expiry_date": true, "network_range": true, "asn_name": true,
		}
		if indexedText[strings.ToLower(name)] || strings.Contains(strings.ToUpper(definition), "PRIMARY KEY") || strings.Contains(strings.ToUpper(definition), " UNIQUE") {
			indexedType := "NVARCHAR(450)"
			if driverName == "mysql" {
				indexedType = "VARCHAR(255)"
			}
			definition = remoteTextType.ReplaceAllString(definition, indexedType)
		} else {
			longType := "NVARCHAR(MAX)"
			if driverName == "mysql" {
				longType = "LONGTEXT"
			}
			definition = remoteTextType.ReplaceAllString(definition, longType)
		}
	}
	return QuoteDatabaseIdentifier(driverName, name) + " " + definition
}

func quoteRemoteIndexColumns(driverName, columns string) string {
	parts := strings.Split(columns, ",")
	for index, part := range parts {
		parts[index] = QuoteDatabaseIdentifier(driverName, strings.TrimSpace(part))
	}
	return strings.Join(parts, ", ")
}

func transformRemoteTypes(driverName, definition string) string {
	definition = remoteInteger.ReplaceAllString(definition, DatabaseSQLType(driverName, "INTEGER"))
	definition = remoteBlob.ReplaceAllString(definition, DatabaseSQLType(driverName, "BLOB"))
	definition = remoteTimestamp.ReplaceAllString(definition, DatabaseSQLType(driverName, "TIMESTAMP"))
	switch driverName {
	case "postgres":
		definition = remoteSQLiteNow.ReplaceAllString(definition, "DEFAULT (EXTRACT(EPOCH FROM CURRENT_TIMESTAMP)::BIGINT)")
		definition = remoteEmptyBlob.ReplaceAllString(definition, `DEFAULT decode('', 'hex')`)
	case "mysql":
		definition = remoteSQLiteNow.ReplaceAllString(definition, "DEFAULT (UNIX_TIMESTAMP())")
		definition = remoteCurrentTime.ReplaceAllString(definition, "DEFAULT CURRENT_TIMESTAMP(6)")
		definition = remoteEmptyBlob.ReplaceAllString(definition, "DEFAULT (X'')")
	case "mssql":
		definition = remoteSQLiteNow.ReplaceAllString(definition, "DEFAULT (DATEDIFF_BIG(SECOND, '1970-01-01', SYSUTCDATETIME()))")
		definition = remoteEmptyBlob.ReplaceAllString(definition, "DEFAULT 0x")
	}
	return definition
}

func splitSQLDefinitions(definition string) ([]string, error) {
	var parts []string
	start, depth := 0, 0
	var quote byte
	for index := 0; index < len(definition); index++ {
		value := definition[index]
		if quote != 0 {
			if value == quote {
				if index+1 < len(definition) && definition[index+1] == quote {
					index++
				} else {
					quote = 0
				}
			}
			continue
		}
		switch value {
		case '\'', '"', '`':
			quote = value
		case '(':
			depth++
		case ')':
			depth--
			if depth < 0 {
				return nil, fmt.Errorf("invalid schema definition")
			}
		case ',':
			if depth == 0 {
				parts = append(parts, strings.TrimSpace(definition[start:index]))
				start = index + 1
			}
		}
	}
	if depth != 0 || quote != 0 {
		return nil, fmt.Errorf("unterminated schema definition")
	}
	if tail := strings.TrimSpace(definition[start:]); tail != "" {
		parts = append(parts, tail)
	}
	return parts, nil
}

func remoteColumnDefinition(definition string) (string, string, bool) {
	trimmed := strings.TrimSpace(definition)
	upper := strings.ToUpper(trimmed)
	for _, prefix := range []string{"PRIMARY KEY", "UNIQUE", "FOREIGN KEY", "CHECK", "CONSTRAINT"} {
		if strings.HasPrefix(upper, prefix) {
			return "", "", false
		}
	}
	index := strings.IndexAny(trimmed, " \t\r\n")
	if index <= 0 || index == len(trimmed)-1 {
		return "", "", false
	}
	name := strings.Trim(trimmed[:index], "`\"[]")
	body := strings.TrimSpace(trimmed[index+1:])
	return name, body, name != "" && body != ""
}
