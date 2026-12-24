package db

import (
	"errors"
	"fmt"
	"reflect"
	"regexp"
	"strconv"
	"strings"
	"time"
)

var (
	sqliteNowPattern = regexp.MustCompile(`(?i)strftime\s*\(\s*'%s'\s*,\s*'now'\s*\)`)
	excludedColumn   = regexp.MustCompile(`(?i)\bexcluded\s*\.\s*([a-z_][a-z0-9_]*)`)
)

// RewriteSQLPlaceholders rewrites positional placeholders for the selected SQL driver.
func RewriteSQLPlaceholders(query, driverName string) string {
	driverName = sqlDialectName(driverName)
	if driverName != "pgx" && driverName != "sqlserver" {
		return query
	}
	var output strings.Builder
	output.Grow(len(query) + 16)
	placeholder := 0
	for index := 0; index < len(query); {
		if query[index] == '-' && index+1 < len(query) && query[index+1] == '-' {
			end := index + 2
			for end < len(query) && query[end] != '\n' {
				end++
			}
			output.WriteString(query[index:end])
			index = end
			continue
		}
		if query[index] == '/' && index+1 < len(query) && query[index+1] == '*' {
			end := index + 2
			for end+1 < len(query) && query[end:end+2] != "*/" {
				end++
			}
			if end+1 < len(query) {
				end += 2
			} else {
				end = len(query)
			}
			output.WriteString(query[index:end])
			index = end
			continue
		}
		if query[index] == '\'' || query[index] == '"' || query[index] == '`' || query[index] == '[' {
			end := quotedSQLTokenEnd(query, index)
			output.WriteString(query[index:end])
			index = end
			continue
		}
		if driverName == "mysql" && query[index] == '#' {
			end := index + 1
			for end < len(query) && query[end] != '\n' {
				end++
			}
			output.WriteString(query[index:end])
			index = end
			continue
		}
		if driverName == "pgx" && query[index] == '$' {
			if end, ok := dollarQuotedTokenEnd(query, index); ok {
				output.WriteString(query[index:end])
				index = end
				continue
			}
		}
		if query[index] == '?' {
			placeholder++
			if driverName == "pgx" {
				output.WriteByte('$')
			} else {
				output.WriteString("@p")
			}
			output.WriteString(itoa(placeholder))
			index++
			continue
		}
		output.WriteByte(query[index])
		index++
	}
	return output.String()
}

// RewriteDatabaseSQL rewrites portable SQLite runtime syntax for remote SQL drivers.
func RewriteDatabaseSQL(query, driverName string) string {
	return rewriteDatabaseSQL(query, driverName, true, time.Now().Unix())
}

func rewriteDatabaseSQL(query, driverName string, mysqlTimestampFunction bool, now int64) string {
	driverName = sqlDialectName(driverName)
	if driverName == "sqlite" || driverName == "libsql" {
		return query
	}
	if driverName == "mysql" && !mysqlTimestampFunction {
		query = sqliteNowPattern.ReplaceAllString(query, strconv.FormatInt(now, 10))
	} else {
		query = rewriteSQLiteNow(query, driverName)
	}
	if rewritten, ok := rewriteInsertOrIgnore(query, driverName); ok {
		return rewritten
	}
	insert, ok := parseConflictInsert(query)
	if !ok {
		return query
	}
	switch driverName {
	case "pgx":
		return query
	case "mysql":
		return rewriteMySQLConflictInsert(query, insert)
	case "sqlserver":
		if rewritten, err := rewriteMSSQLConflictInsert(insert); err == nil {
			return rewritten
		}
	}
	return query
}

func rewriteSQLiteNow(query, driverName string) string {
	replacement := ""
	switch driverName {
	case "pgx":
		replacement = "EXTRACT(EPOCH FROM CURRENT_TIMESTAMP)::BIGINT"
	case "mysql":
		replacement = "UNIX_TIMESTAMP()"
	case "sqlserver":
		replacement = "DATEDIFF_BIG(SECOND, '1970-01-01T00:00:00', SYSUTCDATETIME())"
	}
	if replacement == "" {
		return query
	}
	return sqliteNowPattern.ReplaceAllString(query, replacement)
}

func rewriteInsertOrIgnore(query, driverName string) (string, bool) {
	trimmed := strings.TrimSpace(query)
	if !strings.HasPrefix(strings.ToUpper(trimmed), "INSERT OR IGNORE INTO ") {
		return query, false
	}
	switch driverName {
	case "pgx":
		semicolon := strings.HasSuffix(trimmed, ";")
		statement := strings.TrimSpace(trimmed[len("INSERT OR IGNORE"):])
		statement = strings.TrimSpace(strings.TrimSuffix(statement, ";"))
		statement = "INSERT " + statement + " ON CONFLICT DO NOTHING"
		if semicolon {
			statement += ";"
		}
		return statement, true
	case "mysql":
		return "INSERT IGNORE" + trimmed[len("INSERT OR IGNORE"):], true
	default:
		return query, false
	}
}

type conflictInsert struct {
	original  string
	conflict  int
	table     string
	columns   []string
	values    []string
	conflicts []string
	action    string
	updates   []string
}

func parseConflictInsert(query string) (conflictInsert, bool) {
	insert := conflictInsert{original: query}
	trimmed := strings.TrimSpace(query)
	upper := strings.ToUpper(trimmed)
	if !strings.HasPrefix(upper, "INSERT INTO ") {
		return insert, false
	}
	index := len("INSERT INTO ")
	for index < len(trimmed) && trimmed[index] != '(' && !isSpace(trimmed[index]) {
		index++
	}
	if index >= len(trimmed) || trimmed[index] != '(' {
		return insert, false
	}
	insert.table = trimmed[len("INSERT INTO "):index]
	columnsEnd, ok := matchingParen(trimmed, index)
	if !ok {
		return insert, false
	}
	insert.columns = splitSQLList(trimmed[index+1 : columnsEnd])
	index = skipSQLSpace(trimmed, columnsEnd+1)
	if !strings.HasPrefix(strings.ToUpper(trimmed[index:]), "VALUES") {
		return insert, false
	}
	index = skipSQLSpace(trimmed, index+len("VALUES"))
	if index >= len(trimmed) || trimmed[index] != '(' {
		return insert, false
	}
	valuesEnd, ok := matchingParen(trimmed, index)
	if !ok {
		return insert, false
	}
	insert.values = splitSQLList(trimmed[index+1 : valuesEnd])
	if len(insert.values) != len(insert.columns) {
		return insert, false
	}
	index = skipSQLSpace(trimmed, valuesEnd+1)
	if !strings.HasPrefix(strings.ToUpper(trimmed[index:]), "ON CONFLICT") {
		return insert, false
	}
	insert.conflict = len(query) - len(trimmed) + index
	index += len("ON CONFLICT")
	index = skipSQLSpace(trimmed, index)
	if index >= len(trimmed) || trimmed[index] != '(' {
		return insert, false
	}
	conflictEnd, ok := matchingParen(trimmed, index)
	if !ok {
		return insert, false
	}
	insert.conflicts = splitSQLList(trimmed[index+1 : conflictEnd])
	index = skipSQLSpace(trimmed, conflictEnd+1)
	if !strings.HasPrefix(strings.ToUpper(trimmed[index:]), "DO ") {
		return insert, false
	}
	index = skipSQLSpace(trimmed, index+len("DO"))
	if strings.EqualFold(trimmed[index:], "NOTHING") || strings.EqualFold(strings.TrimSuffix(trimmed[index:], ";"), "NOTHING") {
		insert.action = "nothing"
		return insert, true
	}
	if !strings.HasPrefix(strings.ToUpper(trimmed[index:]), "UPDATE SET ") {
		return insert, false
	}
	insert.action = "update"
	updateText := strings.TrimSpace(trimmed[index+len("UPDATE SET "):])
	updateText = strings.TrimSuffix(updateText, ";")
	insert.updates = splitSQLList(updateText)
	if len(insert.updates) == 0 {
		return insert, false
	}
	return insert, true
}

func rewriteMySQLConflictInsert(query string, insert conflictInsert) string {
	if insert.conflict <= 0 || insert.conflict >= len(query) {
		return query
	}
	insertPart := strings.TrimSpace(strings.TrimSuffix(query[:insert.conflict], ";"))
	if insert.action == "nothing" {
		return "INSERT IGNORE INTO" + insertPart[len("INSERT INTO"):]
	}
	insertPart = "INSERT INTO" + insertPart[len("INSERT INTO"):]
	assignments := make([]string, 0, len(insert.updates))
	for _, assignment := range insert.updates {
		left, right, ok := splitSQLAssignment(assignment)
		if !ok {
			return query
		}
		right = excludedColumn.ReplaceAllString(right, "VALUES($1)")
		assignments = append(assignments, left+"="+right)
	}
	return insertPart + " ON DUPLICATE KEY UPDATE " + strings.Join(assignments, ",")
}

func rewriteMSSQLConflictInsert(insert conflictInsert) (string, error) {
	if len(insert.columns) == 0 || len(insert.values) != len(insert.columns) || len(insert.conflicts) == 0 {
		return "", fmt.Errorf("conflict insert does not have explicit columns and values")
	}
	columnNames := make(map[string]string, len(insert.columns))
	for _, column := range insert.columns {
		columnNames[strings.ToLower(unquoteSQLIdentifier(column))] = column
	}
	for _, conflict := range insert.conflicts {
		if _, ok := columnNames[strings.ToLower(unquoteSQLIdentifier(conflict))]; !ok {
			return "", fmt.Errorf("conflict target is not an inserted column")
		}
	}
	var output strings.Builder
	output.WriteString("MERGE ")
	output.WriteString(insert.table)
	output.WriteString(" WITH (HOLDLOCK) AS target USING (SELECT ")
	for index, value := range insert.values {
		if index > 0 {
			output.WriteString(", ")
		}
		output.WriteString(value)
		output.WriteString(" AS ")
		output.WriteString(QuoteDatabaseIdentifier("sqlserver", unquoteSQLIdentifier(insert.columns[index])))
	}
	output.WriteString(") AS source ON ")
	for index, conflict := range insert.conflicts {
		if index > 0 {
			output.WriteString(" AND ")
		}
		column := QuoteDatabaseIdentifier("sqlserver", unquoteSQLIdentifier(conflict))
		output.WriteString("target.")
		output.WriteString(column)
		output.WriteString(" = source.")
		output.WriteString(column)
	}
	if insert.action == "update" {
		output.WriteString(" WHEN MATCHED THEN UPDATE SET ")
		for index, assignment := range insert.updates {
			left, right, ok := splitSQLAssignment(assignment)
			if !ok {
				return "", fmt.Errorf("invalid upsert assignment")
			}
			if index > 0 {
				output.WriteString(", ")
			}
			output.WriteString("target.")
			output.WriteString(QuoteDatabaseIdentifier("sqlserver", unquoteSQLIdentifier(left)))
			output.WriteString(" = ")
			output.WriteString(excludedColumn.ReplaceAllStringFunc(right, func(match string) string {
				parts := excludedColumn.FindStringSubmatch(match)
				return "source." + QuoteDatabaseIdentifier("sqlserver", parts[1])
			}))
		}
	}
	output.WriteString(" WHEN NOT MATCHED THEN INSERT (")
	for index, column := range insert.columns {
		if index > 0 {
			output.WriteString(", ")
		}
		output.WriteString(QuoteDatabaseIdentifier("sqlserver", unquoteSQLIdentifier(column)))
	}
	output.WriteString(") VALUES (")
	for index, column := range insert.columns {
		if index > 0 {
			output.WriteString(", ")
		}
		output.WriteString("source.")
		output.WriteString(QuoteDatabaseIdentifier("sqlserver", unquoteSQLIdentifier(column)))
	}
	output.WriteString(");")
	return output.String(), nil
}

func matchingParen(query string, start int) (int, bool) {
	depth := 0
	for index := start; index < len(query); {
		if query[index] == '\'' || query[index] == '"' || query[index] == '`' || query[index] == '[' {
			index = quotedSQLTokenEnd(query, index)
			continue
		}
		switch query[index] {
		case '(':
			depth++
		case ')':
			depth--
			if depth == 0 {
				return index, true
			}
		}
		index++
	}
	return 0, false
}

func splitSQLList(value string) []string {
	var parts []string
	start := 0
	depth := 0
	for index := 0; index < len(value); {
		if value[index] == '\'' || value[index] == '"' || value[index] == '`' || value[index] == '[' {
			index = quotedSQLTokenEnd(value, index)
			continue
		}
		switch value[index] {
		case '(':
			depth++
		case ')':
			depth--
		case ',':
			if depth == 0 {
				parts = append(parts, strings.TrimSpace(value[start:index]))
				start = index + 1
			}
		}
		index++
	}
	if last := strings.TrimSpace(value[start:]); last != "" {
		parts = append(parts, last)
	}
	return parts
}

func splitSQLAssignment(value string) (string, string, bool) {
	for index := 0; index < len(value); {
		if value[index] == '\'' || value[index] == '"' || value[index] == '`' || value[index] == '[' {
			index = quotedSQLTokenEnd(value, index)
			continue
		}
		if value[index] == '=' {
			left, right := strings.TrimSpace(value[:index]), strings.TrimSpace(value[index+1:])
			return left, right, left != "" && right != ""
		}
		index++
	}
	return "", "", false
}

func unquoteSQLIdentifier(identifier string) string {
	identifier = strings.TrimSpace(identifier)
	if len(identifier) < 2 {
		return identifier
	}
	first, last := identifier[0], identifier[len(identifier)-1]
	if first == '[' && last == ']' {
		return strings.ReplaceAll(identifier[1:len(identifier)-1], "]]", "]")
	}
	if (first == '`' || first == '"') && last == first {
		return strings.ReplaceAll(identifier[1:len(identifier)-1], string([]byte{first, first}), string(first))
	}
	return identifier
}

func isSpace(value byte) bool {
	return value == ' ' || value == '\t' || value == '\r' || value == '\n'
}

func skipSQLSpace(query string, index int) int {
	for index < len(query) && isSpace(query[index]) {
		index++
	}
	return index
}

func quotedSQLTokenEnd(query string, start int) int {
	open := query[start]
	close := open
	if open == '[' {
		close = ']'
	}
	for index := start + 1; index < len(query); index++ {
		if query[index] == '\\' && open == '\'' && index+1 < len(query) {
			index++
			continue
		}
		if query[index] != close {
			continue
		}
		if index+1 < len(query) && query[index+1] == close {
			index++
			continue
		}
		return index + 1
	}
	return len(query)
}

func dollarQuotedTokenEnd(query string, start int) (int, bool) {
	endTag := start + 1
	for endTag < len(query) && (query[endTag] == '_' || query[endTag] >= 'a' && query[endTag] <= 'z' || query[endTag] >= 'A' && query[endTag] <= 'Z' || query[endTag] >= '0' && query[endTag] <= '9') {
		endTag++
	}
	if endTag >= len(query) || query[endTag] != '$' {
		return 0, false
	}
	tag := query[start : endTag+1]
	end := strings.Index(query[endTag+1:], tag)
	if end < 0 {
		return len(query), true
	}
	return endTag + 1 + end + len(tag), true
}

// DatabaseSQLType maps a portable schema type to the selected database type.
func DatabaseSQLType(driverName, portableType string) string {
	driverName = sqlDialectName(driverName)
	typeName := strings.ToUpper(strings.TrimSpace(portableType))
	switch driverName {
	case "pgx":
		switch typeName {
		case "INTEGER":
			return "BIGINT"
		case "BLOB":
			return "BYTEA"
		case "BOOLEAN":
			return "BOOLEAN"
		case "TIMESTAMP":
			return "TIMESTAMPTZ"
		}
	case "mysql":
		switch typeName {
		case "INTEGER":
			return "BIGINT"
		case "BLOB":
			return "LONGBLOB"
		case "BOOLEAN":
			return "BOOLEAN"
		case "TIMESTAMP":
			return "DATETIME(6)"
		}
	case "sqlserver":
		switch typeName {
		case "INTEGER":
			return "BIGINT"
		case "BLOB":
			return "VARBINARY(MAX)"
		case "BOOLEAN":
			return "BIT"
		case "TIMESTAMP":
			return "DATETIME2"
		}
	}
	return portableType
}

// QuoteDatabaseIdentifier quotes one identifier for the selected SQL driver.
func QuoteDatabaseIdentifier(driverName, identifier string) string {
	switch sqlDialectName(driverName) {
	case "mysql":
		return "`" + strings.ReplaceAll(identifier, "`", "``") + "`"
	case "sqlserver":
		return "[" + strings.ReplaceAll(identifier, "]", "]]") + "]"
	default:
		return `"` + strings.ReplaceAll(identifier, `"`, `""`) + `"`
	}
}

// CreateTableIfNotExists returns an idempotent table-creation statement.
func CreateTableIfNotExists(driverName, tableName, definition string) string {
	driverName = sqlDialectName(driverName)
	tableName = DatabaseObjectName(driverName, tableName)
	if driverName == "sqlserver" {
		objectName := strings.ReplaceAll(tableName, "'", "''")
		return "IF OBJECT_ID(N'dbo." + objectName + "', N'U') IS NULL CREATE TABLE dbo." + QuoteDatabaseIdentifier(driverName, tableName) + " (" + definition + ")"
	}
	return "CREATE TABLE IF NOT EXISTS " + QuoteDatabaseIdentifier(driverName, tableName) + " (" + definition + ")"
}

// CreateIndexIfNotExists returns an idempotent index-creation statement.
// MySQL uses DatabaseIndexExistsQuery before executing its plain CREATE INDEX.
func CreateIndexIfNotExists(driverName, indexName, tableName, columns string, unique bool) string {
	driverName = sqlDialectName(driverName)
	indexName = DatabaseObjectName(driverName, indexName)
	tableName = DatabaseObjectName(driverName, tableName)
	create := "CREATE INDEX IF NOT EXISTS "
	if unique {
		create = "CREATE UNIQUE INDEX IF NOT EXISTS "
	}
	if driverName == "sqlserver" {
		name := strings.ReplaceAll(indexName, "'", "''")
		prefix := "CREATE INDEX "
		if unique {
			prefix = "CREATE UNIQUE INDEX "
		}
		return "IF NOT EXISTS (SELECT 1 FROM sys.indexes WHERE name = N'" + name + "' AND object_id = OBJECT_ID(N'dbo." + strings.ReplaceAll(tableName, "'", "''") + "')) " + prefix + QuoteDatabaseIdentifier(driverName, indexName) + " ON dbo." + QuoteDatabaseIdentifier(driverName, tableName) + " (" + columns + ")"
	}
	if driverName == "mysql" {
		create = "CREATE INDEX "
		if unique {
			create = "CREATE UNIQUE INDEX "
		}
	}
	return create + QuoteDatabaseIdentifier(driverName, indexName) + " ON " + QuoteDatabaseIdentifier(driverName, tableName) + " (" + columns + ")"
}

// DatabaseIndexExistsQuery returns a schema-safe index lookup and its arguments.
func DatabaseIndexExistsQuery(driverName, tableName, indexName string) (string, []any) {
	driverName = sqlDialectName(driverName)
	tableName = DatabaseObjectName(driverName, tableName)
	indexName = DatabaseObjectName(driverName, indexName)
	switch driverName {
	case "mysql":
		return `SELECT COUNT(*) FROM information_schema.statistics WHERE table_schema = DATABASE() AND table_name = ? AND index_name = ?`, []any{tableName, indexName}
	case "pgx":
		return `SELECT COUNT(*) FROM pg_indexes WHERE schemaname = current_schema() AND tablename = ? AND indexname = ?`, []any{tableName, indexName}
	case "sqlserver":
		return `SELECT COUNT(*) FROM sys.indexes WHERE name = ? AND object_id = OBJECT_ID(?)`, []any{indexName, "dbo." + tableName}
	default:
		return `SELECT COUNT(*) FROM sqlite_master WHERE type = 'index' AND name = ? AND tbl_name = ?`, []any{indexName, tableName}
	}
}

// IsDuplicateColumnError reports a driver's typed duplicate-column signal.
func IsDuplicateColumnError(driverName string, err error) bool {
	if err == nil {
		return false
	}
	switch sqlDialectName(driverName) {
	case "sqlite", "libsql":
		message := strings.ToLower(err.Error())
		return strings.Contains(message, "duplicate column name") || strings.Contains(message, "duplicate column")
	case "pgx":
		if state, ok := sqlState(err); ok {
			return state == "42701"
		}
	case "mysql":
		if number, ok := numericErrorField(err, "Number"); ok {
			return number == 1060
		}
	case "sqlserver":
		if number, ok := numericErrorField(err, "Number"); ok {
			return number == 2705
		}
	}
	return false
}

// IsDuplicateIndexError reports a driver's typed duplicate-index signal.
func IsDuplicateIndexError(driverName string, err error) bool {
	if err == nil {
		return false
	}
	switch sqlDialectName(driverName) {
	case "sqlite", "libsql":
		message := strings.ToLower(err.Error())
		return strings.Contains(message, "index ") && strings.Contains(message, " already exists")
	case "pgx":
		if state, ok := sqlState(err); ok {
			return state == "42P07"
		}
	case "mysql":
		if number, ok := numericErrorField(err, "Number"); ok {
			return number == 1061
		}
	case "sqlserver":
		if number, ok := numericErrorField(err, "Number"); ok {
			return number == 1913
		}
	}
	return false
}

func sqlState(err error) (string, bool) {
	for err != nil {
		if stateError, ok := err.(interface{ SQLState() string }); ok {
			return stateError.SQLState(), true
		}
		err = errors.Unwrap(err)
	}
	return "", false
}

func sqlDialectName(driverName string) string {
	switch strings.ToLower(strings.TrimSpace(driverName)) {
	case "sqlite", "sqlite2", "sqlite3", "file":
		return "sqlite"
	case "libsql", "turso":
		return "libsql"
	case "postgres", "pgsql", "postgresql", "pgx":
		return "pgx"
	case "mysql", "mariadb":
		return "mysql"
	case "mssql", "sqlserver":
		return "sqlserver"
	default:
		return strings.ToLower(strings.TrimSpace(driverName))
	}
}

func numericErrorField(err error, name string) (uint64, bool) {
	for err != nil {
		value := reflect.ValueOf(err)
		if value.Kind() == reflect.Pointer && !value.IsNil() {
			value = value.Elem()
		}
		if value.IsValid() && value.Kind() == reflect.Struct {
			field := value.FieldByName(name)
			if field.IsValid() {
				switch field.Kind() {
				case reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64:
					return field.Uint(), true
				case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
					if field.Int() >= 0 {
						return uint64(field.Int()), true
					}
				}
			}
		}
		err = errors.Unwrap(err)
	}
	return 0, false
}

func itoa(value int) string {
	if value == 0 {
		return "0"
	}
	var buffer [20]byte
	index := len(buffer)
	for value > 0 {
		index--
		buffer[index] = byte('0' + value%10)
		value /= 10
	}
	return string(buffer[index:])
}
