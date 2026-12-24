package db

import (
	"context"
	"database/sql/driver"
	"io"
	"testing"
)

type captureConnector struct{ conn *captureConn }

func (c captureConnector) Connect(context.Context) (driver.Conn, error) { return c.conn, nil }
func (c captureConnector) Driver() driver.Driver                        { return captureDriver{} }

type captureDriver struct{}

func (captureDriver) Open(string) (driver.Conn, error) { return &captureConn{}, nil }

type captureConn struct{ query string }

func (c *captureConn) Prepare(query string) (driver.Stmt, error) {
	c.query = query
	return captureStmt{}, nil
}
func (*captureConn) Close() error              { return nil }
func (*captureConn) Begin() (driver.Tx, error) { return captureTx{}, nil }
func (c *captureConn) PrepareContext(_ context.Context, query string) (driver.Stmt, error) {
	c.query = query
	return captureStmt{}, nil
}
func (c *captureConn) ExecContext(_ context.Context, query string, _ []driver.NamedValue) (driver.Result, error) {
	c.query = query
	return captureResult{}, nil
}
func (c *captureConn) QueryContext(_ context.Context, query string, _ []driver.NamedValue) (driver.Rows, error) {
	c.query = query
	return captureRows{}, nil
}
func (*captureConn) BeginTx(context.Context, driver.TxOptions) (driver.Tx, error) {
	return captureTx{}, nil
}

type captureStmt struct{}

func (captureStmt) Close() error                               { return nil }
func (captureStmt) NumInput() int                              { return -1 }
func (captureStmt) Exec([]driver.Value) (driver.Result, error) { return captureResult{}, nil }
func (captureStmt) Query([]driver.Value) (driver.Rows, error)  { return captureRows{}, nil }

type captureResult struct{}

func (captureResult) LastInsertId() (int64, error) { return 0, nil }
func (captureResult) RowsAffected() (int64, error) { return 0, nil }

type captureRows struct{}

func (captureRows) Columns() []string         { return nil }
func (captureRows) Close() error              { return nil }
func (captureRows) Next([]driver.Value) error { return io.EOF }

type captureTx struct{}

func (captureTx) Commit() error   { return nil }
func (captureTx) Rollback() error { return nil }

func TestRewritingConnectorConvertsPlaceholdersInDriverCalls(t *testing.T) {
	tests := []struct {
		name    string
		dialect string
		want    string
	}{
		{name: "postgres", dialect: "postgres", want: `SELECT $1, '$2', $2 -- ?`},
		{name: "mssql", dialect: "mssql", want: `SELECT @p1, '$2', @p2 -- ?`},
		{name: "mysql", dialect: "mysql", want: `SELECT ?, '$2', ? -- ?`},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			base := &captureConn{}
			connector := rewritingConnector{base: captureConnector{conn: base}, dialect: test.dialect}
			conn, err := connector.Connect(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			query := `SELECT ?, '$2', ? -- ?`
			if _, err := conn.(driver.ExecerContext).ExecContext(context.Background(), query, nil); err != nil {
				t.Fatal(err)
			}
			if base.query != test.want {
				t.Fatalf("rewritten query = %q, want %q", base.query, test.want)
			}
			if _, err := conn.(driver.ConnPrepareContext).PrepareContext(context.Background(), query); err != nil {
				t.Fatal(err)
			}
			if base.query != test.want {
				t.Fatalf("prepared query = %q, want %q", base.query, test.want)
			}
		})
	}
}

func TestRemoteConnectorsParseDocumentedForms(t *testing.T) {
	tests := []struct {
		name string
		open func() (driver.Connector, error)
	}{
		{name: "postgres", open: func() (driver.Connector, error) {
			return newPostgresConnector("postgresql://app:secret@localhost:5432/app?sslmode=disable")
		}},
		{name: "mysql", open: func() (driver.Connector, error) {
			return newMySQLConnector("app:secret@tcp(localhost:3306)/app?tls=false")
		}},
		{name: "mssql", open: func() (driver.Connector, error) {
			return newMSSQLConnector("sqlserver://app:secret@localhost:1433?database=app&encrypt=disable")
		}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			connector, err := test.open()
			if err != nil {
				t.Fatalf("parse documented connection form: %v", err)
			}
			if connector == nil {
				t.Fatal("connector is nil")
			}
		})
	}
}

func TestMySQLTimestampCompatibilityByServerVersion(t *testing.T) {
	tests := []struct {
		version string
		want    bool
	}{
		{"8.0.27", false},
		{"8.0.28-log", true},
		{"8.4.1", true},
		{"5.5.5-10.11.6-MariaDB", false},
		{"5.5.5-11.5.0-MariaDB", true},
		{"unknown", false},
	}
	for _, test := range tests {
		if got := mysqlSupportsPost2038Timestamp(test.version); got != test.want {
			t.Errorf("mysqlSupportsPost2038Timestamp(%q) = %t, want %t", test.version, got, test.want)
		}
	}
	if got, want := rewriteDatabaseSQL("SELECT strftime('%s','now')", "mysql", false, 1700000000), "SELECT 1700000000"; got != want {
		t.Errorf("legacy MySQL timestamp rewrite = %q, want %q", got, want)
	}
}
