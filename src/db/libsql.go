package db

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"fmt"
	"net"
	"net/url"
	"strings"

	"github.com/tursodatabase/libsql-client-go/libsql"
)

// NewLibSQL creates a libsql/Turso remote database connection for server.db.
// libSQL has no embedded/local mode under CGO_ENABLED=0 (PART 10), so cfg.URL
// is required and points at a remote libsql/sqld/Turso server.
func NewLibSQL(ctx context.Context, cfg *DatabaseConfig) (*DB, error) {
	if err := validateLibSQL(cfg); err != nil {
		return nil, err
	}

	database := &DB{
		Driver:                  "libsql",
		initialAppSecrets:       cfg.InitialAppSecrets,
		skipGeneratedAppSecrets: cfg.SkipGeneratedAppSecrets,
	}

	connectorOptions := make([]libsql.Option, 0, 1)
	if cfg.Token != "" {
		connectorOptions = append(connectorOptions, libsql.WithAuthToken(cfg.Token))
	}
	connector, err := libsql.NewConnector(cfg.URL, connectorOptions...)
	if err != nil {
		return nil, fmt.Errorf("open libsql connection: invalid connector configuration")
	}
	serverDB := sql.OpenDB(prefixedLibSQLConnector{
		base:   connector,
		driver: prefixedLibSQLDriver{base: connector.Driver()},
	})

	ConfigurePool(serverDB, cfg.Pool)

	if err := Ping(ctx, serverDB); err != nil {
		_ = serverDB.Close()
		return nil, fmt.Errorf("ping libsql connection: %w", err)
	}

	database.readDB = serverDB
	database.writeDB = serverDB

	// Ensure schema exists (idempotent CREATE TABLE IF NOT EXISTS) — libsql
	// is SQLite wire-compatible, so the same schema statements apply
	// (AI.md PART 10, "Remote Database Updates").
	if err := database.ensureSchema(ctx); err != nil {
		_ = database.Close()
		return nil, fmt.Errorf("ensure schema: %w", err)
	}

	return database, nil
}

// validateLibSQL checks that the config carries a usable remote URL.
func validateLibSQL(cfg *DatabaseConfig) error {
	if cfg == nil {
		return fmt.Errorf("database config is nil")
	}
	if strings.TrimSpace(cfg.URL) == "" {
		return fmt.Errorf("libsql driver requires url: use libsql://host or https://host with the token field")
	}
	parsed, err := url.Parse(cfg.URL)
	if err != nil || parsed.Host == "" || parsed.User != nil {
		return fmt.Errorf("libsql connection URL is invalid; use the URL form")
	}
	if parsed.Scheme != "libsql" && parsed.Scheme != "https" && parsed.Scheme != "http" {
		return fmt.Errorf("libsql connection URL scheme is unsupported")
	}
	if parsed.Scheme == "http" {
		host := parsed.Hostname()
		if ip := net.ParseIP(host); ip != nil {
			if !isPrivateLibSQLAddress(ip) {
				return fmt.Errorf("plain HTTP libSQL is limited to loopback or private hosts")
			}
		} else {
			addresses, err := net.LookupIP(host)
			if err != nil || len(addresses) == 0 {
				return fmt.Errorf("plain HTTP libSQL host must resolve only to loopback or private addresses")
			}
			for _, address := range addresses {
				if !isPrivateLibSQLAddress(address) {
					return fmt.Errorf("plain HTTP libSQL host must resolve only to loopback or private addresses")
				}
			}
		}
	}
	for key := range parsed.Query() {
		switch strings.ToLower(key) {
		case "authtoken", "auth_token", "jwt", "tls":
			return fmt.Errorf("libsql connection URL query parameter %q is not accepted", key)
		}
	}
	return nil
}

func isPrivateLibSQLAddress(address net.IP) bool {
	return address != nil && (address.IsLoopback() || address.IsPrivate())
}

type prefixedLibSQLConnector struct {
	base   driver.Connector
	driver driver.Driver
}

func (c prefixedLibSQLConnector) Connect(ctx context.Context) (driver.Conn, error) {
	conn, err := c.base.Connect(ctx)
	if err != nil {
		return nil, err
	}
	return prefixedLibSQLConn{Conn: conn}, nil
}

func (c prefixedLibSQLConnector) Driver() driver.Driver { return c.driver }
