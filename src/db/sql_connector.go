package db

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"database/sql"
	"database/sql/driver"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	mysql "github.com/go-sql-driver/mysql"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/stdlib"
	mssql "github.com/microsoft/go-mssqldb"
	"github.com/microsoft/go-mssqldb/msdsn"
)

type rewritingConnector struct {
	base               driver.Connector
	dialect            string
	detectMySQLVersion bool
}

func (c rewritingConnector) Connect(ctx context.Context) (driver.Conn, error) {
	conn, err := c.base.Connect(ctx)
	if err != nil {
		return nil, err
	}
	mysqlTimestampFunction := true
	if c.detectMySQLVersion {
		version, versionErr := mysqlServerVersion(ctx, conn)
		if versionErr != nil {
			_ = conn.Close()
			return nil, versionErr
		}
		mysqlTimestampFunction = mysqlSupportsPost2038Timestamp(version)
	}
	return rewritingConn{Conn: conn, dialect: c.dialect, mysqlTimestampFunction: mysqlTimestampFunction}, nil
}

func (c rewritingConnector) Driver() driver.Driver {
	return c.base.Driver()
}

type rewritingConn struct {
	driver.Conn
	dialect                string
	mysqlTimestampFunction bool
}

func (c rewritingConn) Prepare(query string) (driver.Stmt, error) {
	return c.Conn.Prepare(rewriteDriverQueryWithCapabilities(query, c.dialect, c.mysqlTimestampFunction))
}

func (c rewritingConn) PrepareContext(ctx context.Context, query string) (driver.Stmt, error) {
	query = rewriteDriverQueryWithCapabilities(query, c.dialect, c.mysqlTimestampFunction)
	if conn, ok := c.Conn.(driver.ConnPrepareContext); ok {
		return conn.PrepareContext(ctx, query)
	}
	return c.Conn.Prepare(query)
}

func (c rewritingConn) BeginTx(ctx context.Context, options driver.TxOptions) (driver.Tx, error) {
	conn, ok := c.Conn.(driver.ConnBeginTx)
	if !ok {
		return nil, errors.New("database driver does not support transaction options")
	}
	return conn.BeginTx(ctx, options)
}

func (c rewritingConn) ExecContext(ctx context.Context, query string, args []driver.NamedValue) (driver.Result, error) {
	conn, ok := c.Conn.(driver.ExecerContext)
	if !ok {
		return nil, driver.ErrSkip
	}
	return conn.ExecContext(ctx, rewriteDriverQueryWithCapabilities(query, c.dialect, c.mysqlTimestampFunction), args)
}

func (c rewritingConn) QueryContext(ctx context.Context, query string, args []driver.NamedValue) (driver.Rows, error) {
	conn, ok := c.Conn.(driver.QueryerContext)
	if !ok {
		return nil, driver.ErrSkip
	}
	return conn.QueryContext(ctx, rewriteDriverQueryWithCapabilities(query, c.dialect, c.mysqlTimestampFunction), args)
}

func rewriteDriverQueryWithCapabilities(query, dialect string, mysqlTimestampFunction bool) string {
	return RewriteSQLPlaceholders(rewriteDatabaseSQL(query, dialect, mysqlTimestampFunction, time.Now().Unix()), dialect)
}

var databaseVersionPattern = regexp.MustCompile(`(\d+)\.(\d+)\.(\d+)`)

func mysqlServerVersion(ctx context.Context, conn driver.Conn) (string, error) {
	queryer, ok := conn.(driver.QueryerContext)
	if !ok {
		return "", errors.New("MySQL driver does not support server version detection")
	}
	rows, err := queryer.QueryContext(ctx, "SELECT VERSION()", nil)
	if err != nil {
		return "", fmt.Errorf("detect MySQL server version: %w", err)
	}
	defer rows.Close()
	values := make([]driver.Value, len(rows.Columns()))
	if err := rows.Next(values); err != nil {
		return "", fmt.Errorf("read MySQL server version: %w", err)
	}
	if len(values) != 1 {
		return "", errors.New("MySQL server returned an invalid version response")
	}
	switch value := values[0].(type) {
	case string:
		return value, nil
	case []byte:
		return string(value), nil
	default:
		return "", errors.New("MySQL server returned an invalid version value")
	}
}

func mysqlSupportsPost2038Timestamp(version string) bool {
	matches := databaseVersionPattern.FindAllStringSubmatch(version, -1)
	if len(matches) == 0 {
		return false
	}
	mariaDB := strings.Contains(strings.ToLower(version), "mariadb")
	match := matches[0]
	if mariaDB {
		match = matches[len(matches)-1]
	}
	major, _ := strconv.Atoi(match[1])
	minor, _ := strconv.Atoi(match[2])
	patch, _ := strconv.Atoi(match[3])
	if mariaDB {
		return major > 11 || (major == 11 && (minor > 5 || (minor == 5 && patch >= 0)))
	}
	return major > 8 || (major == 8 && (minor > 0 || (minor == 0 && patch >= 28)))
}

func (c rewritingConn) Ping(ctx context.Context) error {
	if conn, ok := c.Conn.(driver.Pinger); ok {
		return conn.Ping(ctx)
	}
	return nil
}

func (c rewritingConn) CheckNamedValue(value *driver.NamedValue) error {
	if conn, ok := c.Conn.(driver.NamedValueChecker); ok {
		return conn.CheckNamedValue(value)
	}
	return driver.ErrSkip
}

func (c rewritingConn) ResetSession(ctx context.Context) error {
	if conn, ok := c.Conn.(driver.SessionResetter); ok {
		return conn.ResetSession(ctx)
	}
	return nil
}

func (c rewritingConn) IsValid() bool {
	if conn, ok := c.Conn.(driver.Validator); ok {
		return conn.IsValid()
	}
	return true
}

func newPostgresConnector(dsn string) (driver.Connector, error) {
	return newPostgresConnectorWithConfig(dsn, nil)
}

func newPostgresConnectorWithConfig(dsn string, databaseConfig *DatabaseConfig) (driver.Connector, error) {
	config, err := pgx.ParseConfig(dsn)
	if err != nil {
		return nil, fmt.Errorf("invalid PostgreSQL connection settings")
	}
	if databaseConfig != nil {
		effective := *databaseConfig
		if hasConnectionOption(dsn, "sslmode") {
			if mode := connectionOption(dsn, "sslmode"); mode != "" {
				effective.SSLMode = mode
			}
		}
		if strings.EqualFold(effective.SSLMode, "require") && effective.SSLCA != "" {
			effective.SSLMode = "verify-ca"
		}
		if effective.SSLMode == "disable" {
			config.TLSConfig = nil
		} else if effective.SSLMode == "require" || effective.SSLMode == "prefer" {
			config.TLSConfig = &tls.Config{MinVersion: tls.VersionTLS12, InsecureSkipVerify: true}
		}
		if effective.SSLCA != "" || effective.SSLCert != "" || effective.SSLKey != "" || effective.SSLMode == "verify-full" || effective.SSLMode == "verify-ca" {
			tlsConfig, tlsErr := databaseTLSConfig(&effective, config.Host)
			if tlsErr != nil {
				return nil, tlsErr
			}
			config.TLSConfig = tlsConfig
		}
	}
	return rewritingConnector{base: stdlib.GetConnector(*config), dialect: "postgres"}, nil
}

func newMySQLConnector(dsn string) (driver.Connector, error) {
	return newMySQLConnectorWithConfig(dsn, nil)
}

func newMySQLConnectorWithConfig(dsn string, databaseConfig *DatabaseConfig) (driver.Connector, error) {
	if strings.HasPrefix(strings.ToLower(dsn), "mysql://") || strings.HasPrefix(strings.ToLower(dsn), "mariadb://") {
		parsed, err := url.Parse(dsn)
		if err != nil || parsed.Hostname() == "" {
			return nil, fmt.Errorf("invalid MySQL connection settings")
		}
		config := mysql.NewConfig()
		config.Net = "tcp"
		port := parsed.Port()
		if port == "" {
			port = "3306"
		}
		config.Addr = net.JoinHostPort(parsed.Hostname(), port)
		config.DBName = strings.TrimPrefix(parsed.Path, "/")
		if parsed.User != nil {
			config.User = parsed.User.Username()
			config.Passwd, _ = parsed.User.Password()
		}
		query := parsed.Query()
		if socket := query.Get("unix_socket"); socket != "" {
			config.Net = "unix"
			config.Addr = socket
		}
		for key, values := range query {
			switch strings.ToLower(key) {
			case "tls", "ssl", "ssl_ca", "ssl_cert", "ssl_key", "unix_socket":
			default:
				if len(values) > 0 {
					config.Params[key] = values[len(values)-1]
				}
			}
		}
		mode := mysqlURLTLSMode(query)
		if databaseConfig != nil && mode == "" {
			mode = databaseConfig.SSLMode
			if mode == "" && databaseConfig.SSLCA != "" {
				mode = "verify-full"
			} else if mode == "" && databaseConfig.SSLCert != "" {
				mode = "require"
			}
		}
		if mode != "" && mode != "disable" {
			if databaseConfig != nil {
				effective := *databaseConfig
				effective.SSLMode = mode
				tlsConfig, tlsErr := databaseTLSConfig(&effective, parsed.Hostname())
				if tlsErr != nil {
					return nil, tlsErr
				}
				config.TLS = tlsConfig
				config.AllowFallbackToPlaintext = mode == "prefer"
			} else {
				config.TLSConfig = mysqlTLSOption(mode)
			}
		}
		connector, err := mysql.NewConnector(config)
		if err != nil {
			return nil, fmt.Errorf("invalid MySQL connection settings")
		}
		return rewritingConnector{base: connector, dialect: "mysql", detectMySQLVersion: true}, nil
	}
	config, err := mysql.ParseDSN(dsn)
	if err != nil {
		return nil, fmt.Errorf("invalid MySQL connection settings")
	}
	if databaseConfig != nil && (databaseConfig.SSLCA != "" || databaseConfig.SSLCert != "" || databaseConfig.SSLKey != "") {
		host, _, _ := net.SplitHostPort(config.Addr)
		tlsConfig, tlsErr := databaseTLSConfig(databaseConfig, host)
		if tlsErr != nil {
			return nil, tlsErr
		}
		config.TLS = tlsConfig
	}
	connector, err := mysql.NewConnector(config)
	if err != nil {
		return nil, fmt.Errorf("invalid MySQL connection settings")
	}
	return rewritingConnector{base: connector, dialect: "mysql", detectMySQLVersion: true}, nil
}

func newMSSQLConnector(dsn string) (driver.Connector, error) {
	return newMSSQLConnectorWithConfig(dsn, nil)
}

func newMSSQLConnectorWithConfig(dsn string, databaseConfig *DatabaseConfig) (driver.Connector, error) {
	parsed, err := msdsn.Parse(dsn)
	if err != nil {
		return nil, fmt.Errorf("invalid MSSQL connection settings")
	}
	if databaseConfig != nil {
		mode := databaseConfig.SSLMode
		if hasConnectionOption(dsn, "encrypt") {
			if value := connectionOption(dsn, "encrypt"); strings.EqualFold(value, "false") || strings.EqualFold(value, "disable") {
				mode = "disable"
			} else {
				mode = "require"
			}
		}
		if mode == "" && databaseConfig.SSLCA != "" {
			mode = "verify-full"
		} else if mode == "" && databaseConfig.SSLCert != "" {
			mode = "require"
		}
		if mode == "disable" {
			parsed.Encryption = msdsn.EncryptionDisabled
		} else if mode != "" {
			parsed.Encryption = msdsn.EncryptionRequired
		}
		if mode == "require" {
			parsed.TrustServerCertificate = true
		} else if mode == "verify-full" || mode == "verify-ca" {
			parsed.TrustServerCertificate = false
		}
		if databaseConfig.SSLCA != "" || databaseConfig.SSLCert != "" || databaseConfig.SSLKey != "" {
			tlsConfig, tlsErr := databaseTLSConfig(databaseConfig, parsed.Host)
			if tlsErr != nil {
				return nil, tlsErr
			}
			parsed.TLSConfig = tlsConfig
			parsed.TrustServerCertificate = mode != "verify-full" && mode != "verify-ca"
		}
	}
	connector := mssql.NewConnectorConfig(parsed)
	return rewritingConnector{base: connector, dialect: "mssql"}, nil
}

func mysqlURLTLSMode(query url.Values) string {
	value := query.Get("tls")
	if value == "" {
		value = query.Get("ssl")
	}
	switch strings.ToLower(value) {
	case "false", "disabled":
		return "disable"
	case "preferred", "optional":
		return "prefer"
	case "skip-verify":
		return "require"
	case "true", "required":
		return "require"
	default:
		return ""
	}
}

func hasConnectionOption(dsn, key string) bool {
	return connectionOption(dsn, key) != ""
}

func connectionOption(dsn, key string) string {
	if parsed, err := url.Parse(dsn); err == nil && parsed.RawQuery != "" {
		if value := parsed.Query().Get(key); value != "" {
			return value
		}
	}
	pattern := regexp.MustCompile(`(?i)(?:^|[;\s])` + regexp.QuoteMeta(key) + `\s*=\s*([^;\s]+)`)
	match := pattern.FindStringSubmatch(dsn)
	if len(match) == 2 {
		return strings.Trim(match[1], "\"'")
	}
	return ""
}

func mysqlTLSOption(mode string) string {
	switch strings.ToLower(mode) {
	case "disable":
		return "false"
	case "prefer":
		return "preferred"
	case "verify-full", "verify-ca":
		return "custom"
	default:
		return "skip-verify"
	}
}

func databaseTLSConfig(cfg *DatabaseConfig, serverName string) (*tls.Config, error) {
	mode := strings.ToLower(cfg.SSLMode)
	verify := mode == "verify-full" || mode == "verify-ca" || (mode == "" && cfg.SSLCA != "")
	config := &tls.Config{MinVersion: tls.VersionTLS12, ServerName: serverName, InsecureSkipVerify: true}
	var roots *x509.CertPool
	if verify {
		var err error
		roots, err = x509.SystemCertPool()
		if err != nil || roots == nil {
			roots = x509.NewCertPool()
		}
		if cfg.SSLCA != "" {
			pem, readErr := os.ReadFile(filepath.Clean(cfg.SSLCA))
			if readErr != nil || !roots.AppendCertsFromPEM(pem) {
				return nil, errors.New("database CA certificate file is invalid")
			}
		}
		config.VerifyConnection = func(state tls.ConnectionState) error {
			if len(state.PeerCertificates) == 0 {
				return errors.New("database server did not present a certificate")
			}
			intermediates := x509.NewCertPool()
			for _, certificate := range state.PeerCertificates[1:] {
				intermediates.AddCert(certificate)
			}
			dnsName := serverName
			if mode == "verify-ca" {
				dnsName = ""
			}
			_, err := state.PeerCertificates[0].Verify(x509.VerifyOptions{Roots: roots, Intermediates: intermediates, DNSName: dnsName})
			return err
		}
	}
	if cfg.SSLCert != "" && cfg.SSLKey != "" {
		certificate, err := tls.LoadX509KeyPair(filepath.Clean(cfg.SSLCert), filepath.Clean(cfg.SSLKey))
		if err != nil {
			return nil, errors.New("database client certificate files are invalid")
		}
		config.Certificates = []tls.Certificate{certificate}
	}
	return config, nil
}

func openRemoteSQL(ctx context.Context, cfg *DatabaseConfig, connector driver.Connector) (*DB, error) {
	if cfg == nil {
		return nil, errors.New("database config is nil")
	}
	serverDB := sql.OpenDB(connector)
	ConfigurePool(serverDB, cfg.Pool)

	pingCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	if err := serverDB.PingContext(pingCtx); err != nil {
		_ = serverDB.Close()
		return nil, fmt.Errorf("ping %s database: %w", cfg.Driver, err)
	}
	database := &DB{Driver: cfg.Driver, readDB: serverDB, writeDB: serverDB, initialAppSecrets: cfg.InitialAppSecrets, skipGeneratedAppSecrets: cfg.SkipGeneratedAppSecrets}
	if err := database.ensureSchema(ctx); err != nil {
		_ = database.Close()
		return nil, fmt.Errorf("ensure schema: %w", err)
	}
	return database, nil
}
