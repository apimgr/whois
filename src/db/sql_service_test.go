package db

import (
	"context"
	"os"
	"strings"
	"testing"
	"time"
)

func TestRemoteDatabaseServiceIntegration(t *testing.T) {
	services := []struct {
		driver string
		key    string
		token  string
	}{
		{driver: "libsql", key: "APIMGR_TEST_LIBSQL_URL", token: "APIMGR_TEST_LIBSQL_TOKEN"},
		{driver: "postgres", key: "APIMGR_TEST_POSTGRES_URL"},
		{driver: "mysql", key: "APIMGR_TEST_MYSQL_URL"},
		{driver: "mssql", key: "APIMGR_TEST_MSSQL_URL"},
	}
	for _, service := range services {
		dsn := os.Getenv(service.key)
		if dsn == "" {
			continue
		}
		t.Run(service.driver, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
			defer cancel()
			config := &DatabaseConfig{Driver: service.driver, URL: dsn, Pool: DefaultPoolConfig(), SkipGeneratedAppSecrets: true}
			if service.token != "" {
				config.Token = os.Getenv(service.token)
			}
			var database *DB
			var err error
			for ctx.Err() == nil {
				database, err = New(ctx, config)
				if err == nil || !strings.Contains(err.Error(), "ping ") {
					break
				}
				time.Sleep(2 * time.Second)
			}
			if err != nil {
				t.Fatalf("open remote database: %v", err)
			}
			defer database.Close()
			table := QuoteDatabaseIdentifier(service.driver, DatabaseObjectName(service.driver, "config_meta"))
			var rows int
			if err := database.Read().QueryRowContext(ctx, "SELECT COUNT(*) FROM "+table).Scan(&rows); err != nil {
				t.Fatalf("read initialized schema: %v", err)
			}
			if rows == 0 {
				t.Fatal("remote schema was not initialized")
			}
			var secretRows int
			secrets := QuoteDatabaseIdentifier(service.driver, DatabaseObjectName(service.driver, "app_secrets"))
			if err := database.Read().QueryRowContext(ctx, "SELECT COUNT(*) FROM "+secrets).Scan(&secretRows); err != nil {
				t.Fatalf("read application secrets: %v", err)
			}
			if secretRows != 0 {
				t.Fatalf("restore initialization created %d generated secrets", secretRows)
			}
			want := map[string]string{"installation_secret": "restored-secret"}
			if err := database.RestoreAppSecretsIfEmpty(ctx, want); err != nil {
				t.Fatalf("restore archived application secrets: %v", err)
			}
			if err := database.RestoreAppSecretsIfEmpty(ctx, map[string]string{"other": "must-not-apply"}); err != nil {
				t.Fatalf("preserve nonempty application secrets: %v", err)
			}
			got, err := database.ExportAppSecrets(ctx)
			if err != nil {
				t.Fatalf("export restored application secrets: %v", err)
			}
			if len(got) != 1 || got["installation_secret"] != want["installation_secret"] {
				t.Fatalf("restored application secrets = %#v, want %#v", got, want)
			}
		})
	}
}
