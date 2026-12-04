package main

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/apimgr/whois/src/server"
)

func TestCheckSnapshotMatchesRepositoryOpenAPI(t *testing.T) {
	root, err := filepath.Abs(filepath.Join("..", "..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	previous, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chdir(root); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = os.Chdir(previous) }()
	projectTmp := t.TempDir()
	t.Setenv("PROJECT_TMP_DIR", projectTmp)
	spec, err := server.OpenAPISpecJSON()
	if err != nil {
		t.Fatal(err)
	}
	if err := checkSnapshot(spec); err != nil {
		t.Fatalf("check OpenAPI snapshot: %v", err)
	}
	if _, err := schemaRunID(); err != nil {
		t.Fatalf("generate OpenAPI run ID: %v", err)
	}
}
