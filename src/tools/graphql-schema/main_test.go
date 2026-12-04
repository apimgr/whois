package main

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/apimgr/whois/src/server"
)

func TestCheckSnapshotMatchesRepositorySchema(t *testing.T) {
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
	if err := checkSnapshot(server.GraphQLSchemaSDL()); err != nil {
		t.Fatalf("check GraphQL snapshot: %v", err)
	}
	if _, err := schemaRunID(); err != nil {
		t.Fatalf("generate schema run ID: %v", err)
	}
}
