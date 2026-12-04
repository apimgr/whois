// Command graphql-schema prints the deterministic GraphQL schema snapshot.
package main

import (
	"crypto/rand"
	"encoding/hex"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"time"

	"github.com/apimgr/whois/src/common/constants"
	"github.com/apimgr/whois/src/server"
)

func main() {
	check := flag.Bool("check", false, "compare the generated schema with the committed snapshot")
	flag.Parse()
	schema := server.GraphQLSchemaSDL()
	if !*check {
		fmt.Print(schema)
		return
	}
	if err := checkSnapshot(schema); err != nil {
		fmt.Fprintf(os.Stderr, "graphql-schema: %v\n", err)
		os.Exit(1)
	}
}

func checkSnapshot(schema string) (resultErr error) {
	projectTmpDir := os.Getenv("PROJECT_TMP_DIR")
	ownedProjectTmp := projectTmpDir == ""
	if ownedProjectTmp {
		base := filepath.Join(os.TempDir(), constants.InternalOrg)
		if err := os.MkdirAll(base, 0755); err != nil {
			return fmt.Errorf("create project temp parent: %w", err)
		}
		var err error
		projectTmpDir, err = os.MkdirTemp(base, constants.InternalName+"-")
		if err != nil {
			return fmt.Errorf("create project temp directory: %w", err)
		}
	}
	runID, err := schemaRunID()
	if err != nil {
		if ownedProjectTmp {
			_ = os.RemoveAll(projectTmpDir)
		}
		return err
	}
	runDir := filepath.Join(projectTmpDir, "runs", runID)
	candidateDir := filepath.Join(runDir, "generated-api")
	if err := os.MkdirAll(candidateDir, 0755); err != nil {
		if ownedProjectTmp {
			_ = os.RemoveAll(projectTmpDir)
		}
		return fmt.Errorf("create generated API candidate directory: %w", err)
	}
	defer func() {
		if err := os.RemoveAll(runDir); resultErr == nil && err != nil {
			resultErr = fmt.Errorf("remove generated API candidate directory: %w", err)
		}
		if ownedProjectTmp {
			if err := os.RemoveAll(projectTmpDir); resultErr == nil && err != nil {
				resultErr = fmt.Errorf("remove project temp directory: %w", err)
			}
		}
	}()
	candidate := filepath.Join(candidateDir, "schema.graphql")
	if err := os.WriteFile(candidate, []byte(schema), 0644); err != nil {
		return fmt.Errorf("write generated GraphQL schema: %w", err)
	}
	command := exec.Command("cmp", "src/graphql/schema.graphql", candidate)
	command.Stdout = os.Stdout
	command.Stderr = os.Stderr
	if err := command.Run(); err != nil {
		return fmt.Errorf("generated schema differs from src/graphql/schema.graphql: %w", err)
	}
	return nil
}

func schemaRunID() (string, error) {
	var random [4]byte
	if _, err := rand.Read(random[:]); err != nil {
		return "", fmt.Errorf("generate schema run ID: %w", err)
	}
	return time.Now().UTC().Format("20060102T150405.000000000Z") + "-" + hex.EncodeToString(random[:]), nil
}
