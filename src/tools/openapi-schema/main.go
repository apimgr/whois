// Command openapi-schema prints or checks the deterministic OpenAPI snapshot.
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
	check := flag.Bool("check", false, "compare generated OpenAPI with the committed snapshot")
	flag.Parse()
	spec, err := server.OpenAPISpecJSON()
	if err != nil {
		fmt.Fprintf(os.Stderr, "openapi-schema: generate snapshot: %v\n", err)
		os.Exit(1)
	}
	if !*check {
		_, _ = os.Stdout.Write(spec)
		return
	}
	if err := checkSnapshot(spec); err != nil {
		fmt.Fprintf(os.Stderr, "openapi-schema: %v\n", err)
		os.Exit(1)
	}
}

func checkSnapshot(spec []byte) (resultErr error) {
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
	candidate := filepath.Join(candidateDir, "openapi.json")
	if err := os.WriteFile(candidate, spec, 0644); err != nil {
		return fmt.Errorf("write generated OpenAPI candidate: %w", err)
	}
	command := exec.Command("cmp", "src/swagger/openapi.json", candidate)
	command.Stdout = os.Stdout
	command.Stderr = os.Stderr
	if err := command.Run(); err != nil {
		return fmt.Errorf("generated OpenAPI differs from src/swagger/openapi.json: %w", err)
	}
	return nil
}

func schemaRunID() (string, error) {
	var random [4]byte
	if _, err := rand.Read(random[:]); err != nil {
		return "", fmt.Errorf("generate OpenAPI run ID: %w", err)
	}
	return time.Now().UTC().Format("20060102T150405.000000000Z") + "-" + hex.EncodeToString(random[:]), nil
}
