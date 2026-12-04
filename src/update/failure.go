package update

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

var ErrPreviouslyFailed = errors.New("this release already failed to install")

type FailureRecord struct {
	Version string `json:"version"`
	Stage   string `json:"stage"`
}

func failureRecordPath(dataDir string) string {
	return filepath.Join(dataDir, "update", "failed.json")
}

// ReadFailureRecord reads the non-sensitive version suppression record.
func ReadFailureRecord(dataDir string) (*FailureRecord, error) {
	file, err := openRegularNoFollow(failureRecordPath(dataDir))
	if err != nil {
		return nil, err
	}
	defer func() { _ = file.Close() }()
	data, err := io.ReadAll(io.LimitReader(file, 1025))
	if err != nil {
		return nil, err
	}
	if len(data) > 1024 {
		return nil, errors.New("update failure record exceeds size limit")
	}
	var record FailureRecord
	decoder := json.NewDecoder(strings.NewReader(string(data)))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&record); err != nil {
		return nil, fmt.Errorf("parse update failure record: %w", err)
	}
	if decoder.Decode(new(any)) != io.EOF || !validVersionComponent(record.Version) || record.Stage == "" || len(record.Stage) > 64 {
		return nil, errors.New("update failure record is invalid")
	}
	return &record, nil
}

// RecordFailure suppresses an automatic retry of one failed release.
func RecordFailure(dataDir, version, stage string) error {
	if !validVersionComponent(version) || stage == "" || len(stage) > 64 {
		return errors.New("invalid update failure record")
	}
	if err := ensureUpdateDirectory(filepath.Dir(failureRecordPath(dataDir))); err != nil {
		return err
	}
	data, err := json.Marshal(FailureRecord{Version: version, Stage: stage})
	if err != nil {
		return err
	}
	return writeAtomicPublic(failureRecordPath(dataDir), append(data, '\n'))
}

// CheckFailureRecord rejects a previously failed release and clears stale state
// when a different release becomes available.
func CheckFailureRecord(dataDir, version string) error {
	record, err := ReadFailureRecord(dataDir)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("read update failure state: %w", err)
	}
	if record.Version == version {
		return ErrPreviouslyFailed
	}
	return removeRegularIfPresent(failureRecordPath(dataDir))
}

// DiscardStagedUpdate removes only the fixed staged binary and metadata paths.
func DiscardStagedUpdate(dataDir string) error {
	for _, path := range []string{StagedBinaryPath(dataDir), StagedDigestPath(dataDir), StagedMetadataPath(dataDir)} {
		if err := removeStagedArtifact(path); err != nil {
			return fmt.Errorf("remove staged update artifact: %w", err)
		}
	}
	return nil
}

func writeAtomicPublic(path string, data []byte) error {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".update-state-*.tmp")
	if err != nil {
		return fmt.Errorf("create update state record: %w", err)
	}
	tmpPath := tmp.Name()
	removeTemp := true
	defer func() {
		if removeTemp {
			_ = os.Remove(tmpPath)
		}
	}()
	if err := tmp.Chmod(0644); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("set update state permissions: %w", err)
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("write update state record: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("sync update state record: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close update state record: %w", err)
	}
	if err := replaceStagedFile(tmpPath, path); err != nil {
		return fmt.Errorf("publish update state record: %w", err)
	}
	removeTemp = false
	return syncDirectory(dir)
}
