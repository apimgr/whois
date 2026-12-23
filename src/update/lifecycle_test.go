package update

import (
	"context"
	"encoding/json"
	"errors"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestPendingUpdateRecordAndAttemptLifecycle(t *testing.T) {
	pendingPath := filepath.Join(t.TempDir(), "server.update-pending.json")
	record := PendingRecord{PreviousVersion: "1.0.0", AttemptedVersion: "1.1.0", Attempt: "1.1.0", InstallPath: filepath.Join(t.TempDir(), "server")}
	if err := WritePendingRecord(pendingPath, record); err != nil {
		t.Fatal(err)
	}
	loaded, err := ReadPendingRecord(pendingPath)
	if err != nil || loaded.AttemptedVersion != record.AttemptedVersion {
		t.Fatalf("read pending record = %#v, %v", loaded, err)
	}
	dataDir := t.TempDir()
	if err := WriteAttemptMarker(dataDir, "1.1.0"); err != nil {
		t.Fatal(err)
	}
	consumed, err := ConsumeAttempt(pendingPath, dataDir, "1.1.0", "windows")
	if err != nil || !consumed {
		t.Fatalf("first Windows attempt = %v, %v; want true", consumed, err)
	}
	consumed, err = ConsumeAttempt(pendingPath, dataDir, "1.1.0", "windows")
	if err != nil || consumed {
		t.Fatalf("repeated Windows attempt = %v, %v; want false", consumed, err)
	}
	loaded, err = ReadPendingRecord(pendingPath)
	if err != nil || loaded.AttemptConsumed {
		t.Fatalf("Windows attempt changed protected pending record: %#v, %v", loaded, err)
	}
	if err := RemovePendingRecord(pendingPath); err != nil {
		t.Fatal(err)
	}
	if err := RemovePendingRecord(pendingPath); err != nil {
		t.Fatalf("repeated pending record removal: %v", err)
	}
}

func TestRollbackNoticeLifecycle(t *testing.T) {
	dataDir := t.TempDir()
	notice := RollbackNotice{
		PreviousVersion:  "1.0.0",
		AttemptedVersion: "1.1.0",
		FailureStage:     "readiness",
		Reason:           "candidate_did_not_become_ready",
	}
	if err := WriteRollbackNotice(dataDir, notice); err != nil {
		t.Fatal(err)
	}
	loaded, err := ReadRollbackNotice(dataDir)
	if err != nil || loaded == nil || *loaded != notice {
		t.Fatalf("read rollback notice = %#v, %v; want %#v", loaded, err, notice)
	}
	if err := RemoveRollbackNotice(dataDir, notice.AttemptedVersion); err != nil {
		t.Fatal(err)
	}
	loaded, err = ReadRollbackNotice(dataDir)
	if err != nil || loaded != nil {
		t.Fatalf("rollback notice after consumption = %#v, %v; want nil", loaded, err)
	}
}

func TestStagedMetadataAndVersionValidation(t *testing.T) {
	dir := t.TempDir()
	if _, err := ReadStagedUpdate(dir); err == nil {
		t.Fatal("missing staged metadata was accepted")
	}
	metadata := StagedUpdate{Version: "3.0.0", DownloadURL: "https://example.test/caswhois", Checksum: strings.Repeat("a", 64)}
	encoded, err := json.Marshal(metadata)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(dir, "update"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(StagedMetadataPath(dir), encoded, 0600); err != nil {
		t.Fatal(err)
	}
	loaded, err := ReadStagedUpdate(dir)
	if err != nil || loaded.Version != metadata.Version {
		t.Fatalf("read staged metadata = %#v, %v", loaded, err)
	}
	if err := os.WriteFile(StagedMetadataPath(dir), []byte(`{"version":"3.0.0","download_url":"http://example.test","sha256":"bad"}`), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadStagedUpdate(dir); err == nil {
		t.Fatal("invalid staged metadata was accepted")
	}
	for _, test := range []struct {
		version string
		valid   bool
	}{
		{"v1.2.3", true}, {"", false}, {"../escape", false}, {"has space", false},
	} {
		if got := validVersionComponent(test.version); got != test.valid {
			t.Errorf("validVersionComponent(%q) = %t, want %t", test.version, got, test.valid)
		}
	}
	left, _ := url.Parse("https://example.test:443/file")
	for _, test := range []struct {
		url  string
		want bool
	}{
		{"https://example.test/other", true}, {"https://example.test:8443/other", false}, {"https://other.test/other", false},
	} {
		right, _ := url.Parse(test.url)
		if got := sameHTTPSOrigin(left, right); got != test.want {
			t.Errorf("sameHTTPSOrigin(%q) = %t, want %t", test.url, got, test.want)
		}
	}
	if err := StageUpdate(context.Background(), dir, nil); err == nil {
		t.Fatal("nil update was staged")
	}
}

func TestUpdateReadinessAndFailureSuppression(t *testing.T) {
	dir := t.TempDir()
	ready, err := ReadReadyMarker(dir, "2.0.0")
	if err != nil || ready {
		t.Fatalf("missing readiness marker = %v, %v", ready, err)
	}
	if err := WriteReadyMarker(dir, "2.0.0"); err != nil {
		t.Fatal(err)
	}
	ready, err = ReadReadyMarker(dir, "2.0.0")
	if err != nil || !ready {
		t.Fatalf("written readiness marker = %v, %v", ready, err)
	}
	if err := RecordFailure(dir, "2.0.0", "readiness"); err != nil {
		t.Fatal(err)
	}
	record, err := ReadFailureRecord(dir)
	if err != nil || record.Version != "2.0.0" || record.Stage != "readiness" {
		t.Fatalf("read failure record = %#v, %v", record, err)
	}
	if err := CheckFailureRecord(dir, "2.0.0"); !errors.Is(err, ErrPreviouslyFailed) {
		t.Fatalf("same failed version check = %v, want ErrPreviouslyFailed", err)
	}
	if err := CheckFailureRecord(dir, "2.1.0"); err != nil {
		t.Fatalf("new version failure check: %v", err)
	}
	if _, err := os.Stat(failureRecordPath(dir)); !os.IsNotExist(err) {
		t.Fatalf("stale failure record still exists: %v", err)
	}
}
