package update

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"time"

	"github.com/apimgr/whois/src/common/constants"
)

const (
	stagedBinarySuffix   = ".new"
	stagedDigestSuffix   = ".new.sha256"
	stagedMetadataSuffix = ".new.json"
	maxStagedBinarySize  = int64(1 << 30)
	maxPendingRecordSize = int64(64 << 10)
)

var ErrRestartRequired = errors.New("restart required to apply staged update")
var ErrUpdateRolledBack = errors.New("update candidate failed readiness and was rolled back")

type LifecycleHooks struct {
	Audit  func(action, version, details string, success bool)
	Notify func(previousVersion, attemptedVersion, stage, reason string)
}

type RollbackNotice struct {
	PreviousVersion  string `json:"previous_version"`
	AttemptedVersion string `json:"attempted_version"`
	FailureStage     string `json:"failure_stage"`
	Reason           string `json:"reason"`
}

var versionComponentPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9.+_-]{0,127}$`)
var updateReasonPattern = regexp.MustCompile(`^[a-z][a-z0-9_]{0,63}$`)

// PendingRecord protects a replacement until the new server reaches readiness.
type PendingRecord struct {
	PreviousVersion  string `json:"previous_version"`
	AttemptedVersion string `json:"attempted_version"`
	InstallPath      string `json:"install_path"`
	Attempt          string `json:"attempt,omitempty"`
	AttemptConsumed  bool   `json:"attempt_consumed"`
	RollbackComplete bool   `json:"rollback_complete,omitempty"`
	InstallComplete  bool   `json:"install_complete,omitempty"`
}

// StagedUpdate is untrusted metadata stored beside the staged binary.
// Startup must independently verify the release and checksum before applying it.
type StagedUpdate struct {
	Version     string `json:"version"`
	DownloadURL string `json:"download_url"`
	Checksum    string `json:"sha256"`
	StagedAt    string `json:"staged_at"`
}

// UpdateAttemptEnv is the private child-process marker used by Unix handoff.
const UpdateAttemptEnv = "CASWHOIS_UPDATE_ATTEMPT"

// PendingRecordPath returns the protected pending record path for a binary.
func PendingRecordPath(binaryPath string) string {
	return binaryPath + ".update-pending.json"
}

// ReadPendingRecord reads and validates a pending record without following symlinks.
func ReadPendingRecord(path string) (*PendingRecord, error) {
	file, err := openRegularNoFollow(path)
	if err != nil {
		return nil, fmt.Errorf("open pending update record: %w", err)
	}
	defer func() { _ = file.Close() }()

	data, err := io.ReadAll(io.LimitReader(file, maxPendingRecordSize+1))
	if err != nil {
		return nil, fmt.Errorf("read pending update record: %w", err)
	}
	if int64(len(data)) > maxPendingRecordSize {
		return nil, errors.New("pending update record exceeds size limit")
	}
	var record PendingRecord
	decoder := json.NewDecoder(strings.NewReader(string(data)))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&record); err != nil {
		return nil, fmt.Errorf("parse pending update record: %w", err)
	}
	if err := validatePendingFile(file); err != nil {
		return nil, err
	}
	if decoder.Decode(new(any)) != io.EOF {
		return nil, errors.New("pending update record contains trailing data")
	}
	if err := record.validate(); err != nil {
		return nil, err
	}
	return &record, nil
}

// WritePendingRecord atomically writes a protected pending record beside its target.
func WritePendingRecord(path string, record PendingRecord) error {
	if err := record.validate(); err != nil {
		return err
	}
	data, err := json.Marshal(record)
	if err != nil {
		return fmt.Errorf("encode pending update record: %w", err)
	}
	if err := writeAtomicPrivate(path, append(data, '\n')); err != nil {
		return err
	}
	return protectPendingRecord(path)
}

// RemovePendingRecord removes one pending record and is safe to call after removal.
func RemovePendingRecord(path string) error {
	info, err := os.Lstat(path)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("inspect pending update record: %w", err)
	}
	if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
		return errors.New("pending update record is not a regular file")
	}
	if err := os.Remove(path); err != nil {
		return fmt.Errorf("remove pending update record: %w", err)
	}
	return nil
}

func (record PendingRecord) validate() error {
	if !validVersionComponent(record.PreviousVersion) || !validVersionComponent(record.AttemptedVersion) {
		return errors.New("pending update record has an invalid version")
	}
	if strings.TrimSpace(record.InstallPath) == "" || !filepath.IsAbs(record.InstallPath) {
		return errors.New("pending update record has an invalid install path")
	}
	if record.Attempt != "" && record.Attempt != record.AttemptedVersion {
		return errors.New("pending update attempt does not match the attempted version")
	}
	if record.AttemptConsumed && record.Attempt == "" {
		return errors.New("pending update attempt is consumed without a marker")
	}
	if record.RollbackComplete && record.InstallComplete {
		return errors.New("pending update cannot be both installed and rolled back")
	}
	return nil
}

// ConsumeAttempt recognizes the one startup allowed to run the candidate.
// Unix requires an exact internal environment marker and a matching pending record.
// Windows atomically consumes the version marker without changing the protected record.
func AttemptMarkerPath(dataDir, version string) (string, error) {
	if !validVersionComponent(version) {
		return "", errors.New("invalid update version for attempt marker")
	}
	return filepath.Join(dataDir, "update", version+".attempt"), nil
}

func WriteAttemptMarker(dataDir, version string) error {
	path, err := AttemptMarkerPath(dataDir, version)
	if err != nil {
		return err
	}
	if err := ensureUpdateDirectory(filepath.Dir(path)); err != nil {
		return err
	}
	if err := writeAtomicPrivate(path, []byte(version+"\n")); err != nil {
		return err
	}
	if err := setServiceMarkerOwner(path); err != nil {
		_ = removeRegularIfPresent(path)
		return fmt.Errorf("set Windows update attempt marker owner: %w", err)
	}
	return nil
}

func rollbackNoticePath(dataDir, version string) string {
	return filepath.Join(dataDir, "update", version+".rolled_back")
}

func WriteRollbackNotice(dataDir string, notice RollbackNotice) error {
	if !validVersionComponent(notice.AttemptedVersion) || !validVersionComponent(notice.PreviousVersion) || !updateReasonPattern.MatchString(notice.FailureStage) || !updateReasonPattern.MatchString(notice.Reason) {
		return errors.New("invalid update rollback notice")
	}
	path := rollbackNoticePath(dataDir, notice.AttemptedVersion)
	if err := ensureUpdateDirectory(filepath.Dir(path)); err != nil {
		return err
	}
	data, err := json.Marshal(notice)
	if err != nil {
		return fmt.Errorf("encode update rollback notice: %w", err)
	}
	if err := writeAtomicPrivate(path, append(data, '\n')); err != nil {
		return err
	}
	if err := setServiceMarkerOwner(path); err != nil {
		_ = removeRegularIfPresent(path)
		return fmt.Errorf("set Windows rollback notice owner: %w", err)
	}
	return nil
}

func ReadRollbackNotice(dataDir string) (*RollbackNotice, error) {
	entries, err := os.ReadDir(filepath.Join(dataDir, "update"))
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read update rollback notices: %w", err)
	}
	for _, entry := range entries {
		name := entry.Name()
		if !strings.HasSuffix(name, ".rolled_back") {
			continue
		}
		version := strings.TrimSuffix(name, ".rolled_back")
		if !validVersionComponent(version) || !entry.Type().IsRegular() {
			return nil, errors.New("update rollback notice is not a regular file")
		}
		path := rollbackNoticePath(dataDir, version)
		file, err := openRegularNoFollow(path)
		if err != nil {
			return nil, fmt.Errorf("open update rollback notice: %w", err)
		}
		data, readErr := io.ReadAll(io.LimitReader(file, 4097))
		closeErr := file.Close()
		if readErr != nil || closeErr != nil {
			return nil, errors.Join(readErr, closeErr)
		}
		if len(data) > 4096 {
			return nil, errors.New("update rollback notice exceeds size limit")
		}
		var notice RollbackNotice
		if err := json.Unmarshal(data, &notice); err != nil || notice.AttemptedVersion != version || !validVersionComponent(notice.PreviousVersion) || !updateReasonPattern.MatchString(notice.FailureStage) || !updateReasonPattern.MatchString(notice.Reason) {
			return nil, errors.New("update rollback notice is invalid")
		}
		return &notice, nil
	}
	return nil, nil
}

func RemoveRollbackNotice(dataDir, version string) error {
	return removeRegularIfPresent(rollbackNoticePath(dataDir, version))
}

func ConsumeAttempt(pendingPath, dataDir, runningVersion, platform string) (bool, error) {
	if !validVersionComponent(runningVersion) {
		return false, errors.New("running update version is invalid")
	}
	if strings.EqualFold(platform, "windows") {
		record, err := ReadPendingRecord(pendingPath)
		if os.IsNotExist(err) {
			return false, nil
		}
		if err != nil {
			return false, err
		}
		if record.Attempt != runningVersion || record.AttemptConsumed {
			return false, nil
		}
		marker, err := AttemptMarkerPath(dataDir, runningVersion)
		if err != nil {
			return false, err
		}
		consumed := marker + ".consumed"
		if err := os.Rename(marker, consumed); err != nil {
			if os.IsNotExist(err) {
				return false, nil
			}
			return false, fmt.Errorf("consume Windows update attempt marker: %w", err)
		}
		file, err := openRegularNoFollow(consumed)
		if err != nil {
			return false, fmt.Errorf("open consumed Windows update attempt marker: %w", err)
		}
		content, readErr := io.ReadAll(io.LimitReader(file, 256))
		closeErr := file.Close()
		if readErr != nil || closeErr != nil {
			return false, errors.Join(readErr, closeErr)
		}
		if strings.TrimSpace(string(content)) != runningVersion {
			return false, errors.New("consumed Windows update attempt marker does not match candidate version")
		}
		return true, nil
	}
	record, err := ReadPendingRecord(pendingPath)
	if os.IsNotExist(err) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if record.Attempt != runningVersion || record.AttemptedVersion != runningVersion {
		return false, nil
	}
	value, ok := os.LookupEnv(UpdateAttemptEnv)
	if ok && value == runningVersion {
		return true, nil
	}
	return false, nil
}

// ReadyMarkerPath returns the version-keyed candidate readiness marker path.
func ReadyMarkerPath(dataDir, version string) (string, error) {
	if !validVersionComponent(version) {
		return "", errors.New("invalid update version for ready marker")
	}
	return filepath.Join(dataDir, "update", version+".ready"), nil
}

// WriteReadyMarker atomically records that the candidate passed local readiness.
func WriteReadyMarker(dataDir, version string) error {
	path, err := ReadyMarkerPath(dataDir, version)
	if err != nil {
		return err
	}
	if err := ensureUpdateDirectory(filepath.Dir(path)); err != nil {
		return err
	}
	return writeAtomicPrivate(path, []byte(version+"\n"))
}

// ReadReadyMarker reports whether the version-keyed readiness marker is valid.
func ReadReadyMarker(dataDir, version string) (bool, error) {
	path, err := ReadyMarkerPath(dataDir, version)
	if err != nil {
		return false, err
	}
	file, err := openRegularNoFollow(path)
	if os.IsNotExist(err) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("open update ready marker: %w", err)
	}
	defer func() { _ = file.Close() }()
	data, err := io.ReadAll(io.LimitReader(file, 256))
	if err != nil {
		return false, fmt.Errorf("read update ready marker: %w", err)
	}
	return strings.TrimSpace(string(data)) == version, nil
}

// StagedBinaryPath returns the untrusted staged server binary path.
func StagedBinaryPath(dataDir string) string {
	return filepath.Join(dataDir, "update", constants.InternalName+stagedBinarySuffix)
}

// StagedDigestPath returns the informational digest path for a staged binary.
func StagedDigestPath(dataDir string) string {
	return filepath.Join(dataDir, "update", constants.InternalName+stagedDigestSuffix)
}

// StagedMetadataPath returns the untrusted metadata path for a staged update.
func StagedMetadataPath(dataDir string) string {
	return filepath.Join(dataDir, "update", constants.InternalName+stagedMetadataSuffix)
}

// ReadStagedUpdate reads the staged version metadata. Its checksum and URL are
// informational only and must not be used as startup verification evidence.
func ReadStagedUpdate(dataDir string) (*StagedUpdate, error) {
	file, err := openRegularNoFollow(StagedMetadataPath(dataDir))
	if err != nil {
		return nil, fmt.Errorf("open staged update metadata: %w", err)
	}
	defer func() { _ = file.Close() }()
	data, err := io.ReadAll(io.LimitReader(file, maxPendingRecordSize+1))
	if err != nil {
		return nil, fmt.Errorf("read staged update metadata: %w", err)
	}
	if int64(len(data)) > maxPendingRecordSize {
		return nil, errors.New("staged update metadata exceeds size limit")
	}
	var staged StagedUpdate
	decoder := json.NewDecoder(strings.NewReader(string(data)))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&staged); err != nil {
		return nil, fmt.Errorf("parse staged update metadata: %w", err)
	}
	if decoder.Decode(new(any)) != io.EOF {
		return nil, errors.New("staged update metadata contains trailing data")
	}
	if !validVersionComponent(staged.Version) || !isValidSHA256Checksum(staged.Checksum) {
		return nil, errors.New("staged update metadata has invalid version or checksum")
	}
	if _, err := requireHTTPSURL(staged.DownloadURL); err != nil {
		return nil, errors.New("staged update metadata has an invalid download URL")
	}
	return &staged, nil
}

// StageUpdate downloads and verifies a release into the service-owned staging area.
func StageUpdate(ctx context.Context, dataDir string, info *UpdateInfo) (resultErr error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if info == nil || !info.Available {
		return errors.New("no update is available to stage")
	}
	binaryPath, pathErr := currentBinaryPath()
	if pathErr != nil {
		return pathErr
	}
	if _, statErr := os.Lstat(PendingRecordPath(binaryPath)); statErr == nil {
		return errors.New("cannot stage an update while a previous update is pending")
	} else if !os.IsNotExist(statErr) {
		return fmt.Errorf("inspect pending update state: %w", statErr)
	}
	if !validVersionComponent(info.LatestVersion) {
		return errors.New("update version is invalid")
	}
	if err := CheckFailureRecord(dataDir, info.LatestVersion); err != nil {
		return err
	}
	defer func() {
		if resultErr == nil {
			return
		}
		if err := RecordFailure(dataDir, info.LatestVersion, "stage"); err != nil {
			resultErr = errors.Join(resultErr, fmt.Errorf("record failed update: %w", err))
		}
		if err := DiscardStagedUpdate(dataDir); err != nil {
			resultErr = errors.Join(resultErr, err)
		}
	}()
	if !isNewer(info.LatestVersion, info.CurrentVersion) {
		return errors.New("staged update is not newer than the running version")
	}
	checksum := strings.ToLower(strings.TrimSpace(info.Checksum))
	if !isValidSHA256Checksum(checksum) {
		return errors.New("update checksum is missing or invalid")
	}
	parsedURL, err := requireHTTPSURL(info.DownloadURL)
	if err != nil {
		return fmt.Errorf("secure update URL required: %w", err)
	}
	updateDir := filepath.Join(dataDir, "update")
	if err := ensureUpdateDirectory(updateDir); err != nil {
		return err
	}
	client := &http.Client{
		Timeout: 5 * time.Minute,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			host := strings.ToLower(req.URL.Hostname())
			port := req.URL.Port()
			sameOrigin := sameHTTPSOrigin(req.URL, parsedURL)
			githubAssetHost := host == "release-assets.githubusercontent.com" && (port == "" || port == "443")
			if req.URL.Scheme != "https" || req.URL.User != nil || (!sameOrigin && !githubAssetHost) {
				return errors.New("refusing insecure or cross-origin update redirect")
			}
			if len(via) >= 10 {
				return errors.New("too many update download redirects")
			}
			return nil
		},
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, info.DownloadURL, nil)
	if err != nil {
		return fmt.Errorf("create update download request: %w", err)
	}
	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("download update: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("download update: HTTP status %d", resp.StatusCode)
	}
	tmp, err := os.CreateTemp(updateDir, ".server-update-*.tmp")
	if err != nil {
		return fmt.Errorf("create staged update temporary file: %w", err)
	}
	tmpPath := tmp.Name()
	removeTemp := true
	defer func() {
		if removeTemp {
			_ = os.Remove(tmpPath)
		}
	}()
	hash := sha256.New()
	limited := &io.LimitedReader{R: resp.Body, N: maxStagedBinarySize + 1}
	written, err := io.Copy(io.MultiWriter(tmp, hash), limited)
	if err != nil {
		_ = tmp.Close()
		return fmt.Errorf("write staged update: %w", err)
	}
	if written > maxStagedBinarySize {
		_ = tmp.Close()
		return errors.New("staged update exceeds size limit")
	}
	actualChecksum := hex.EncodeToString(hash.Sum(nil))
	if actualChecksum != checksum {
		_ = tmp.Close()
		return errors.New("staged update checksum mismatch")
	}
	for _, stale := range []string{StagedMetadataPath(dataDir), StagedDigestPath(dataDir)} {
		if err := removeStagedArtifact(stale); err != nil {
			_ = tmp.Close()
			return fmt.Errorf("clear prior staged update metadata: %w", err)
		}
	}
	if err := setStagedBinaryMode(tmp); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("set staged update permissions: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("sync staged update: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close staged update: %w", err)
	}
	stagedBinaryPath := StagedBinaryPath(dataDir)
	if err := replaceStagedFile(tmpPath, stagedBinaryPath); err != nil {
		return fmt.Errorf("publish staged update: %w", err)
	}
	removeTemp = false
	metadata := StagedUpdate{
		Version:     info.LatestVersion,
		DownloadURL: info.DownloadURL,
		Checksum:    checksum,
		StagedAt:    time.Now().UTC().Format(time.RFC3339),
	}
	metadataBytes, err := json.Marshal(metadata)
	if err != nil {
		return fmt.Errorf("encode staged update metadata: %w", err)
	}
	if err := writeAtomicPrivate(StagedDigestPath(dataDir), []byte(checksum+"  "+filepath.Base(stagedBinaryPath)+"\n")); err != nil {
		return fmt.Errorf("write staged update digest: %w", err)
	}
	if err := writeAtomicPrivate(StagedMetadataPath(dataDir), append(metadataBytes, '\n')); err != nil {
		return fmt.Errorf("write staged update metadata: %w", err)
	}
	return nil
}

func validVersionComponent(value string) bool {
	return versionComponentPattern.MatchString(value) && value != "." && value != ".."
}

func sameHTTPSOrigin(left, right *url.URL) bool {
	leftPort, rightPort := left.Port(), right.Port()
	if leftPort == "" {
		leftPort = "443"
	}
	if rightPort == "" {
		rightPort = "443"
	}
	return strings.EqualFold(left.Hostname(), right.Hostname()) && leftPort == rightPort
}

func ensureUpdateDirectory(path string) error {
	if err := os.MkdirAll(path, 0700); err != nil {
		return fmt.Errorf("create update staging directory: %w", err)
	}
	info, err := os.Lstat(path)
	if err != nil {
		return fmt.Errorf("inspect update staging directory: %w", err)
	}
	if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return errors.New("update staging path is not a directory")
	}
	if runtime.GOOS != "windows" {
		if err := os.Chmod(path, 0700); err != nil {
			return fmt.Errorf("secure update staging directory: %w", err)
		}
	}
	return nil
}

func writeAtomicPrivate(path string, data []byte) error {
	dir := filepath.Dir(path)
	if info, err := os.Lstat(dir); err != nil {
		return fmt.Errorf("inspect protected update directory: %w", err)
	} else if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return errors.New("protected update path is not a directory")
	}
	if info, err := os.Lstat(path); err == nil {
		if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
			return errors.New("update record target is not a regular file")
		}
	} else if !os.IsNotExist(err) {
		return fmt.Errorf("inspect update record target: %w", err)
	}
	tmp, err := os.CreateTemp(dir, ".update-record-*.tmp")
	if err != nil {
		return fmt.Errorf("create temporary update record: %w", err)
	}
	tmpPath := tmp.Name()
	removeTemp := true
	defer func() {
		if removeTemp {
			_ = os.Remove(tmpPath)
		}
	}()
	if err := setPrivateFileMode(tmp); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("secure temporary update record: %w", err)
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("write temporary update record: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("sync temporary update record: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close temporary update record: %w", err)
	}
	if err := replaceStagedFile(tmpPath, path); err != nil {
		return fmt.Errorf("publish update record: %w", err)
	}
	removeTemp = false
	return syncDirectory(dir)
}

func removeStagedArtifact(path string) error {
	info, err := os.Lstat(path)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() && info.Mode()&os.ModeSymlink == 0 {
		return errors.New("staged update artifact is not a file")
	}
	if err := os.Remove(path); err != nil {
		return err
	}
	return nil
}
