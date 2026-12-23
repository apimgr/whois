package update

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"time"
)

const candidateReadinessWindow = 60 * time.Second

// ResolvePendingUpdate finalizes a ready candidate or restores the previous
// binary after an unsuccessful candidate start. A true candidate result means
// the caller must start the readiness watchdog before doing further startup.
func ResolvePendingUpdate(dataDir, runningVersion string, canRecover bool) (candidate bool, record *PendingRecord, err error) {
	binaryPath, err := currentBinaryPath()
	if err != nil {
		return false, nil, err
	}
	pendingPath := PendingRecordPath(binaryPath)
	record, err = ReadPendingRecord(pendingPath)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil, nil
	}
	if err != nil {
		return false, nil, fmt.Errorf("read pending update state: %w", err)
	}
	if filepath.Clean(record.InstallPath) != filepath.Clean(binaryPath) {
		return false, record, errors.New("pending update install path does not match the running binary")
	}
	if record.RollbackComplete {
		if runningVersion != record.PreviousVersion {
			return false, record, errors.New("rollback-complete update state does not match the running version")
		}
		if !canRecover {
			return false, record, errors.New("completed update rollback requires an install-owning startup")
		}
		if err := finalizePendingRollback(binaryPath, dataDir, pendingPath, record); err != nil {
			return false, record, err
		}
		return false, record, nil
	}
	if record.InstallComplete {
		if runningVersion != record.AttemptedVersion {
			return false, record, errors.New("install-complete update state does not match the running version")
		}
		if !canRecover {
			return false, record, errors.New("completed update finalization requires an install-owning startup")
		}
		if err := finalizePendingUpdate(binaryPath, dataDir, pendingPath, record); err != nil {
			return false, record, err
		}
		return false, record, nil
	}
	candidate, err = ConsumeAttempt(pendingPath, dataDir, runningVersion, runtime.GOOS)
	if err != nil {
		return false, record, err
	}
	if candidate {
		return true, record, nil
	}
	if !canRecover {
		return false, record, errors.New("pending update requires an elevated or install-owning startup")
	}
	if runningVersion == record.AttemptedVersion {
		ready, readyErr := ReadReadyMarker(dataDir, record.AttemptedVersion)
		if readyErr != nil {
			return false, record, readyErr
		}
		if ready {
			record.InstallComplete = true
			if err := WritePendingRecord(pendingPath, *record); err != nil {
				record.InstallComplete = false
				return false, record, fmt.Errorf("record completed update readiness: %w", err)
			}
			if err := finalizePendingUpdate(binaryPath, dataDir, pendingPath, record); err != nil {
				return false, record, err
			}
			return false, record, nil
		}
	}
	if err := rollbackPendingUpdate(binaryPath, dataDir, pendingPath, record); err != nil {
		return false, record, err
	}
	return false, record, ErrRestartRequired
}

// StartCandidateWatchdog exits nonzero if the candidate has not written its
// readiness marker within the required startup window.
func StartCandidateWatchdog(dataDir, version string, window time.Duration) func() {
	if window <= 0 {
		window = candidateReadinessWindow
	}
	stop := make(chan struct{})
	done := make(chan struct{})
	var stopOnce sync.Once
	go func() {
		defer close(done)
		timer := time.NewTimer(window)
		defer timer.Stop()
		select {
		case <-timer.C:
			ready, err := ReadReadyMarker(dataDir, version)
			if err != nil || !ready {
				fmt.Fprintf(os.Stderr, "candidate update %s did not become ready within %s\n", version, window)
				os.Exit(1)
			}
		case <-stop:
		}
	}()
	return func() {
		stopOnce.Do(func() { close(stop) })
		<-done
	}
}

// InstallStagedUpdate independently verifies and applies a staged release.
// On Unix it replaces the process with the candidate; on Windows it supervises
// the restarted service candidate until readiness or rollback completes.
func InstallStagedUpdate(ctx context.Context, dataDir, runningVersion string, expectedUID uint32, hooks ...LifecycleHooks) (resultErr error) {
	if ctx == nil {
		ctx = context.Background()
	}
	binaryPath, err := currentBinaryPath()
	if err != nil {
		return err
	}
	pendingPath := PendingRecordPath(binaryPath)
	if _, err := os.Lstat(pendingPath); err == nil {
		return errors.New("a previous update is still pending")
	} else if !os.IsNotExist(err) {
		return fmt.Errorf("inspect pending update state: %w", err)
	}
	staged, err := ReadStagedUpdate(dataDir)
	if err != nil {
		if cleanupErr := DiscardStagedUpdate(dataDir); cleanupErr != nil {
			return errors.Join(err, cleanupErr)
		}
		return err
	}
	defer func() {
		if resultErr == nil || errors.Is(resultErr, ErrRestartRequired) {
			return
		}
		if recordErr := RecordFailure(dataDir, staged.Version, "install"); recordErr != nil {
			resultErr = errors.Join(resultErr, fmt.Errorf("record failed update: %w", recordErr))
		}
		if cleanupErr := DiscardStagedUpdate(dataDir); cleanupErr != nil {
			resultErr = errors.Join(resultErr, cleanupErr)
		}
	}()
	if !isNewer(staged.Version, runningVersion) {
		return errors.New("staged update is not newer than the running version")
	}
	currentInfo, err := os.Stat(binaryPath)
	if err != nil || !currentInfo.Mode().IsRegular() {
		return errors.New("installed binary is not a regular file")
	}
	protected, err := copyProtectedStagedBinary(dataDir, binaryPath, expectedUID, currentInfo)
	if err != nil {
		return err
	}
	protectedPath := protected.Name()
	defer func() { _ = os.Remove(protectedPath) }()
	if err := VerifyReleaseBinary(ctx, staged.Version, protectedPath); err != nil {
		_ = protected.Close()
		return fmt.Errorf("verify staged release: %w", err)
	}
	if err := protected.Close(); err != nil {
		return fmt.Errorf("close verified update copy: %w", err)
	}
	if err := setInstalledBinaryMetadata(protectedPath, currentInfo); err != nil {
		return fmt.Errorf("set candidate binary permissions: %w", err)
	}
	if err := syncInstalledBinary(protectedPath); err != nil {
		return fmt.Errorf("sync protected candidate: %w", err)
	}
	readyPath, err := ReadyMarkerPath(dataDir, staged.Version)
	if err != nil {
		return err
	}
	if err := removeRegularIfPresent(readyPath); err != nil {
		return err
	}
	previousPath := binaryPath + ".previous"
	if err := removeOldPrevious(previousPath); err != nil {
		return err
	}
	if err := preservePreviousBinary(binaryPath, previousPath, currentInfo); err != nil {
		return fmt.Errorf("preserve previous binary: %w", err)
	}
	record := PendingRecord{
		PreviousVersion:  runningVersion,
		AttemptedVersion: staged.Version,
		InstallPath:      binaryPath,
		Attempt:          staged.Version,
	}
	if err := WritePendingRecord(pendingPath, record); err != nil {
		_ = removeRegularIfPresent(previousPath)
		return fmt.Errorf("write pending update record: %w", err)
	}
	if err := installProtectedBinary(protectedPath, binaryPath); err != nil {
		return fmt.Errorf("install candidate: %w", err)
	}
	if err := syncDirectory(filepath.Dir(binaryPath)); err != nil {
		return fmt.Errorf("sync install directory: %w", err)
	}
	for _, path := range []string{StagedBinaryPath(dataDir), StagedDigestPath(dataDir), StagedMetadataPath(dataDir)} {
		if err := removeRegularIfPresent(path); err != nil {
			return fmt.Errorf("remove staged update artifact: %w", err)
		}
	}
	return restartUpdatedCandidate(binaryPath, dataDir, staged.Version, hooks...)
}

func currentBinaryPath() (string, error) {
	path, err := os.Executable()
	if err != nil {
		return "", fmt.Errorf("resolve current executable: %w", err)
	}
	path, err = filepath.Abs(path)
	if err != nil {
		return "", fmt.Errorf("make executable path absolute: %w", err)
	}
	resolved, err := filepath.EvalSymlinks(path)
	if err == nil {
		path = resolved
	}
	return filepath.Clean(path), nil
}

// CurrentBinaryPath returns the absolute executable path after resolving symlinks.
func CurrentBinaryPath() (string, error) {
	return currentBinaryPath()
}

func finalizePendingUpdate(binaryPath, dataDir, pendingPath string, record *PendingRecord) error {
	for _, path := range updateMarkerPaths(dataDir, record.AttemptedVersion) {
		if err := removeRegularIfPresent(path); err != nil {
			return err
		}
	}
	if err := removeRegularIfPresent(binaryPath + ".previous"); err != nil {
		return fmt.Errorf("remove finalized previous binary: %w", err)
	}
	if err := DiscardStagedUpdate(dataDir); err != nil {
		return err
	}
	return RemovePendingRecord(pendingPath)
}

func rollbackPendingUpdate(binaryPath, dataDir, pendingPath string, record *PendingRecord) error {
	previousPath := binaryPath + ".previous"
	if err := validatePreviousBinary(previousPath); err != nil {
		return fmt.Errorf("pending update rollback failed closed: %w", err)
	}
	if err := restorePreviousBinary(previousPath, binaryPath); err != nil {
		return fmt.Errorf("restore previous binary: %w", err)
	}
	if err := syncInstalledBinary(binaryPath); err != nil {
		return fmt.Errorf("sync restored binary: %w", err)
	}
	if err := syncDirectory(filepath.Dir(binaryPath)); err != nil {
		return fmt.Errorf("sync restored binary directory: %w", err)
	}
	record.RollbackComplete = true
	if err := WritePendingRecord(pendingPath, *record); err != nil {
		return fmt.Errorf("record completed update rollback: %w", err)
	}
	if err := removeFailedCandidate(binaryPath + ".failed"); err != nil {
		return fmt.Errorf("remove failed candidate: %w", err)
	}
	for _, path := range updateMarkerPaths(dataDir, record.AttemptedVersion) {
		if err := removeRegularIfPresent(path); err != nil {
			return err
		}
	}
	if err := removeRegularIfPresent(previousPath); err != nil {
		return fmt.Errorf("remove restored previous backup: %w", err)
	}
	if err := DiscardStagedUpdate(dataDir); err != nil {
		return err
	}
	if err := RecordFailure(dataDir, record.AttemptedVersion, "rollback"); err != nil {
		return fmt.Errorf("record failed update version: %w", err)
	}
	if err := RemovePendingRecord(pendingPath); err != nil {
		return err
	}
	return nil
}

func finalizePendingRollback(binaryPath, dataDir, pendingPath string, record *PendingRecord) error {
	if err := removeFailedCandidate(binaryPath + ".failed"); err != nil {
		return fmt.Errorf("remove failed candidate: %w", err)
	}
	for _, path := range updateMarkerPaths(dataDir, record.AttemptedVersion) {
		if err := removeRegularIfPresent(path); err != nil {
			return err
		}
	}
	if err := removeRegularIfPresent(binaryPath + ".previous"); err != nil {
		return fmt.Errorf("remove rolled-back previous backup: %w", err)
	}
	if err := DiscardStagedUpdate(dataDir); err != nil {
		return err
	}
	if err := RecordFailure(dataDir, record.AttemptedVersion, "rollback"); err != nil {
		return fmt.Errorf("record failed update version: %w", err)
	}
	return RemovePendingRecord(pendingPath)
}

func updateMarkerPaths(dataDir, version string) []string {
	ready, _ := ReadyMarkerPath(dataDir, version)
	attempt, _ := AttemptMarkerPath(dataDir, version)
	return []string{ready, attempt, attempt + ".consumed"}
}

func removeOldPrevious(path string) error {
	if err := validatePreviousBinary(path); err != nil && !os.IsNotExist(err) {
		return err
	}
	return removeRegularIfPresent(path)
}

func removeRegularIfPresent(path string) error {
	info, err := os.Lstat(path)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("refusing to remove non-regular update artifact %q", filepath.Base(path))
	}
	return os.Remove(path)
}
