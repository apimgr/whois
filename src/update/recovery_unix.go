//go:build !windows
// +build !windows

package update

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"syscall"
)

func CanManageInstall(binaryPath string) bool {
	info, err := os.Lstat(binaryPath)
	if err != nil || !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
		return false
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return false
	}
	dir := filepath.Dir(binaryPath)
	dirInfo, err := os.Stat(dir)
	if err != nil || !dirInfo.IsDir() {
		return false
	}
	dirStat, ok := dirInfo.Sys().(*syscall.Stat_t)
	if !ok {
		return false
	}
	if os.Geteuid() == 0 {
		return stat.Uid == 0 && dirStat.Uid == 0 && dirInfo.Mode().Perm()&0300 == 0300 && syscall.Access(dir, 2) == nil
	}
	return stat.Uid == uint32(os.Geteuid()) && dirStat.Uid == uint32(os.Geteuid()) && dirInfo.Mode().Perm()&0300 == 0300 && syscall.Access(dir, 2) == nil
}

func validatePreviousBinary(path string) error {
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
		return errors.New("previous binary is not a regular file")
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || stat.Uid != uint32(os.Geteuid()) {
		return errors.New("previous binary is not owned by the elevated updater")
	}
	return nil
}

func copyProtectedStagedBinary(dataDir, installPath string, expectedUID uint32, _ os.FileInfo) (*os.File, error) {
	source, err := OpenStagedBinary(StagedBinaryPath(dataDir), expectedUID)
	if err != nil {
		return nil, err
	}
	defer func() { _ = source.Close() }()
	tmp, err := os.CreateTemp(filepath.Dir(installPath), ".whois-update-protected-*")
	if err != nil {
		return nil, fmt.Errorf("create protected update copy: %w", err)
	}
	limited := &io.LimitedReader{R: source, N: maxStagedBinarySize + 1}
	written, copyErr := io.Copy(tmp, limited)
	if copyErr != nil {
		_ = tmp.Close()
		_ = os.Remove(tmp.Name())
		return nil, fmt.Errorf("copy staged update: %w", copyErr)
	}
	if written == 0 || written > maxStagedBinarySize {
		_ = tmp.Close()
		_ = os.Remove(tmp.Name())
		return nil, errors.New("staged update has an invalid size")
	}
	if err := tmp.Chmod(0600); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmp.Name())
		return nil, fmt.Errorf("secure protected update copy: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmp.Name())
		return nil, fmt.Errorf("sync protected update copy: %w", err)
	}
	return tmp, nil
}

func preservePreviousBinary(currentPath, previousPath string, original os.FileInfo) (resultErr error) {
	source, err := openRegularNoFollow(currentPath)
	if err != nil {
		return fmt.Errorf("open installed binary: %w", err)
	}
	defer func() { _ = source.Close() }()
	backup, err := os.OpenFile(previousPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return fmt.Errorf("create previous binary backup: %w", err)
	}
	defer func() {
		_ = backup.Close()
		if resultErr != nil {
			_ = os.Remove(previousPath)
		}
	}()
	if _, err := io.Copy(backup, source); err != nil {
		return fmt.Errorf("copy previous binary: %w", err)
	}
	if err := setInstalledBinaryMetadata(previousPath, original); err != nil {
		return fmt.Errorf("preserve previous binary metadata: %w", err)
	}
	if err := backup.Sync(); err != nil {
		return fmt.Errorf("sync previous binary backup: %w", err)
	}
	if err := backup.Close(); err != nil {
		return fmt.Errorf("close previous binary backup: %w", err)
	}
	if err := syncDirectory(filepath.Dir(previousPath)); err != nil {
		return err
	}
	return nil
}

func installProtectedBinary(sourcePath, destinationPath string) error {
	return replaceStagedFile(sourcePath, destinationPath)
}

func restorePreviousBinary(previousPath, binaryPath string) (resultErr error) {
	source, err := openRegularNoFollow(previousPath)
	if err != nil {
		return err
	}
	defer func() { _ = source.Close() }()
	original, err := source.Stat()
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(binaryPath), ".whois-rollback-*")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	defer func() {
		_ = tmp.Close()
		if resultErr != nil {
			_ = os.Remove(tmpPath)
		}
	}()
	if _, err := io.Copy(tmp, source); err != nil {
		return err
	}
	if err := setInstalledBinaryMetadata(tmpPath, original); err != nil {
		return err
	}
	if err := tmp.Sync(); err != nil {
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := replaceStagedFile(tmpPath, binaryPath); err != nil {
		return err
	}
	return syncDirectory(filepath.Dir(binaryPath))
}

func removeFailedCandidate(path string) error {
	return removeRegularIfPresent(path)
}

func CleanupDisplacedBinary(string) error { return nil }

func CleanupFailedCandidate(binaryPath string) error {
	return removeRegularIfPresent(binaryPath + ".failed")
}

func setInstalledBinaryMetadata(path string, original os.FileInfo) error {
	stat, ok := original.Sys().(*syscall.Stat_t)
	if !ok {
		return errors.New("cannot determine installed binary ownership")
	}
	if os.Geteuid() == 0 {
		if err := os.Chown(path, int(stat.Uid), int(stat.Gid)); err != nil {
			return fmt.Errorf("restore installed binary owner: %w", err)
		}
	} else {
		if stat.Uid != uint32(os.Geteuid()) {
			return errors.New("cannot restore binary owned by another user")
		}
		current, err := os.Stat(path)
		if err != nil {
			return err
		}
		currentStat, ok := current.Sys().(*syscall.Stat_t)
		if !ok {
			return errors.New("cannot determine temporary binary group")
		}
		if currentStat.Gid != stat.Gid {
			if err := os.Chown(path, -1, int(stat.Gid)); err != nil {
				return fmt.Errorf("restore installed binary group: %w", err)
			}
		}
	}
	if err := os.Chmod(path, original.Mode()); err != nil {
		return fmt.Errorf("restore installed binary mode: %w", err)
	}
	return nil
}

func syncInstalledBinary(path string) error {
	file, err := os.Open(path)
	if err != nil {
		return err
	}
	defer func() { _ = file.Close() }()
	return file.Sync()
}

func restartUpdatedCandidate(path, _ string, version string, _ ...LifecycleHooks) error {
	env := os.Environ()
	prefix := UpdateAttemptEnv + "="
	filtered := make([]string, 0, len(env)+1)
	for _, item := range env {
		if len(item) >= len(prefix) && item[:len(prefix)] == prefix {
			continue
		}
		filtered = append(filtered, item)
	}
	filtered = append(filtered, prefix+version)
	args := append([]string(nil), os.Args...)
	if len(args) == 0 {
		args = []string{path}
	} else {
		args[0] = path
	}
	return syscall.Exec(path, args, filtered)
}
