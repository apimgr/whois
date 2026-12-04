//go:build windows
// +build windows

package update

import (
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"

	"github.com/apimgr/whois/src/common/constants"
	"github.com/apimgr/whois/src/svcmgr"
	"golang.org/x/sys/windows"
)

func CanManageInstall(binaryPath string) bool {
	info, err := os.Lstat(binaryPath)
	if err != nil || !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
		return false
	}
	dirInfo, err := os.Lstat(filepath.Dir(binaryPath))
	if err != nil || !dirInfo.IsDir() || dirInfo.Mode()&os.ModeSymlink != 0 {
		return false
	}
	if svcmgr.IsElevated() {
		return true
	}
	user, err := windows.Token(0).GetTokenUser()
	if err != nil {
		return false
	}
	fileOwner, err := windows.GetNamedSecurityInfo(binaryPath, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION)
	if err != nil || fileOwner == nil {
		return false
	}
	owner, _, err := fileOwner.Owner()
	if err != nil || !owner.Equals(user.User.Sid) {
		return false
	}
	dirOwner, err := windows.GetNamedSecurityInfo(filepath.Dir(binaryPath), windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION)
	if err != nil || dirOwner == nil {
		return false
	}
	directorySID, _, err := dirOwner.Owner()
	return err == nil && directorySID.Equals(user.User.Sid)
}

func validatePreviousBinary(path string) error {
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
		return errors.New("previous binary is not a regular file")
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
	if copyErr != nil || written == 0 || written > maxStagedBinarySize {
		_ = tmp.Close()
		_ = os.Remove(tmp.Name())
		if copyErr != nil {
			return nil, fmt.Errorf("copy staged update: %w", copyErr)
		}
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
	if err := backup.Chmod(original.Mode()); err != nil {
		return fmt.Errorf("preserve previous binary mode: %w", err)
	}
	if err := backup.Sync(); err != nil {
		return fmt.Errorf("sync previous binary backup: %w", err)
	}
	if err := backup.Close(); err != nil {
		return fmt.Errorf("close previous binary backup: %w", err)
	}
	return nil
}

func installProtectedBinary(sourcePath, destinationPath string) error {
	displacedPath := destinationPath + ".update-displaced"
	if err := removeRegularIfPresent(displacedPath); err != nil {
		return fmt.Errorf("clear prior displaced executable: %w", err)
	}
	if err := os.Rename(destinationPath, displacedPath); err != nil {
		return fmt.Errorf("rename running executable aside: %w", err)
	}
	if err := replaceStagedFile(sourcePath, destinationPath); err != nil {
		if restoreErr := os.Rename(displacedPath, destinationPath); restoreErr != nil {
			return fmt.Errorf("install candidate: %w; restore running executable: %v", err, restoreErr)
		}
		return fmt.Errorf("install candidate: %w", err)
	}
	_ = scheduleWindowsDelete(displacedPath)
	return nil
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
	return installProtectedBinary(tmpPath, binaryPath)
}

func removeFailedCandidate(path string) error {
	if err := removeRegularIfPresent(path); err == nil {
		return nil
	} else if os.IsNotExist(err) {
		return nil
	} else if scheduleErr := scheduleWindowsDelete(path); scheduleErr != nil {
		return fmt.Errorf("remove failed candidate: %w; schedule cleanup: %v", err, scheduleErr)
	}
	return nil
}

func CleanupDisplacedBinary(binaryPath string) error {
	return removeRegularIfPresent(binaryPath + ".update-displaced")
}

func CleanupFailedCandidate(binaryPath string) error {
	return removeFailedCandidate(binaryPath + ".failed")
}

func scheduleWindowsDelete(path string) error {
	pathPtr, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return err
	}
	return windows.MoveFileEx(pathPtr, nil, windows.MOVEFILE_DELAY_UNTIL_REBOOT)
}

func setInstalledBinaryMetadata(path string, original os.FileInfo) error {
	return os.Chmod(path, original.Mode())
}

func syncInstalledBinary(path string) error {
	file, err := os.Open(path)
	if err != nil {
		return err
	}
	defer func() { _ = file.Close() }()
	return file.Sync()
}

func restartUpdatedCandidate(path, version string) error {
	manager, err := svcmgr.NewServiceManager(constants.InternalName, constants.InternalName+" service", "WHOIS lookup service")
	if err != nil {
		return err
	}
	if manager.IsInstalled() {
		if err := manager.Restart(); err != nil {
			return fmt.Errorf("restart Windows service for staged update: %w", err)
		}
		return ErrRestartRequired
	}
	command := exec.Command(path, os.Args[1:]...)
	command.Env = append(os.Environ(), UpdateAttemptEnv+"="+version)
	command.Stdout = os.Stdout
	command.Stderr = os.Stderr
	command.Stdin = os.Stdin
	if err := command.Start(); err != nil {
		return fmt.Errorf("start updated binary: %w", err)
	}
	return ErrRestartRequired
}
