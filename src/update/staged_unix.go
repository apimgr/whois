//go:build !windows
// +build !windows

package update

import (
	"errors"
	"fmt"
	"os"
	"syscall"
)

func setPrivateFileMode(file *os.File) error {
	return file.Chmod(0600)
}

func protectPendingRecord(string) error { return nil }

func setServiceMarkerOwner(string) error { return nil }

func setStagedBinaryMode(file *os.File) error {
	return file.Chmod(0700)
}

func syncDirectory(path string) error {
	dir, err := os.Open(path)
	if err != nil {
		return fmt.Errorf("open update directory for sync: %w", err)
	}
	defer func() { _ = dir.Close() }()
	if err := dir.Sync(); err != nil {
		return fmt.Errorf("sync update directory: %w", err)
	}
	return nil
}

func replaceStagedFile(source, destination string) error {
	if info, err := os.Lstat(destination); err == nil {
		if !info.Mode().IsRegular() && info.Mode()&os.ModeSymlink == 0 {
			return errors.New("update destination is not a file")
		}
	} else if !os.IsNotExist(err) {
		return err
	}
	return os.Rename(source, destination)
}

func openRegularNoFollow(path string) (*os.File, error) {
	fd, err := syscall.Open(path, syscall.O_RDONLY|syscall.O_CLOEXEC|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return nil, err
	}
	file := os.NewFile(uintptr(fd), path)
	info, err := file.Stat()
	if err != nil {
		_ = file.Close()
		return nil, err
	}
	if !info.Mode().IsRegular() {
		_ = file.Close()
		return nil, errors.New("update artifact is not a regular file")
	}
	return file, nil
}

func validatePendingFile(file *os.File) error {
	info, err := file.Stat()
	if err != nil {
		return fmt.Errorf("inspect pending update record: %w", err)
	}
	if info.Mode().Perm()&0077 != 0 {
		return errors.New("pending update record permissions are not owner-only")
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return errors.New("cannot verify pending update record owner")
	}
	if stat.Uid != uint32(os.Geteuid()) {
		return errors.New("pending update record is not owned by the current effective user")
	}
	return nil
}

// OpenStagedBinary opens a regular staged file without following symlinks and
// verifies that its owner is the expected service UID.
func OpenStagedBinary(path string, expectedUID uint32) (*os.File, error) {
	file, err := openRegularNoFollow(path)
	if err != nil {
		return nil, fmt.Errorf("open staged binary without following symlinks: %w", err)
	}
	info, err := file.Stat()
	if err != nil {
		_ = file.Close()
		return nil, fmt.Errorf("inspect staged binary: %w", err)
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || stat.Uid != expectedUID {
		_ = file.Close()
		return nil, errors.New("staged binary owner does not match the service UID")
	}
	return file, nil
}
