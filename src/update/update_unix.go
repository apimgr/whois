//go:build !windows
// +build !windows

package update

import (
	"fmt"
	"os"
	"syscall"
)

// replaceBinary replaces the companion CLI binary (Unix).
// On Unix, we can replace a running binary - the old binary stays in memory
// until the process exits, then the new one takes over on next start.
func replaceBinary(currentPath, newBinaryPath string) error {
	// Get current binary permissions
	info, err := os.Stat(currentPath)
	if err != nil {
		return fmt.Errorf("failed to stat current binary: %w", err)
	}

	// Create backup of current binary
	backupPath := currentPath + ".old"
	if err := os.Rename(currentPath, backupPath); err != nil {
		return fmt.Errorf("failed to backup current binary: %w", err)
	}

	// Move new binary to current path
	if err := os.Rename(newBinaryPath, currentPath); err != nil {
		// Restore backup on failure
		if restoreErr := os.Rename(backupPath, currentPath); restoreErr != nil {
			return fmt.Errorf("failed to replace binary: %w (also failed to restore backup: %v)", err, restoreErr)
		}
		return fmt.Errorf("failed to replace binary: %w", err)
	}

	// Restore permissions
	if err := os.Chmod(currentPath, info.Mode()); err != nil {
		return fmt.Errorf("failed to restore permissions: %w", err)
	}

	// Remove backup
	_ = os.Remove(backupPath)

	return nil
}

// reexecSelf re-executes the CLI with original args (Unix).
// Per AI.md PART 32, CLI re-execs after update to continue command.
func reexecSelf() error {
	exe, err := os.Executable()
	if err != nil {
		return fmt.Errorf("get executable path: %w", err)
	}
	return syscall.Exec(exe, os.Args, os.Environ())
}
