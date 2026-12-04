//go:build !windows
// +build !windows

package svcmgr

// IsRunningAsService reports whether the process is running as a Windows service.
func IsRunningAsService() bool { return false }
