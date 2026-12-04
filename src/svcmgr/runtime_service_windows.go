//go:build windows
// +build windows

package svcmgr

import "golang.org/x/sys/windows/svc"

// IsRunningAsService reports whether Windows started the process through SCM.
func IsRunningAsService() bool {
	isService, err := svc.IsWindowsService()
	return err == nil && isService
}
