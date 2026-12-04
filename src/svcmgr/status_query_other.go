//go:build !windows

package svcmgr

import "errors"

func QueryWindowsServiceState(string) (string, error) {
	return "unknown", errors.New("windows Service Control Manager is unavailable")
}
