//go:build windows

package svcmgr

import (
	"fmt"

	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"
)

func QueryWindowsServiceState(name string) (string, error) {
	manager, err := mgr.Connect()
	if err != nil {
		return "unknown", fmt.Errorf("connect to service control manager: %w", err)
	}
	defer manager.Disconnect()
	service, err := manager.OpenService(name)
	if err != nil {
		return "unknown", fmt.Errorf("open service %q: %w", name, err)
	}
	defer service.Close()
	status, err := service.Query()
	if err != nil {
		return "unknown", fmt.Errorf("query service %q: %w", name, err)
	}
	switch status.State {
	case svc.Stopped:
		return "stopped", nil
	case svc.StartPending:
		return "start_pending", nil
	case svc.StopPending:
		return "stop_pending", nil
	case svc.Running:
		return "running", nil
	case svc.ContinuePending:
		return "continue_pending", nil
	case svc.PausePending:
		return "pause_pending", nil
	case svc.Paused:
		return "paused", nil
	default:
		return fmt.Sprintf("unknown (%d)", status.State), nil
	}
}
