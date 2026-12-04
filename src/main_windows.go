//go:build windows

package main

import (
	"context"
	"fmt"
	"os"

	"github.com/apimgr/whois/src/app"
	"github.com/apimgr/whois/src/common/constants"
	"golang.org/x/sys/windows/svc"
)

func runApplication(args []string, info app.BuildInfo) int {
	isService, err := svc.IsWindowsService()
	if err != nil || !isService {
		return app.RunCLI(args, info)
	}
	if err := svc.Run(constants.InternalName, &windowsService{info: info}); err != nil {
		fmt.Fprintf(os.Stderr, "Windows service failed: %v\n", err)
		return 1
	}
	return 0
}

type windowsService struct {
	info app.BuildInfo
}

func (ws *windowsService) Execute(_ []string, requests <-chan svc.ChangeRequest, status chan<- svc.Status) (bool, uint32) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	result := make(chan int, 1)
	go func() { result <- app.RunCLIContext(ctx, []string{"serve"}, ws.info) }()

	status <- svc.Status{State: svc.StartPending}
	status <- svc.Status{State: svc.Running, Accepts: svc.AcceptStop | svc.AcceptShutdown}
	for {
		select {
		case code := <-result:
			status <- svc.Status{State: svc.StopPending}
			if code != 0 {
				return false, uint32(code)
			}
			return false, 0
		case request := <-requests:
			switch request.Cmd {
			case svc.Interrogate:
				status <- request.CurrentStatus
			case svc.Stop, svc.Shutdown:
				status <- svc.Status{State: svc.StopPending}
				cancel()
				code := <-result
				if code != 0 {
					return false, uint32(code)
				}
				return false, 0
			}
		}
	}
}
