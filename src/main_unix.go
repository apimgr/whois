//go:build !windows

package main

import "github.com/apimgr/whois/src/app"

func runApplication(args []string, info app.BuildInfo) int {
	return app.RunCLI(args, info)
}
