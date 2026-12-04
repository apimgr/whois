package main

import (
	"os"

	"github.com/apimgr/whois/src/app"
)

func main() {
	info := app.BuildInfo{
		Version:      Version,
		CommitID:     CommitID,
		BuildEpoch:   BuildEpoch,
		BuildDate:    BuildDate,
		OfficialSite: OfficialSite,
	}
	os.Exit(runApplication(os.Args[1:], info))
}
