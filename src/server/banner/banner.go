// Package banner builds the server's lines for the shared startup renderer.
package banner

import (
	"strings"

	commonbanner "github.com/apimgr/whois/src/common/banner"
	"github.com/apimgr/whois/src/common/i18n"
)

// Info contains the user-facing values displayed at server startup.
type Info struct {
	AppName         string
	Version         string
	AppMode         string
	URLs            []string
	OnionURL        string
	I2PURL          string
	SMTPAddress     string
	StartupDatetime string
	AdminToken      string
	Lang            string
}

func bannerFor(info Info) commonbanner.Banner {
	modeIcon := "🔒"
	if strings.HasPrefix(info.AppMode, "development") {
		modeIcon = "🔧"
	}
	groups := [][]commonbanner.Line{
		{{Plain: info.AppName + " · " + info.Version, Fancy: "🚀 " + info.AppName + " · 📦 " + info.Version}},
		{{Icon: modeIcon, Plain: translated(info.Lang, "cli.running_in_mode_label") + ": " + info.AppMode}},
	}
	var overlays []commonbanner.Line
	for _, item := range []struct{ icon, key, value string }{
		{"🧅", "cli.banner_onion_label", info.OnionURL},
		{"🔗", "cli.banner_i2p_label", info.I2PURL},
		{"📧", "cli.banner_smtp_label", info.SMTPAddress},
	} {
		if item.value != "" {
			overlays = append(overlays, commonbanner.Line{Icon: item.icon, Plain: translated(info.Lang, item.key) + ": " + item.value})
		}
	}
	if len(overlays) > 0 {
		groups = append(groups, overlays)
	}
	var endpoints []commonbanner.Line
	for _, url := range info.URLs {
		endpoints = append(endpoints, commonbanner.Line{Icon: "📡", Plain: translated(info.Lang, "cli.banner_listening_label") + " " + url})
	}
	endpoints = append(endpoints, commonbanner.Line{Icon: "✅", Plain: translated(info.Lang, "cli.banner_started_label") + " " + info.StartupDatetime})
	groups = append(groups, endpoints)
	compact := info.AppName
	if len(info.URLs) > 0 {
		compact += " " + info.URLs[0]
	}
	var after []string
	if info.AdminToken != "" {
		after = append(after, translated(info.Lang, "cli.banner_admin_token_label")+": "+info.AdminToken)
	}
	return commonbanner.Banner{Groups: groups, Micro: compact, After: after}
}

func translated(lang, key string) string {
	return i18n.Translate(lang, key)
}

// Print renders the server startup lines through the shared binary banner renderer.
func Print(info Info) {
	commonbanner.Print(bannerFor(info))
}
