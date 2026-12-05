package banner

import "testing"

func TestBannerForBuildsServerLinesAndFirstRunLine(t *testing.T) {
	banner := bannerFor(Info{
		AppName: "caswhois", Version: "1.2.3", AppMode: "development [debugging]",
		URLs:     []string{"https://whois.example.test", "https://whois-alt.example.test"},
		OnionURL: "http://example.onion", I2PURL: "http://example.b32.i2p", SMTPAddress: "127.0.0.1:2525",
		StartupDatetime: "December 04, 2026 at 18:19:15 EST", AdminToken: "adm_firststart", Lang: "en",
	})
	if len(banner.Groups) != 4 {
		t.Fatalf("banner has %d groups, want title, mode, overlays, and endpoints", len(banner.Groups))
	}
	if got := banner.Groups[0][0].Plain; got != "caswhois · 1.2.3" {
		t.Errorf("title line = %q", got)
	}
	if got := banner.Groups[1][0].Plain; got != "Running in mode: development [debugging]" || banner.Groups[1][0].Icon != "🔧" {
		t.Errorf("mode line = %#v", banner.Groups[1][0])
	}
	wantOverlays := []string{"Tor: http://example.onion", "I2P: http://example.b32.i2p", "SMTP: 127.0.0.1:2525"}
	for index, want := range wantOverlays {
		if got := banner.Groups[2][index].Plain; got != want {
			t.Errorf("overlay line %d = %q, want %q", index, got, want)
		}
	}
	if len(banner.Groups[3]) != 3 || banner.Groups[3][0].Plain != "Listening on https://whois.example.test" || banner.Groups[3][2].Plain != "Server started on December 04, 2026 at 18:19:15 EST" {
		t.Errorf("endpoint lines = %#v", banner.Groups[3])
	}
	if banner.Micro != "caswhois https://whois.example.test" {
		t.Errorf("small line = %q", banner.Micro)
	}
	if len(banner.After) != 1 || banner.After[0] != "Admin token (shown once): adm_firststart" {
		t.Errorf("after lines = %#v", banner.After)
	}
}

func TestBannerForOmitsNonRunningOptionalLines(t *testing.T) {
	banner := bannerFor(Info{AppName: "caswhois", Version: "1.2.3", AppMode: "production", StartupDatetime: "now", Lang: "en"})
	if len(banner.Groups) != 3 || len(banner.Groups[2]) != 1 {
		t.Fatalf("groups without overlays = %#v", banner.Groups)
	}
	if len(banner.After) != 0 {
		t.Errorf("after lines without a newly generated token = %#v", banner.After)
	}
}
