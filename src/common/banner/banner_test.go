package banner

import (
	"strings"
	"testing"

	"github.com/charmbracelet/lipgloss"
)

func TestRenderResponsiveLayouts(t *testing.T) {
	banner := Banner{
		Groups: [][]Line{
			{{Plain: "caswhois · 1.2.3", Fancy: "🚀 caswhois · 📦 1.2.3"}},
			{{Icon: "🔧", Plain: "Running in mode: development [debugging]"}},
			{{Icon: "📡", Plain: "Listening on https://whois.example.test"}, {Icon: "✅", Plain: "Server started on December 04, 2026 at 18:19:15 EST"}},
		},
		Micro: "caswhois https://whois.example.test",
		After: []string{"Admin token (shown once): adm_firststart"},
	}
	tests := []struct {
		name       string
		width      int
		terminal   bool
		plain      bool
		want       string
		wantAbsent string
	}{
		{name: "plain pipe", width: 120, want: "Running in mode: development [debugging]", wantAbsent: "🚀"},
		{name: "plain environment", width: 120, terminal: true, plain: true, want: "Server started on December 04, 2026 at 18:19:15 EST", wantAbsent: "╭"},
		{name: "boxed", width: 120, terminal: true, want: "╭", wantAbsent: "ASCII"},
		{name: "large lines", width: 70, terminal: true, want: "📡 Listening on https://whois.example.test", wantAbsent: "╭"},
		{name: "medium", width: 50, terminal: true, want: "Listening on https://whois.example.test", wantAbsent: "📡"},
		{name: "micro", width: 39, terminal: true, want: "caswhois https://whois.example.test", wantAbsent: "Running in mode"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			got := render(banner, test.width, test.terminal, test.plain)
			if !strings.Contains(got, test.want) {
				t.Fatalf("rendered banner does not contain %q:\n%s", test.want, got)
			}
			if strings.Contains(got, test.wantAbsent) {
				t.Fatalf("rendered banner unexpectedly contains %q:\n%s", test.wantAbsent, got)
			}
			if !strings.HasSuffix(got, "Admin token (shown once): adm_firststart\n") {
				t.Fatalf("admin token is not the final line after the banner:\n%s", got)
			}
		})
	}
}

func TestRenderBoxFallsBackWhenItWouldExceedWidth(t *testing.T) {
	longURL := "https://a-very-long-hostname-that-cannot-fit-in-an-eighty-column-terminal.example.test"
	banner := Banner{Groups: [][]Line{
		{{Plain: "caswhois · 1.2.3", Fancy: "🚀 caswhois · 📦 1.2.3"}},
		{{Icon: "📡", Plain: "Listening on " + longURL}},
	}, Micro: "caswhois " + longURL}
	got := render(banner, 80, true, false)
	if strings.Contains(got, "╭") || !strings.Contains(got, "📡 Listening on "+longURL) {
		t.Fatalf("long URL did not use the undecorated wide layout:\n%s", got)
	}
}

func TestRenderMicroWrapsNameAndLongAddress(t *testing.T) {
	got := renderMicro("caswhois https://a-very-long-hostname.example.test", 12)
	for _, line := range strings.Split(strings.TrimSuffix(got, "\n"), "\n") {
		if lipgloss.Width(line) > 12 {
			t.Fatalf("micro banner line exceeds terminal width: %q", line)
		}
	}
	if !strings.HasPrefix(got, "caswhois\n") {
		t.Fatalf("micro banner did not put the name and URL on separate lines:\n%s", got)
	}
}

func TestRenderAfterLinesNeverEnterTheBox(t *testing.T) {
	banner := Banner{
		Groups: [][]Line{{{Plain: "Server started on date", Icon: "✅"}}},
		After:  []string{"Admin token: adm_secret"},
	}
	got := render(banner, 80, true, false)
	boxEnd := strings.Index(got, "╰")
	token := strings.Index(got, "Admin token: adm_secret")
	if boxEnd < 0 || token <= boxEnd {
		t.Fatalf("after line is not outside and after the box:\n%s", got)
	}
}
