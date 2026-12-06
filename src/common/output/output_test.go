package output

import "testing"

func TestEmojiDisabledByNoColorEvenWhenConfigured(t *testing.T) {
	enabled := true
	SetEmojiEnabled(&enabled)
	t.Cleanup(func() { SetEmojiEnabled(nil) })
	t.Setenv("NO_COLOR", "1")
	if EmojiEnabled() {
		t.Fatal("EmojiEnabled() = true with NO_COLOR set")
	}
}

func TestEmojiEnvironmentOverridesConfig(t *testing.T) {
	if !emojiEnabled(true, "", "xterm", 0, "true") {
		t.Fatal("an explicit true environment value did not override a false config value")
	}
	if emojiEnabled(true, "1", "xterm", 1, "true") {
		t.Fatal("NO_COLOR did not override the environment and config")
	}
}

func TestColorOutputPolicy(t *testing.T) {
	force := true
	off := false
	tests := []struct {
		name        string
		terminal    bool
		noColor     string
		term        string
		force       *bool
		setting     int32
		environment string
		want        bool
	}{
		{name: "forced on under dumb terminal", terminal: true, term: "dumb", force: &force, want: true},
		{name: "no color overrides forced on", terminal: true, noColor: "1", force: &force},
		{name: "pipe blocks forced on", force: &force},
		{name: "flag overrides environment", terminal: true, force: &off, environment: "true"},
		{name: "environment overrides config", terminal: true, setting: 0, environment: "yes", want: true},
		{name: "dumb blocks environment", terminal: true, term: "dumb", environment: "true"},
		{name: "config disables color", terminal: true, setting: 0},
		{name: "auto enables capable terminal", terminal: true, term: "xterm", setting: -1, want: true},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			got := colorEnabled(test.terminal, test.noColor, test.term, test.force, test.setting, test.environment)
			if got != test.want {
				t.Fatalf("colorEnabled() = %v, want %v", got, test.want)
			}
		})
	}
}
