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
