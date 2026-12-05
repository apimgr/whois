// Package output provides terminal capability policy shared by binary output.
package output

import (
	"os"
	"strings"
	"sync/atomic"

	"golang.org/x/term"
)

var emojiSetting atomic.Int32

func init() { emojiSetting.Store(-1) }

// SetEmojiEnabled applies the configured emoji preference; nil restores automatic detection.
func SetEmojiEnabled(enabled *bool) {
	if enabled == nil {
		emojiSetting.Store(-1)
		return
	}
	if *enabled {
		emojiSetting.Store(1)
	} else {
		emojiSetting.Store(0)
	}
}

// EmojiEnabled reports whether decorative emoji are permitted on stdout.
func EmojiEnabled() bool {
	fd := int(os.Stdout.Fd())
	return emojiEnabled(term.IsTerminal(fd), os.Getenv("NO_COLOR"), os.Getenv("TERM"), emojiSetting.Load(), os.Getenv("CASWHOIS_OUTPUT_EMOJI"))
}

func emojiEnabled(isTerminal bool, noColor, terminal string, setting int32, environment string) bool {
	if !isTerminal || noColor != "" || strings.EqualFold(terminal, "dumb") {
		return false
	}
	if environment != "" {
		switch strings.ToLower(strings.TrimSpace(environment)) {
		case "1", "true", "yes", "on":
			return true
		case "0", "false", "no", "off":
			return false
		}
	}
	if setting >= 0 {
		return setting == 1
	}
	return true
}
