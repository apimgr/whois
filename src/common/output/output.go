// Package output provides terminal capability policy shared by binary output.
package output

import (
	"os"
	"strings"
	"sync/atomic"

	"github.com/apimgr/whois/src/config"
	"golang.org/x/term"
)

var (
	colorSetting atomic.Int32
	emojiSetting atomic.Int32
)

func init() {
	colorSetting.Store(-1)
	emojiSetting.Store(-1)
}

// SetColorEnabled applies the configured color preference; nil restores automatic detection.
func SetColorEnabled(enabled *bool) {
	if enabled == nil {
		colorSetting.Store(-1)
		return
	}
	if *enabled {
		colorSetting.Store(1)
	} else {
		colorSetting.Store(0)
	}
}

// ColorEnabled reports whether ANSI color is permitted for stdout.
func ColorEnabled(forceColor *bool) bool {
	fd := int(os.Stdout.Fd())
	return colorEnabled(term.IsTerminal(fd), os.Getenv("NO_COLOR"), os.Getenv("TERM"), forceColor, colorSetting.Load(), os.Getenv("CASWHOIS_OUTPUT_COLOR"))
}

func colorEnabled(isTerminal bool, noColor, terminal string, forceColor *bool, setting int32, environment string) bool {
	if !isTerminal || noColor != "" {
		return false
	}
	if forceColor != nil {
		return *forceColor
	}
	if strings.EqualFold(terminal, "dumb") {
		return false
	}
	if value, ok := parseBool(environment); ok {
		return value
	}
	if setting >= 0 {
		return setting == 1
	}
	return true
}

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
	if value, ok := parseBool(environment); ok {
		return value
	}
	if setting >= 0 {
		return setting == 1
	}
	return true
}

func parseBool(value string) (bool, bool) {
	if strings.TrimSpace(value) == "" {
		return false, false
	}
	parsed, err := config.ParseBool(value, false)
	return parsed, err == nil
}
