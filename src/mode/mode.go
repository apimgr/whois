// Package mode tracks the application operating mode (AI.md PART 6).
package mode

import (
	"os"
	"runtime"
	"strings"

	"github.com/apimgr/whois/src/config"
)

var (
	currentMode   = Production
	debugEnabled  = false
	debugExplicit = false
)

// AppMode represents the application operating mode.
type AppMode int

const (
	// Production is the default mode — minimal logging, strict security.
	Production AppMode = iota
	// Development enables verbose logging, relaxed CORS, debug endpoints.
	Development
	// Debug enables development behavior with maximum diagnostic logging.
	Debug
)

// String returns the string representation of the mode.
func (m AppMode) String() string {
	switch m {
	case Development:
		return "development"
	case Debug:
		return "debug"
	default:
		return "production"
	}
}

// NormalizeAppMode maps supported mode names and shortcuts to canonical values.
func NormalizeAppMode(value string) (string, bool) {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "prod", "production":
		return "production", true
	case "dev", "devel", "development":
		return "development", true
	case "debug":
		return "debug", true
	default:
		return "", false
	}
}

// SetAppMode sets the application mode.
func SetAppMode(m string) {
	switch normalized, ok := NormalizeAppMode(m); {
	case ok && normalized == "development":
		currentMode = Development
	case ok && normalized == "debug":
		currentMode = Debug
	case !ok || normalized == "production":
		currentMode = Production
	}
	if !debugExplicit {
		debugEnabled = currentMode == Debug
	}
	updateAppModeProfilingSettings()
}

// SetDebugEnabled enables or disables debug mode.
func SetDebugEnabled(enabled bool) {
	debugExplicit = true
	debugEnabled = enabled
	updateAppModeProfilingSettings()
}

// ConfigureAppMode applies one fully resolved mode and debug setting.
func ConfigureAppMode(appMode string, debug bool) {
	debugExplicit = false
	SetAppMode(appMode)
	SetDebugEnabled(debug)
}

// updateAppModeProfilingSettings enables/disables profiling based on the debug flag.
func updateAppModeProfilingSettings() {
	if debugEnabled {
		// Enable profiling when debug is on
		runtime.SetBlockProfileRate(1)
		runtime.SetMutexProfileFraction(1)
	} else {
		// Disable profiling when debug is off
		runtime.SetBlockProfileRate(0)
		runtime.SetMutexProfileFraction(0)
	}
}

// GetCurrentAppMode returns the current application mode.
func GetCurrentAppMode() AppMode {
	return currentMode
}

// IsAppModeDev returns true if in development mode.
func IsAppModeDev() bool {
	return currentMode == Development || currentMode == Debug
}

// IsAppModeProd returns true if in production mode.
func IsAppModeProd() bool {
	return currentMode == Production
}

// IsDebugEnabled returns true if debug mode is enabled (--debug or DEBUG=true).
func IsDebugEnabled() bool {
	return debugEnabled
}

// GetAppModeString returns the mode string with a debug suffix if enabled.
func GetAppModeString() string {
	s := currentMode.String()
	if debugEnabled {
		s += " [debugging]"
	}
	return s
}

// FromEnv sets mode and debug from environment variables.
// MODE=debug is an alias for development mode + debug on, but an
// explicitly set DEBUG env var (truthy OR falsy) always wins over the
// alias — MODE=debug DEBUG=false runs development mode with debug off.
// The --debug CLI flag (applied after this) wins over both.
func FromEnv() {
	if m := os.Getenv("MODE"); m != "" {
		SetAppMode(m)
	}
	if v, set := os.LookupEnv("DEBUG"); set && v != "" {
		if parsed, err := config.ParseBool(v, false); err == nil {
			SetDebugEnabled(parsed)
		}
	}
}
