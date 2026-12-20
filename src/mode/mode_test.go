package mode

import (
	"os"
	"testing"
)

func resetMode() {
	currentMode = Production
	debugEnabled = false
	debugExplicit = false
}

func TestAppModeString(t *testing.T) {
	cases := []struct {
		mode AppMode
		want string
	}{
		{Production, "production"},
		{Development, "development"},
		{Debug, "debug"},
		{AppMode(99), "production"},
	}
	for _, tc := range cases {
		if got := tc.mode.String(); got != tc.want {
			t.Errorf("AppMode(%d).String() = %q, want %q", tc.mode, got, tc.want)
		}
	}
}

func TestSetAppMode(t *testing.T) {
	defer resetMode()

	cases := []struct {
		input string
		want  AppMode
	}{
		{"dev", Development},
		{"devel", Development},
		{"development", Development},
		{"DEVELOPMENT", Development},
		{"production", Production},
		{"", Production},
		{"unknown", Production},
	}
	for _, tc := range cases {
		SetAppMode(tc.input)
		if GetCurrentAppMode() != tc.want {
			t.Errorf("SetAppMode(%q) -> GetCurrentAppMode() = %v, want %v", tc.input, GetCurrentAppMode(), tc.want)
		}
	}
}

func TestSetAppModeDebugAlias(t *testing.T) {
	defer resetMode()

	SetAppMode("debug")
	if GetCurrentAppMode() != Debug || !IsAppModeDev() {
		t.Error("SetAppMode(\"debug\") did not preserve the debug application mode")
	}
	if !IsDebugEnabled() {
		t.Error("SetAppMode(\"debug\") did not enable debug")
	}
}

func TestIsAppModeDevProd(t *testing.T) {
	defer resetMode()

	SetAppMode("production")
	if !IsAppModeProd() || IsAppModeDev() {
		t.Error("production mode not reflected by IsAppModeProd/IsAppModeDev")
	}

	SetAppMode("development")
	if !IsAppModeDev() || IsAppModeProd() {
		t.Error("development mode not reflected by IsAppModeProd/IsAppModeDev")
	}
}

func TestSetDebugEnabled(t *testing.T) {
	defer resetMode()

	SetDebugEnabled(true)
	if !IsDebugEnabled() {
		t.Error("SetDebugEnabled(true) did not enable debug")
	}
	SetDebugEnabled(false)
	if IsDebugEnabled() {
		t.Error("SetDebugEnabled(false) did not disable debug")
	}
}

func TestGetAppModeString(t *testing.T) {
	defer resetMode()

	SetAppMode("production")
	SetDebugEnabled(false)
	if got := GetAppModeString(); got != "production" {
		t.Errorf("GetAppModeString() = %q, want %q", got, "production")
	}

	SetDebugEnabled(true)
	if got := GetAppModeString(); got != "production [debugging]" {
		t.Errorf("GetAppModeString() = %q, want %q", got, "production [debugging]")
	}
}

func TestFromEnvMode(t *testing.T) {
	defer resetMode()
	defer func() { _ = os.Unsetenv("MODE") }()
	defer func() { _ = os.Unsetenv("DEBUG") }()

	_ = os.Setenv("MODE", "development")
	_ = os.Unsetenv("DEBUG")
	FromEnv()

	if !IsAppModeDev() {
		t.Error("FromEnv() with MODE=development did not set development mode")
	}
}

func TestFromEnvDebugOverridesAlias(t *testing.T) {
	defer resetMode()
	defer func() { _ = os.Unsetenv("MODE") }()
	defer func() { _ = os.Unsetenv("DEBUG") }()

	_ = os.Setenv("MODE", "debug")
	_ = os.Setenv("DEBUG", "false")
	FromEnv()

	if GetCurrentAppMode() != Debug || !IsAppModeDev() {
		t.Error("FromEnv() with MODE=debug did not set debug mode")
	}
	if IsDebugEnabled() {
		t.Error("FromEnv() with explicit DEBUG=false did not override the debug alias")
	}
}

func TestFromEnvInvalidDebugKeepsModeDefault(t *testing.T) {
	defer resetMode()
	t.Setenv("MODE", "debug")
	t.Setenv("DEBUG", "invalid")

	FromEnv()

	if GetCurrentAppMode() != Debug || !IsDebugEnabled() {
		t.Error("invalid DEBUG value should leave the debug mode default enabled")
	}
}

func TestFromEnvNoVars(t *testing.T) {
	defer resetMode()
	_ = os.Unsetenv("MODE")
	_ = os.Unsetenv("DEBUG")

	SetAppMode("development")
	SetDebugEnabled(true)
	FromEnv()

	if !IsAppModeDev() || !IsDebugEnabled() {
		t.Error("FromEnv() with no env vars set should leave mode/debug unchanged")
	}
}

func TestModeAndDebugPrecedence(t *testing.T) {
	defer resetMode()

	SetAppMode("debug")
	if !IsDebugEnabled() {
		t.Fatal("debug mode did not default the debug flag on")
	}
	SetDebugEnabled(false)
	SetAppMode("debug")
	if IsDebugEnabled() {
		t.Fatal("an explicit debug setting was overridden by the mode default")
	}
	if got := GetAppModeString(); got != "debug" {
		t.Fatalf("GetAppModeString() = %q, want debug", got)
	}

	ConfigureAppMode("development", true)
	if GetCurrentAppMode() != Development || !IsDebugEnabled() {
		t.Fatal("ConfigureAppMode did not apply the resolved mode and debug flag")
	}
}
