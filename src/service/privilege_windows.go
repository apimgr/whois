//go:build windows
// +build windows

package service

import (
	"fmt"
	"os"
	"os/exec"
	"os/user"
	"strings"
	"syscall"

	"golang.org/x/sys/windows"
	"golang.org/x/term"
)

// IsElevated returns true if running as Administrator (Windows)
func IsElevated() bool {
	return windows.Token(0).IsElevated()
}

func interactiveConsole() bool {
	return term.IsTerminal(int(os.Stdin.Fd())) && term.IsTerminal(int(os.Stdout.Fd()))
}

func interactiveDesktop() bool {
	user32 := syscall.NewLazyDLL("user32.dll")
	openInputDesktop := user32.NewProc("OpenInputDesktop")
	handle, _, _ := openInputDesktop.Call(0, 0, 0x0001)
	if handle == 0 {
		return false
	}
	user32.NewProc("CloseDesktop").Call(handle)
	return true
}

func confirmEscalation() error {
	if interactiveDesktop() {
		return nil // ShellExecute's UAC dialog obtains consent from Windows.
	}
	if !interactiveConsole() {
		return fmt.Errorf("privilege escalation is unavailable in a non-interactive process")
	}
	fmt.Print("Choose Windows runas command-line elevation? [y/N]: ")
	var response string
	if _, err := fmt.Scanln(&response); err != nil {
		return fmt.Errorf("read escalation choice: %w", err)
	}
	if !strings.EqualFold(response, "y") {
		return fmt.Errorf("escalation declined")
	}
	return nil
}

// CanEscalate checks if user can escalate via UAC (Windows)
func CanEscalate() bool {
	// If already elevated, no need to escalate
	if IsElevated() {
		return true
	}
	return interactiveDesktop() || interactiveConsole()
}

// ExecElevated re-executes with elevated privileges via UAC (Windows)
func ExecElevated(args []string) error {
	exe, err := os.Executable()
	if err != nil {
		return fmt.Errorf("getting executable path: %w", err)
	}
	cwd, err := os.Getwd()
	if err != nil {
		return fmt.Errorf("getting working directory: %w", err)
	}
	if interactiveDesktop() {
		argStr := strings.Join(args[1:], " ")
		return windows.ShellExecute(0, windows.StringToUTF16Ptr("runas"), windows.StringToUTF16Ptr(exe), windows.StringToUTF16Ptr(argStr), windows.StringToUTF16Ptr(cwd), windows.SW_NORMAL)
	}
	if !interactiveConsole() {
		return fmt.Errorf("privilege escalation is unavailable in a non-interactive process")
	}
	current, err := user.Current()
	if err != nil {
		return fmt.Errorf("getting current user for runas: %w", err)
	}
	command := `"` + strings.ReplaceAll(exe, `"`, `\"`) + `" ` + strings.Join(args[1:], " ")
	cmd := exec.Command("runas", "/user:"+current.Username, command)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	return cmd.Run()
}
