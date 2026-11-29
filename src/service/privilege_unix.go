//go:build !windows
// +build !windows

package service

import (
	"fmt"
	"os"
	"os/exec"
	"os/user"
	"runtime"
	"strings"

	"golang.org/x/term"
)

// isElevatedFn is the privilege-detection implementation; tests may replace it.
var isElevatedFn = defaultIsElevated

// canEscalateFn is the escalation-check implementation; tests may replace it.
var canEscalateFn = defaultCanEscalate

// execElevatedFn is the privilege-escalation implementation; tests may replace it.
var execElevatedFn = defaultExecElevated

// defaultIsElevated returns true when the effective UID is 0 (Unix).
func defaultIsElevated() bool {
	return os.Geteuid() == 0
}

// IsElevated returns true if running as root (Unix).
func IsElevated() bool {
	return isElevatedFn()
}

// escalationOrder returns the platform-supported escalation methods in order.
func escalationOrder() []string {
	switch runtime.GOOS {
	case "linux":
		return []string{"sudo", "doas", "pkexec", "su"}
	case "darwin":
		return []string{"sudo", "osascript"}
	case "freebsd", "openbsd", "netbsd", "dragonfly":
		return []string{"doas", "sudo", "su"}
	default:
		return nil
	}
}

func interactiveTerminal() bool {
	return term.IsTerminal(int(os.Stdin.Fd())) && term.IsTerminal(int(os.Stdout.Fd()))
}

func confirmEscalation() error {
	if !interactiveTerminal() {
		if (runtime.GOOS == "linux" && canUseMethod("pkexec")) || (runtime.GOOS == "darwin" && canUseMethod("osascript")) {
			return nil
		}
		return fmt.Errorf("privilege escalation requires an interactive terminal")
	}
	fmt.Print("Escalate? [Y/n]: ")
	var response string
	if _, err := fmt.Scanln(&response); err != nil {
		return fmt.Errorf("read escalation confirmation: %w", err)
	}
	if response != "" && response != "y" && response != "Y" {
		return fmt.Errorf("escalation declined")
	}
	return nil
}

func graphicalSession() bool {
	if os.Getenv("DISPLAY") != "" || os.Getenv("WAYLAND_DISPLAY") != "" {
		return true
	}
	return runtime.GOOS == "darwin" && os.Getenv("TERM_PROGRAM") != "" && os.Getenv("SSH_CONNECTION") == ""
}

// canUseMethod reports whether the given escalation method is usable on this
// system. sudo additionally accepts group-based access (sudo/wheel/admin)
// even without a cached passwordless credential, since the user will simply
// be prompted for a password.
func canUseMethod(method string) bool {
	switch method {
	case "sudo":
		u, err := user.Current()
		if err == nil {
			groups, _ := u.GroupIds()
			for _, gid := range groups {
				group, _ := user.LookupGroupId(gid)
				if group != nil && group.Name == "admin" && runtime.GOOS == "darwin" {
					return true
				}
				if group != nil && runtime.GOOS == "linux" && (group.Name == "sudo" || group.Name == "wheel" || group.Name == "admin") {
					return true
				}
			}
		}
		if _, err := exec.LookPath("sudo"); err != nil {
			return false
		}
		return exec.Command("sudo", "-n", "true").Run() == nil
	case "su":
		// su cannot be probed without requesting the root password. It is only
		// attempted after explicit consent, from an interactive terminal.
		return false
	case "pkexec":
		if runtime.GOOS != "linux" || !graphicalSession() {
			return false
		}
		_, err := exec.LookPath("pkexec")
		return err == nil
	case "osascript":
		if runtime.GOOS != "darwin" || !graphicalSession() {
			return false
		}
		_, err := exec.LookPath("osascript")
		return err == nil
	case "doas":
		if runtime.GOOS != "linux" && runtime.GOOS != "freebsd" && runtime.GOOS != "openbsd" && runtime.GOOS != "netbsd" && runtime.GOOS != "dragonfly" {
			return false
		}
		if _, err := exec.LookPath("doas"); err != nil {
			return false
		}
		if exec.Command("doas", "-n", "true").Run() == nil {
			return true
		}
		return exec.Command("doas", "-C", "/etc/doas.conf", "true").Run() == nil
	default:
		return false
	}
}

// defaultCanEscalate contains the real privilege-escalation check implementation.
func defaultCanEscalate() bool {
	for _, method := range escalationOrder() {
		if canUseMethod(method) {
			return true
		}
	}
	return false
}

// CanEscalate checks if the current user can escalate privileges (Unix).
func CanEscalate() bool {
	return canEscalateFn()
}

// runElevated re-executes args using the given escalation method.
func runElevated(method string, args []string) error {
	var cmd *exec.Cmd
	switch method {
	case "sudo":
		cmd = exec.Command("sudo", args...)
	case "su":
		if !interactiveTerminal() {
			return fmt.Errorf("su fallback requires an interactive terminal")
		}
		// su -c takes a single shell command string; quote each argument.
		quoted := make([]string, len(args))
		for i, a := range args {
			quoted[i] = "'" + strings.ReplaceAll(a, "'", `'\''`) + "'"
		}
		cmd = exec.Command("su", "-c", strings.Join(quoted, " "))
	case "pkexec":
		cmd = exec.Command("pkexec", args...)
	case "osascript":
		if !graphicalSession() || len(args) == 0 {
			return fmt.Errorf("macOS administrator prompt requires a graphical session")
		}
		// osascript accepts a script argument; quote the command arguments as
		// AppleScript string literals before asking System Events to authorize.
		quoted := make([]string, len(args))
		for i, arg := range args {
			quoted[i] = "'" + strings.ReplaceAll(arg, "'", "'\\''") + "'"
		}
		shellCommand := strings.Join(quoted, " ")
		appleString := `"` + strings.ReplaceAll(strings.ReplaceAll(shellCommand, `\`, `\\`), `"`, `\"`) + `"`
		script := `do shell script ` + appleString + ` with administrator privileges`
		cmd = exec.Command("osascript", "-e", script)
	case "doas":
		cmd = exec.Command("doas", args...)
	default:
		return fmt.Errorf("unsupported escalation method: %s", method)
	}

	cmd.Stdin = os.Stdin
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	return cmd.Run()
}

// defaultExecElevated is the real privilege-escalation implementation. It
// tries each available escalation method in the OS-specific order until one
// succeeds at launching (not necessarily succeeding at the elevated command).
func defaultExecElevated(args []string) error {
	methods := escalationOrder()
	for _, method := range methods {
		if method == "su" {
			if !interactiveTerminal() {
				continue
			}
			// su is a post-consent final fallback, never a detection method.
			return runElevated(method, args)
		}
		if !canUseMethod(method) {
			continue
		}
		if err := runElevated(method, args); err == nil {
			return nil
		}
	}
	return fmt.Errorf("no privilege escalation method succeeded (tried: %s)", strings.Join(methods, ", "))
}

// ExecElevated re-executes with elevated privileges (Unix).
func ExecElevated(args []string) error {
	return execElevatedFn(args)
}
