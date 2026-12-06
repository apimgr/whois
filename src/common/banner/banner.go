// Package banner renders the shared startup banner used by every binary.
package banner

import (
	"fmt"
	"os"
	"strings"

	"github.com/apimgr/whois/src/common/output"
	"github.com/apimgr/whois/src/logger"
	"github.com/charmbracelet/lipgloss"
	"golang.org/x/term"
)

// Line defines the plain and decorated forms of a startup line.
type Line struct {
	Icon  string
	Plain string
	Fancy string
}

func (l Line) fancy() string {
	if l.Fancy != "" {
		return l.Fancy
	}
	if l.Icon != "" {
		return l.Icon + " " + l.Plain
	}
	return l.Plain
}

// Banner groups lines for boxed rendering and carries compact and after-banner lines.
type Banner struct {
	Groups [][]Line
	Micro  string
	After  []string
}

// Render builds the complete banner as a single string for the current stdout.
func Render(b Banner) string {
	fd := int(os.Stdout.Fd())
	width, _, err := term.GetSize(fd)
	return render(b, width, err == nil && term.IsTerminal(fd), os.Getenv("NO_COLOR") != "" || os.Getenv("TERM") == "dumb" || !output.EmojiEnabled())
}

func render(b Banner, width int, isTerminal, plain bool) string {
	var out strings.Builder
	writeLines := func(fancy bool) {
		for _, group := range b.Groups {
			for _, item := range group {
				if fancy {
					out.WriteString(item.fancy())
				} else {
					out.WriteString(item.Plain)
				}
				out.WriteByte('\n')
			}
		}
	}
	switch {
	case !isTerminal || plain:
		writeLines(false)
	case width < 40:
		out.WriteString(renderMicro(b.Micro, width))
	case width < 60:
		writeLines(false)
	case width < 80:
		writeLines(true)
	default:
		if boxed, ok := renderBox(b.Groups, width); ok {
			out.WriteString(boxed)
		} else {
			writeLines(true)
		}
	}
	for _, line := range b.After {
		out.WriteString(line + "\n")
	}
	return out.String()
}

func renderMicro(micro string, width int) string {
	if lipgloss.Width(micro) <= width {
		return micro + "\n"
	}
	separator := strings.LastIndex(micro, " ")
	if separator <= 0 || separator == len(micro)-1 {
		return lipgloss.NewStyle().Width(width).Render(micro) + "\n"
	}
	name, address := micro[:separator], micro[separator+1:]
	return name + "\n" + lipgloss.NewStyle().Width(width).Render(address) + "\n"
}

func renderBox(groups [][]Line, width int) (string, bool) {
	inner := 0
	for _, group := range groups {
		for _, item := range group {
			inner = max(inner, lipgloss.Width(item.fancy()))
		}
	}
	if inner+6 > width {
		return "", false
	}
	bar := strings.Repeat("─", inner+4)
	var out strings.Builder
	out.WriteString("╭" + bar + "╮\n")
	for i, group := range groups {
		if i > 0 {
			out.WriteString("├" + bar + "┤\n")
		}
		for _, item := range group {
			fancy := item.fancy()
			out.WriteString("│  " + fancy + strings.Repeat(" ", inner-lipgloss.Width(fancy)) + "  │\n")
		}
	}
	out.WriteString("╰" + bar + "╯\n")
	return out.String(), true
}

// Print writes the complete banner in one write while holding the shared console lock.
func Print(b Banner) {
	logger.ConsoleMu.Lock()
	defer logger.ConsoleMu.Unlock()
	_, _ = fmt.Fprint(os.Stdout, Render(b))
}

// PrintSimple writes a short status marker.
func PrintSimple(title string) {
	if !output.EmojiEnabled() {
		fmt.Printf("[%s]\n", title)
	} else {
		fmt.Printf("▶ %s\n", title)
	}
}

// PrintStatus writes a status message with a plain prefix in dumb terminals.
func PrintStatus(status, message string) {
	if !output.EmojiEnabled() {
		fmt.Printf("[%s] %s\n", strings.ToUpper(status), message)
		return
	}
	prefix := map[string]string{"ok": "✓", "success": "✓", "done": "✓", "error": "✗", "fail": "✗", "failed": "✗", "warn": "⚠", "warning": "⚠", "info": "ℹ"}[strings.ToLower(status)]
	if prefix == "" {
		prefix = "•"
	}
	fmt.Printf("%s %s\n", prefix, message)
}

func PrintError(message string)   { PrintStatus("error", message) }
func PrintSuccess(message string) { PrintStatus("success", message) }
func PrintWarning(message string) { PrintStatus("warning", message) }
func PrintInfo(message string)    { PrintStatus("info", message) }
