package main

import (
	"bufio"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/apimgr/whois/src/client/config"
	"github.com/apimgr/whois/src/client/display"
	"github.com/apimgr/whois/src/client/lookup"
	"github.com/apimgr/whois/src/client/serveraddr"
	"github.com/apimgr/whois/src/client/setup"
	"github.com/apimgr/whois/src/client/tui"
	commonbanner "github.com/apimgr/whois/src/common/banner"
	"github.com/apimgr/whois/src/common/i18n"
	"github.com/apimgr/whois/src/common/output"
	commonconfig "github.com/apimgr/whois/src/config"
	"github.com/apimgr/whois/src/update"
	"github.com/charmbracelet/lipgloss"
	"github.com/muesli/termenv"
)

// Build info — set via -ldflags at build time
var (
	clientOutputLanguage = "en"
	Version              = "dev"
	CommitID             = "unknown"
	BuildEpoch           = "0"
	BuildDate            = "N/A"
	OfficialSite         = ""
)

func init() {
	if epoch, err := strconv.ParseInt(BuildEpoch, 10, 64); err == nil && epoch > 0 {
		BuildDate = time.Unix(epoch, 0).UTC().Format(time.RFC3339)
	}
}

func main() {
	os.Exit(run(os.Args[1:]))
}

// run parses args and drives the CLI, returning an exit code.
func run(args []string) int {
	var (
		flagHelp      bool
		flagServer    string
		flagToken     string
		flagTokenFile string
		flagOutput    string
		flagFormat    string
		flagNoColor   bool
		flagLang      string
		flagColor     string
		flagUpdate    string
		flagDebug     bool
		flagVersion   bool
		flagStatus    bool
		flagConfig    string
	)

	// --shell is handled before flag parsing since it takes positional
	// arguments (completions|init|help [SHELL]) rather than a single value
	// (AI.md PART 32: "Shell Completions").
	if len(args) > 0 && args[0] == "--shell" {
		return handleShellCommand(args[1:])
	}

	fs := flag.NewFlagSet(filepath.Base(os.Args[0]), flag.ContinueOnError)
	fs.SetOutput(os.Stderr)

	fs.BoolVar(&flagHelp, "help", false, "Show help message")
	fs.BoolVar(&flagHelp, "h", false, "Show help message")
	fs.StringVar(&flagServer, "server", "", "Server base URL")
	fs.StringVar(&flagToken, "token", "", "API token")
	fs.StringVar(&flagTokenFile, "token-file", "", "Read API token from file")
	fs.StringVar(&flagOutput, "output", "", "Output format: json/table/plain (default: table)")
	fs.StringVar(&flagFormat, "format", "", "Output format alias for --output")
	fs.BoolVar(&flagNoColor, "no-color", false, "Disable color output")
	fs.StringVar(&flagLang, "lang", "", "Language code ("+strings.Join(i18n.SupportedLanguages(), ", ")+")")
	fs.StringVar(&flagColor, "color", "auto", "Color output: auto/on/off (default: auto)")
	fs.StringVar(&flagUpdate, "update", "", "Update command: check/yes (uses configured server)")
	fs.BoolVar(&flagDebug, "debug", false, "Debug mode")
	fs.BoolVar(&flagVersion, "version", false, "Show version information")
	fs.BoolVar(&flagVersion, "v", false, "Show version information")
	fs.BoolVar(&flagStatus, "status", false, "Health check (exit 0=healthy, 1=unhealthy)")
	fs.StringVar(&flagConfig, "config", "", "Config file to use (name, name.yml, or absolute path)")

	fs.Usage = func() {
		fmt.Fprintf(os.Stderr, "Usage: %s [flags] [command] [query]\n", filepath.Base(os.Args[0]))
		fmt.Fprintln(os.Stderr, "Run with --help for details.")
	}

	if err := fs.Parse(args); err != nil {
		return 2
	}

	if flagHelp {
		showHelp()
		return 0
	}

	configPath := config.ResolveConfigPath(flagConfig)
	cfg, err := config.LoadFrom(configPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Warning: could not load config: %v\n", err)
		cfg = &config.CLIConfig{Format: "table"}
	}
	configuredToken := cfg.Token
	applyEnvOverrides(cfg)

	if flagToken != "" {
		cfg.Token = flagToken
	}
	if flagToken == "" && flagTokenFile != "" {
		data, readErr := os.ReadFile(flagTokenFile)
		if readErr != nil {
			fmt.Fprintf(os.Stderr, "Error reading --token-file: %v\n", readErr)
			return 1
		}
		cfg.Token = strings.TrimSpace(string(data))
	}
	// --output takes precedence; --format is a legacy alias.
	if flagOutput != "" {
		cfg.Format = flagOutput
	} else if flagFormat != "" {
		cfg.Format = flagFormat
	}
	// --no-color overrides --color.
	if flagNoColor {
		flagColor = "never"
	}
	if flagDebug {
		cfg.Debug = true
	}

	output.SetColorEnabled(cfg.Output.Color)
	output.SetEmojiEnabled(cfg.Output.Emoji)
	// Resolve language: flag > config > env > default.
	lang := flagLang
	if lang == "" {
		lang = cfg.Lang
	}
	if lang == "" {
		lang = os.Getenv("LANG")
		if len(lang) > 2 {
			lang = lang[:2]
		}
	}
	if !i18n.IsSupported(lang) {
		lang = "en"
	}
	clientOutputLanguage = lang
	tr, _ := i18n.Load(lang)
	_ = tr
	if flagVersion {
		versionServer := cfg.Server
		if strings.TrimSpace(flagServer) != "" {
			versionServer = flagServer
		}
		showVersion(versionServer)
		return 0
	}
	resolvedServer, triedServers, resolveErr := resolveServerURL(cfg, flagServer, configPath, configuredToken)
	if resolveErr != nil {
		fmt.Fprintf(os.Stderr, "Error: %v\n", resolveErr)
		return 1
	}
	cfg.Server = resolvedServer

	// Resolve color: flag > NO_COLOR env > auto-detect
	colorEnabled := resolveColor(flagColor)
	profile := termenv.Ascii
	if colorEnabled {
		profile = termenv.ColorProfile()
	}
	lipgloss.SetColorProfile(profile)

	// Handle --update before any server interaction
	if flagUpdate != "" {
		return runUpdateCommand(flagUpdate, cfg, configPath)
	}

	if cfg.Server != "" {
		if code := checkCLIUpdateOnStart(cfg); code != 0 {
			return code
		}
	}
	if flagStatus {
		return runStatusCheck(cfg)
	}

	remaining := fs.Args()

	if cfg.Server == "" {
		if flagUpdate != "" || flagStatus || display.Detect(false) == display.ModePlain {
			fmt.Fprintf(os.Stderr, "Error: no valid server resolved; tried %s. Set --server or configure CASWHOIS_SERVER_PRIMARY, DOMAIN, or server.primary.\n", formatTriedServers(triedServers))
			return 1
		}
		environmentToken := cfg.Token
		persistedConfig := *cfg
		persistedConfig.Token = configuredToken
		newCfg, wizErr := setup.RunTo(&persistedConfig, configPath)
		if wizErr != nil {
			fmt.Fprintf(os.Stderr, "Setup failed: %v\n", wizErr)
			return 1
		}
		cfg = newCfg
		if environmentToken != "" {
			cfg.Token = environmentToken
		}
	}

	mode := display.Detect(len(remaining) > 0)

	switch mode {
	case display.ModeTUI:
		client := lookup.New(cfg.Server, cfg.Token, Version)
		binaryName := filepath.Base(os.Args[0])
		commonbanner.Print(commonbanner.Banner{
			Groups: [][]commonbanner.Line{
				{{Plain: binaryName + " · " + Version, Fancy: "🚀 " + binaryName + " · 📦 " + Version}},
				{{Icon: "📡", Plain: "Server: " + cfg.Server}},
			},
			Micro: binaryName + " " + cfg.Server,
		})
		if err := tui.RunWithBanner(client, binaryName, Version, cfg.Server, lang); err != nil {
			fmt.Fprintf(os.Stderr, "TUI error: %v\n", err)
			return 1
		}

	default:
		if len(remaining) == 0 {
			showHelp()
			return 0
		}
		for _, arg := range args {
			if arg == "--" {
				return runQuery(strings.Join(remaining, " "), cfg)
			}
		}
		return runCLICommand(remaining, cfg)
	}
	return 0
}

// resolveColor returns true if ANSI color output should be used.
// Priority: --color flag > NO_COLOR env > TTY auto-detect.
func resolveColor(flagColor string) bool {
	var forceColor *bool
	if strings.EqualFold(flagColor, "auto") || flagColor == "" {
		forceColor = nil
	} else if value, err := commonconfig.ParseBool(flagColor, false); err == nil {
		forceColor = &value
	}
	return output.ColorEnabled(forceColor)
}

// runUpdateCommand handles --update check/yes and returns an exit code.
// Per AI.md PART 32: CLI uses server's /api/autodiscover for update info.
func runUpdateCommand(cmd string, cfg *config.CLIConfig, configPath string) int {
	// Per AI.md PART 22: --update without argument defaults to "yes"
	if cmd == "" {
		cmd = "yes"
	}

	switch cmd {
	case "check":
		// Update discovery follows the configured server and its release channel.
		if cfg.Server != "" {
			info, err := update.CheckCLIUpdates(cfg.Server, Version)
			if err != nil {
				fmt.Fprintf(os.Stderr, "Error checking for updates via server: %v\n", err)
				return 1
			}
			if info.Available {
				fmt.Printf("Update available: %s → %s\n", info.CurrentVersion, info.LatestVersion)
				fmt.Printf("Run '%s --update yes' to install.\n", filepath.Base(os.Args[0]))
			} else {
				fmt.Printf("Already up to date (%s)\n", info.CurrentVersion)
			}
		} else {
			fmt.Fprintln(os.Stderr, "Error: configure a server before checking for CLI updates")
			return 1
		}

	case "yes":
		// Update discovery follows the configured server and its release channel.
		if cfg.Server != "" {
			fmt.Println("Checking for updates via server…")
			info, checkErr := update.CheckCLIUpdates(cfg.Server, Version)
			if checkErr != nil {
				fmt.Fprintf(os.Stderr, "Update failed: %v\n", checkErr)
				return 1
			}
			if !info.Available {
				fmt.Println("No CLI update available.")
				return 0
			}
			if err := update.PerformCLIUpdate(cfg.Server, Version); err != nil {
				fmt.Fprintf(os.Stderr, "Update failed: %v\n", err)
				return 1
			}
			fmt.Println("Update complete.")
		} else {
			fmt.Fprintln(os.Stderr, "Error: configure a server before installing CLI updates")
			return 1
		}

	default:
		fmt.Fprintf(os.Stderr, "Unknown update command %q. Use: check, yes\n", cmd)
		return 1
	}
	return 0
}

func checkCLIUpdateOnStart(cfg *config.CLIConfig) int {
	info, err := update.CheckCLIUpdates(cfg.Server, Version)
	if err != nil {
		if cfg.Debug {
			fmt.Fprintf(os.Stderr, "Warning: CLI update check failed: %v\n", err)
		}
		return 0
	}
	if update.VersionLessThan(Version, info.RequiredMinVersion) {
		fmt.Fprintf(os.Stderr, "this CLI is too old; the server requires %s — run '%s --update yes' to upgrade.\n", info.RequiredMinVersion, filepath.Base(os.Args[0]))
		return 1
	}
	if majorVersionMismatch(Version, info.ServerVersion) {
		fmt.Fprintln(os.Stderr, "Warning: CLI and server major versions differ; check compatibility before continuing.")
	}
	if !info.Available {
		return 0
	}
	interactive := false
	if stat, statErr := os.Stdin.Stat(); statErr == nil {
		interactive = stat.Mode()&os.ModeCharDevice != 0
	}
	if !interactive {
		if !cfg.Update.Auto {
			return 0
		}
	} else {
		fmt.Printf("CLI update %s is available. Install it now? [y/N] ", info.LatestVersion)
		answer, readErr := bufio.NewReader(os.Stdin).ReadString('\n')
		if readErr != nil && len(answer) == 0 {
			return 0
		}
		if !strings.EqualFold(strings.TrimSpace(answer), "y") && !strings.EqualFold(strings.TrimSpace(answer), "yes") {
			return 0
		}
	}
	if err = update.PerformCLIUpdate(cfg.Server, Version); err != nil {
		fmt.Fprintf(os.Stderr, "CLI update failed: %v\n", err)
		return 1
	}
	return 0
}

// applyEnvOverrides applies documented project environment variables over file settings.
func applyEnvOverrides(cfg *config.CLIConfig) {
	if v := os.Getenv("CASWHOIS_TOKEN"); v != "" {
		cfg.Token = v
	} else if v := os.Getenv("TOKEN"); v != "" {
		cfg.Token = v
	}
	if v := os.Getenv("CASWHOIS_OUTPUT_FORMAT"); v != "" {
		cfg.Format = v
	}
}

func resolveServerURL(cfg *config.CLIConfig, flagServer, configPath, configuredToken string) (string, []string, error) {
	configured := cfg.Server
	var candidates []serveraddr.Candidate
	if strings.TrimSpace(flagServer) != "" {
		candidates = append(candidates, serveraddr.Candidate{URL: flagServer, Source: "--server", Required: true})
	} else if value := strings.TrimSpace(os.Getenv("CASWHOIS_SERVER_PRIMARY")); value != "" {
		candidates = append(candidates, serveraddr.Candidate{URL: value, Source: "CASWHOIS_SERVER_PRIMARY", Required: true})
	} else if value := domainServerURL(os.Getenv("DOMAIN"), os.Getenv("PORT")); value != "" {
		candidates = append(candidates, serveraddr.Candidate{URL: value, Source: "DOMAIN", Required: true})
	}
	if strings.TrimSpace(configured) != "" {
		candidates = append(candidates, serveraddr.Candidate{URL: configured, Source: "server.primary"})
	}
	if strings.TrimSpace(OfficialSite) != "" {
		candidates = append(candidates, serveraddr.Candidate{URL: OfficialSite, Source: "OfficialSite"})
	}
	resolved, tried, err := serveraddr.Resolve(context.Background(), candidates)
	if err != nil {
		return "", tried, err
	}
	if resolved == "" {
		return "", tried, nil
	}
	if strings.TrimSpace(flagServer) != "" && (configured == "" || configured != resolved && !serveraddr.IsValid(context.Background(), configured)) {
		cfg.Server = resolved
		persisted := *cfg
		persisted.Token = configuredToken
		if err := config.SaveTo(configPath, &persisted); err != nil {
			cfg.Server = configured
			return "", tried, fmt.Errorf("save validated server.primary: %w", err)
		}
	}
	return resolved, tried, nil
}

func domainServerURL(domain, port string) string {
	domain = strings.TrimSpace(domain)
	if domain == "" {
		return ""
	}
	if parsed, err := url.Parse(domain); err == nil && (parsed.Scheme == "http" || parsed.Scheme == "https") && parsed.Host != "" {
		return parsed.String()
	}
	scheme := "https"
	if strings.TrimSpace(port) == "80" {
		scheme = "http"
	}
	host := strings.Trim(domain, "[]")
	if port = strings.TrimSpace(port); port != "" {
		host = net.JoinHostPort(host, port)
	}
	return scheme + "://" + host
}

func formatTriedServers(tried []string) string {
	if len(tried) == 0 {
		return "no URLs"
	}
	return strings.Join(tried, ", ")
}

// runStatusCheck calls /server/healthz and returns 0 on success, 1 on failure.
func runStatusCheck(cfg *config.CLIConfig) int {
	if cfg.Server == "" {
		fmt.Fprintln(os.Stderr, "Error: no server configured")
		return 1
	}
	client := lookup.New(cfg.Server, cfg.Token, Version)
	if err := client.HealthCheck(); err != nil {
		fmt.Fprintf(os.Stderr, "unhealthy: %v\n", err)
		return 1
	}
	fmt.Println("healthy")
	return 0
}

// runCLICommand dispatches a CLI command from non-flag arguments and returns an exit code.
func runCLICommand(args []string, cfg *config.CLIConfig) int {
	client := lookup.New(cfg.Server, cfg.Token, Version)
	if len(args) == 0 {
		fmt.Fprintln(os.Stderr, "Error: query required")
		fmt.Fprintln(os.Stderr, "Run with --help for usage.")
		return 2
	}

	command := args[0]
	rest := args[1:]

	switch command {
	case "domain":
		if len(rest) == 0 {
			fmt.Fprintln(os.Stderr, "Error: domain required")
			fmt.Fprintln(os.Stderr, "Run with --help for usage.")
			return 2
		}
		result, err := client.Domain(rest[0])
		return printResult(result, err, cfg.Format)

	case "ip":
		if len(rest) == 0 {
			fmt.Fprintln(os.Stderr, "Error: IP address required")
			fmt.Fprintln(os.Stderr, "Run with --help for usage.")
			return 2
		}
		result, err := client.IP(rest[0])
		return printResult(result, err, cfg.Format)

	case "asn":
		if len(rest) == 0 {
			fmt.Fprintln(os.Stderr, "Error: ASN required")
			fmt.Fprintln(os.Stderr, "Run with --help for usage.")
			return 2
		}
		result, err := client.ASN(rest[0])
		return printResult(result, err, cfg.Format)

	case "validate":
		if len(rest) == 0 {
			fmt.Fprintln(os.Stderr, "Error: query required")
			fmt.Fprintln(os.Stderr, "Run with --help for usage.")
			return 2
		}
		msg, err := client.Validate(rest[0])
		if err != nil {
			fmt.Fprintf(os.Stderr, "Invalid: %v\n", err)
			return 1
		}
		fmt.Println(msg)
		return 0

	case "lookup":
		if len(rest) == 0 {
			fmt.Fprintln(os.Stderr, "Error: query required")
			fmt.Fprintln(os.Stderr, "Run with --help for usage.")
			return 2
		}
		result, err := client.Lookup(rest[0])
		return printResult(result, err, cfg.Format)

	default:
		result, err := client.Lookup(strings.Join(args, " "))
		return printResult(result, err, cfg.Format)
	}
}

// runQuery performs a bare-term lookup without interpreting the term as a command.
func runQuery(query string, cfg *config.CLIConfig) int {
	result, err := lookup.New(cfg.Server, cfg.Token, Version).Lookup(query)
	return printResult(result, err, cfg.Format)
}

func formatClientTimestamp(raw, lang string) string {
	value, err := time.Parse(time.RFC3339, raw)
	if err != nil {
		return raw
	}
	if !i18n.IsSupported(lang) {
		lang = "en"
	}
	return i18n.FormatTimeInZone(value, lang, time.Local.String())
}

// printResult outputs a lookup result in the requested format and returns an exit code.
func printResult(result *lookup.Result, err error, format string) int {
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error: %v\n", err)
		return 1
	}

	switch strings.ToLower(format) {
	case "json":
		data, jsonErr := json.MarshalIndent(result, "", "  ")
		if jsonErr != nil {
			fmt.Fprintf(os.Stderr, "Error marshalling JSON: %v\n", jsonErr)
			return 1
		}
		fmt.Println(string(data))

	case "plain":
		fmt.Println(result.Raw)

	default:
		fmt.Printf("Query:     %s\n", result.Query)
		fmt.Printf("Type:      %s\n", result.Type)
		fmt.Printf("Server:    %s\n", result.Server)
		fmt.Printf("Timestamp: %s\n\n", formatClientTimestamp(result.Timestamp, clientOutputLanguage))
		fmt.Println(result.Raw)
	}
	return 0
}

func formatClientBuildDate(epoch, fallback, lang string) string {
	seconds, err := strconv.ParseInt(epoch, 10, 64)
	if err != nil || seconds <= 0 {
		return fallback
	}
	return i18n.FormatTimeInZone(time.Unix(seconds, 0), lang, time.Local.String())
}

func showVersion(serverURL string) {
	binaryName := filepath.Base(os.Args[0])
	fmt.Printf("%s version %s (%s) built on %s for %s/%s\n",
		binaryName, Version, CommitID, formatClientBuildDate(BuildEpoch, BuildDate, clientOutputLanguage), runtime.GOOS, runtime.GOARCH)
	if strings.TrimSpace(serverURL) == "" {
		return
	}
	info, err := update.CheckCLIUpdates(serverURL, Version)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Server version check failed: %v\n", err)
		return
	}
	if info.ServerVersion != "" {
		fmt.Printf("Server version: %s\n", info.ServerVersion)
		if majorVersionMismatch(Version, info.ServerVersion) {
			fmt.Fprintln(os.Stderr, "Warning: CLI and server major versions differ; check compatibility before continuing.")
		}
	}
}

func majorVersionMismatch(cliVersion, serverVersion string) bool {
	major := func(version string) string {
		version = strings.TrimPrefix(strings.TrimSpace(version), "v")
		if index := strings.IndexByte(version, '.'); index >= 0 {
			version = version[:index]
		}
		if _, err := strconv.Atoi(version); err != nil {
			return ""
		}
		return version
	}
	return major(cliVersion) != "" && major(serverVersion) != "" && major(cliVersion) != major(serverVersion)
}

func showHelp() {
	binaryName := filepath.Base(os.Args[0])
	fmt.Printf("%s - WHOIS lookup client\n\n", binaryName)
	fmt.Printf("Usage:\n  %s [flags] [command] [query]\n\n", binaryName)
	fmt.Println("Commands:")
	fmt.Println("  domain <domain>    Domain WHOIS lookup")
	fmt.Println("  ip <ip>            IP WHOIS lookup")
	fmt.Println("  asn <asn>          ASN WHOIS lookup")
	fmt.Println("  lookup <query>     Auto-detect query type")
	fmt.Println("  validate <query>   Validate query without lookup")
	fmt.Println("  <query>            Direct lookup (auto-detect)")
	fmt.Println("Screen readers: use CLI commands; the full-screen TUI is not accessible.")
	fmt.Println()
	fmt.Println("Flags:")
	fmt.Println("  -h, --help                   Show this help")
	fmt.Println("  -v, --version                Show version information")
	fmt.Println("  --status                     Health check (exit 0=healthy, 1=unhealthy)")
	if strings.TrimSpace(OfficialSite) == "" {
		fmt.Println("  --server URL                 Server base URL")
	} else {
		fmt.Printf("  --server URL                 Server base URL (default: %s)\n", OfficialSite)
	}
	fmt.Println("  --token TOKEN                API token")
	fmt.Println("  --token-file FILE            Read API token from file")
	fmt.Println("  --output FORMAT              Output format: json/table/plain (default: table)")
	fmt.Println("  --format FORMAT              Alias for --output (legacy)")
	fmt.Printf("  --lang CODE                  Language: %s (default: en)\n", strings.Join(i18n.SupportedLanguages(), "/"))
	fmt.Println("  --color auto|on|off          Color output (default: auto)")
	fmt.Println("  --update check               Check for available updates")
	fmt.Println("  --update yes                 Download and install the latest update")
	fmt.Println("  --config NAME                Config file to use (name, name.yml, or absolute path)")
	fmt.Println("  --debug                      Debug mode")
	fmt.Println("  --shell completions [SHELL]  Print shell completions (auto-detect if SHELL omitted)")
	fmt.Println("  --shell init [SHELL]         Print shell init command (auto-detect if SHELL omitted)")
	fmt.Println("  --shell help                 Show shell integration help")
	fmt.Println()
	fmt.Println("Environment Variables:")
	fmt.Println("  CASWHOIS_SERVER_PRIMARY  Validated default server URL")
	fmt.Println("  DOMAIN, PORT       Server address fallback")
	fmt.Println("  CASWHOIS_TOKEN     API token")
	fmt.Println("  TOKEN              API token fallback")
	fmt.Println("  CASWHOIS_OUTPUT_FORMAT  Default output format")
	fmt.Println("  CASWHOIS_OUTPUT_EMOJI   Enable or disable terminal emoji")
	fmt.Println("  NO_COLOR           Disable color output")
	fmt.Println()
	fmt.Println("Configuration:")
	fmt.Printf("  %s\n", config.ConfigPath())
	fmt.Println()
	fmt.Println("Examples:")
	fmt.Printf("  %s example.com\n", binaryName)
	fmt.Printf("  %s domain github.com --server http://localhost:64580\n", binaryName)
	fmt.Printf("  %s ip 8.8.8.8 --format json\n", binaryName)
	fmt.Printf("  %s asn AS15169\n", binaryName)
	fmt.Printf("  %s --update check\n", binaryName)
}

// handleShellCommand implements --shell completions|init|help [SHELL] and
// returns an exit code (AI.md PART 32: "Shell Completions (Built-in, NON-NEGOTIABLE)").
func handleShellCommand(args []string) int {
	binaryName := filepath.Base(os.Args[0])

	if len(args) < 1 {
		fmt.Fprintln(os.Stderr, "Usage: --shell [completions|init|help] [SHELL]")
		return 1
	}

	cmd := args[0]
	shell := ""
	if len(args) > 1 {
		shell = args[1]
	} else {
		shell = detectShell()
	}

	switch cmd {
	case "completions":
		return printCompletions(shell, binaryName)
	case "init":
		return printInit(shell, binaryName)
	case "help":
		fmt.Printf("Shell integration for %s:\n", binaryName)
		fmt.Println("  --shell completions [SHELL]  Print shell completions")
		fmt.Println("  --shell init [SHELL]         Print shell init command")
		fmt.Println("  SHELL: bash, zsh, fish, sh, dash, ksh, powershell, pwsh (auto-detect if omitted)")
		return 0
	default:
		fmt.Fprintln(os.Stderr, "Usage: --shell [completions|init|help] [SHELL]")
		return 1
	}
}

// detectShell extracts the shell name from the $SHELL environment variable,
// falling back to "bash" when unset.
func detectShell() string {
	shellPath := os.Getenv("SHELL")
	if shellPath == "" {
		return "bash"
	}
	return filepath.Base(shellPath)
}

// printCompletions prints a completion script for the given shell to stdout.
func printCompletions(shell, binaryName string) int {
	switch shell {
	case "bash":
		fmt.Print(generateBashCompletions(binaryName))
	case "zsh":
		fmt.Print(generateZshCompletions(binaryName))
	case "fish":
		fmt.Print(generateFishCompletions(binaryName))
	case "sh", "dash", "ksh":
		fmt.Print(generatePosixCompletions(binaryName))
	case "powershell", "pwsh":
		fmt.Print(generatePowershellCompletions(binaryName))
	default:
		fmt.Fprintf(os.Stderr, "Error: unsupported shell %q\n", shell)
		return 1
	}
	return 0
}

// printInit prints the eval-ready init command for the given shell.
func printInit(shell, binaryName string) int {
	switch shell {
	case "bash":
		fmt.Printf("source <(%s --shell completions bash)\n", binaryName)
	case "zsh":
		fmt.Printf("source <(%s --shell completions zsh)\n", binaryName)
	case "fish":
		fmt.Printf("%s --shell completions fish | source\n", binaryName)
	case "sh", "dash", "ksh":
		fmt.Printf("eval \"$(%s --shell completions %s)\"\n", binaryName, shell)
	case "powershell", "pwsh":
		fmt.Printf("Invoke-Expression (& %s --shell completions powershell)\n", binaryName)
	default:
		fmt.Fprintf(os.Stderr, "Error: unsupported shell %q\n", shell)
		return 1
	}
	return 0
}

// cliCommands lists the client's project-specific subcommands for completion generation.
var cliCommands = []string{"domain", "ip", "asn", "lookup", "validate"}

// cliFlags lists the client's long-form flags for completion generation.
var cliFlags = []string{
	"--help", "--version", "--status", "--server", "--token", "--token-file",
	"--output", "--format", "--lang", "--color", "--update", "--config",
	"--debug", "--no-color", "--shell",
}

// generateBashCompletions returns a bash completion script for binaryName.
func generateBashCompletions(binaryName string) string {
	var b strings.Builder
	fmt.Fprintf(&b, "_%s_completions() {\n", binaryName)
	fmt.Fprintf(&b, "    local cur=\"${COMP_WORDS[COMP_CWORD]}\"\n")
	fmt.Fprintf(&b, "    local opts=\"%s %s\"\n", strings.Join(cliCommands, " "), strings.Join(cliFlags, " "))
	fmt.Fprintf(&b, "    COMPREPLY=($(compgen -W \"${opts}\" -- \"${cur}\"))\n")
	fmt.Fprintf(&b, "}\n")
	fmt.Fprintf(&b, "complete -F _%s_completions %s\n", binaryName, binaryName)
	return b.String()
}

// generateZshCompletions returns a zsh completion script for binaryName.
func generateZshCompletions(binaryName string) string {
	var b strings.Builder
	fmt.Fprintf(&b, "#compdef %s\n\n", binaryName)
	fmt.Fprintf(&b, "_%s() {\n", binaryName)
	fmt.Fprintf(&b, "    local -a opts\n")
	fmt.Fprintf(&b, "    opts=(%s %s)\n", strings.Join(cliCommands, " "), strings.Join(cliFlags, " "))
	fmt.Fprintf(&b, "    _describe 'command' opts\n")
	fmt.Fprintf(&b, "}\n\n")
	fmt.Fprintf(&b, "compdef _%s %s\n", binaryName, binaryName)
	return b.String()
}

// generateFishCompletions returns a fish completion script for binaryName.
func generateFishCompletions(binaryName string) string {
	var b strings.Builder
	for _, c := range cliCommands {
		fmt.Fprintf(&b, "complete -c %s -n '__fish_use_subcommand' -a '%s'\n", binaryName, c)
	}
	for _, f := range cliFlags {
		fmt.Fprintf(&b, "complete -c %s -l '%s'\n", binaryName, strings.TrimPrefix(f, "--"))
	}
	return b.String()
}

// generatePosixCompletions returns a minimal POSIX-shell completion helper for binaryName.
func generatePosixCompletions(binaryName string) string {
	var b strings.Builder
	fmt.Fprintf(&b, "# POSIX shell has no native completion API.\n")
	fmt.Fprintf(&b, "# Available commands and flags for %s:\n", binaryName)
	fmt.Fprintf(&b, "# %s %s\n", strings.Join(cliCommands, " "), strings.Join(cliFlags, " "))
	return b.String()
}

// generatePowershellCompletions returns a PowerShell completion script for binaryName.
func generatePowershellCompletions(binaryName string) string {
	var b strings.Builder
	fmt.Fprintf(&b, "Register-ArgumentCompleter -Native -CommandName %s -ScriptBlock {\n", binaryName)
	fmt.Fprintf(&b, "    param($wordToComplete, $commandAst, $cursorPosition)\n")
	fmt.Fprintf(&b, "    $opts = @(%s, %s)\n",
		"'"+strings.Join(cliCommands, "', '")+"'",
		"'"+strings.Join(cliFlags, "', '")+"'")
	fmt.Fprintf(&b, "    $opts | Where-Object { $_ -like \"$wordToComplete*\" } | ForEach-Object {\n")
	fmt.Fprintf(&b, "        [System.Management.Automation.CompletionResult]::new($_, $_, 'ParameterValue', $_)\n")
	fmt.Fprintf(&b, "    }\n")
	fmt.Fprintf(&b, "}\n")
	return b.String()
}
