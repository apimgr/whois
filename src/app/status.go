package app

import (
	"context"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	pathpkg "path"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/apimgr/whois/src/backup"
	"github.com/apimgr/whois/src/common/constants"
	"github.com/apimgr/whois/src/common/i18n"
	"github.com/apimgr/whois/src/common/terminal"
	"github.com/apimgr/whois/src/config"
	"github.com/apimgr/whois/src/db"
	caslogger "github.com/apimgr/whois/src/logger"
	"github.com/apimgr/whois/src/security"
	"github.com/apimgr/whois/src/svcmgr"
	"github.com/apimgr/whois/src/update"
	"gopkg.in/yaml.v3"
)

// okMark returns ✓ when color/emoji output is enabled, or "+" when NO_COLOR is set.
func okMark() string {
	if os.Getenv("NO_COLOR") != "" {
		return "+"
	}
	return "✓"
}

func formatCLIUserDateTime(value time.Time) string {
	lang := cliOutputLanguage
	if !i18n.IsSupported(lang) {
		lang = "en"
	}
	return i18n.FormatTimeInZone(value, lang, time.Local.String())
}

func printPersistedUpdateStatus(output io.Writer, configDir string, settings statusServerSettings) {
	databaseDir := settings.DatabaseDir
	if databaseDir == "" {
		databaseDir = filepath.Join(getDataDir(configDir), "db")
	}
	databasePath, err := filepath.Abs(filepath.Join(databaseDir, "server.db"))
	if err != nil {
		_, _ = fmt.Fprintln(output, "  Update:  unknown")
		return
	}
	dsn := "file:" + (&url.URL{Path: filepath.ToSlash(databasePath)}).EscapedPath() + "?mode=ro"
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	readDB, err := sql.Open("sqlite", dsn)
	if err != nil {
		_, _ = fmt.Fprintln(output, "  Update:  unknown")
		return
	}
	defer func() { _ = readDB.Close() }()
	var currentVersion, latestVersion string
	var available int
	var checkedAt int64
	err = readDB.QueryRowContext(ctx, `SELECT current_version,latest_version,available,checked_at FROM update_check_state WHERE id='server'`).Scan(&currentVersion, &latestVersion, &available, &checkedAt)
	if err != nil {
		_, _ = fmt.Fprintln(output, "  Update:  unknown")
		return
	}
	checkedTime := time.Unix(checkedAt, 0).UTC()
	state := "unknown"
	if age := time.Since(checkedTime); age >= 0 && age <= 48*time.Hour && currentVersion == Version {
		state = "current"
		if available != 0 {
			state = "available (" + latestVersion + ")"
		}
	}
	_, _ = fmt.Fprintf(output, "  Update:  %s (checked %s)\n", state, formatCLIUserDateTime(checkedTime))
	var taskStatus string
	if err := readDB.QueryRowContext(ctx, `SELECT COALESCE(last_status,'') FROM scheduler_tasks WHERE id='update_check'`).Scan(&taskStatus); err == nil && strings.EqualFold(taskStatus, "failed") {
		_, _ = fmt.Fprintln(output, "  Update check task: failed; showing last successful result")
	}
}

// failMark returns ✗ when color/emoji output is enabled, or "x" when NO_COLOR is set.
func failMark() string {
	if os.Getenv("NO_COLOR") != "" {
		return "x"
	}
	return "✗"
}

// checkStatus queries the running server's health endpoint
// Returns exit code: 0 = healthy, 1 = unhealthy/error
func checkStatus(configDir string, dataDirOverride ...string) int {
	dataDir := ""
	if len(dataDirOverride) > 0 {
		dataDir = dataDirOverride[0]
	}
	return checkStatusWithPID(configDir, dataDir, "")
}

func checkStatusWithPID(configDir, dataDirOverride, pidFileOverride string) int {
	// Find server port from PID file or config
	if os.Geteuid() == 0 {
		dataDirOverride = ""
	}
	port, err := findServerPortWithPID(configDir, dataDirOverride, pidFileOverride)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error: %v\n", err)
		return 1
	}

	settings, err := readStatusServerSettings(configDir)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error reading server configuration: %v\n", err)
		return 1
	}
	statusPath := pathpkg.Join("/", settings.BaseURL, "api", settings.APIVersion, "server", "healthz")
	url := fmt.Sprintf("http://127.0.0.1:%d%s", port, statusPath)
	client := &http.Client{
		Timeout: 5 * time.Second,
	}

	resp, err := client.Get(url)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error: Cannot connect to server: %v\n", err)
		fmt.Fprintf(os.Stderr, "Is the server running?\n")
		return 1
	}
	defer func() { _ = resp.Body.Close() }()

	// Read response
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error reading response: %v\n", err)
		return 1
	}

	// Parse JSON response
	var health struct {
		Status   string `json:"status"`
		Version  string `json:"version"`
		Uptime   string `json:"uptime"`
		Mode     string `json:"mode"`
		Features struct {
			Tor struct {
				Enabled  bool   `json:"enabled"`
				Running  bool   `json:"running"`
				Status   string `json:"status"`
				Hostname string `json:"hostname"`
			} `json:"tor"`
			I2P struct {
				Enabled  bool   `json:"enabled"`
				Running  bool   `json:"running"`
				Status   string `json:"status"`
				State    string `json:"state"`
				Hostname string `json:"hostname"`
				Provider string `json:"provider"`
			} `json:"i2p"`
		} `json:"features"`
	}

	if err := json.Unmarshal(body, &health); err != nil {
		fmt.Fprintf(os.Stderr, "Error parsing response: %v\n", err)
		return 1
	}

	healthy := health.Status == "healthy"
	output := os.Stdout
	if healthy {
		_, _ = fmt.Fprintf(output, "%s Server Status: Running\n", okMark())
	} else {
		_, _ = fmt.Fprintf(output, "%s Server Status: Running (unhealthy)\n", failMark())
		_, _ = fmt.Fprintf(output, "  Status: %s\n", health.Status)
	}
	_, _ = fmt.Fprintf(output, "  Port:    %d\n", port)
	_, _ = fmt.Fprintf(output, "  Version: %s\n", health.Version)
	_, _ = fmt.Fprintf(output, "  Uptime:  %s\n", health.Uptime)
	_, _ = fmt.Fprintf(output, "  Mode:    %s\n", health.Mode)
	if runtime.GOOS == "windows" {
		serviceState, serviceErr := svcmgr.QueryWindowsServiceState(constants.InternalName)
		_, _ = fmt.Fprintf(output, "  Windows service: %s\n", serviceState)
		if serviceErr != nil {
			fmt.Fprintf(os.Stderr, "Warning: Windows service state is unknown: %v\n", serviceErr)
		}
	}
	printPersistedUpdateStatus(output, configDir, settings)

	torLabel := "Disabled"
	switch health.Features.Tor.Status {
	case "starting":
		torLabel = "Starting"
	case "healthy":
		torLabel = "Connected"
	case "unavailable":
		torLabel = "Unavailable"
	}
	if health.Features.Tor.Enabled || health.Features.Tor.Status != "" {
		_, _ = fmt.Fprintf(output, "Tor Hidden Service: %s\n", torLabel)
		if health.Features.Tor.Hostname != "" {
			_, _ = fmt.Fprintf(output, "  Address: %s\n", health.Features.Tor.Hostname)
		}
	}

	if health.Features.I2P.State != "" {
		label := health.Features.I2P.State
		switch label {
		case "running":
			label = "Running"
		case "no_provider":
			label = "No Provider"
		case "disabled":
			label = "Disabled"
		case "starting", "building":
			label = "Starting"
		case "error":
			label = "Error"
		}
		_, _ = fmt.Fprintf(output, "I2P Eepsite: %s (%s)\n", label, health.Features.I2P.Provider)
		if health.Features.I2P.Hostname != "" {
			_, _ = fmt.Fprintf(output, "  Address: %s\n", health.Features.I2P.Hostname)
		}
	}

	if healthy {
		return 0
	}
	fmt.Fprintf(os.Stderr, "Error: server health is %s\n", health.Status)
	return 1
}

// findServerPort locates the server port from config or PID file
func findServerPort(configDir string, dataDirOverride ...string) (int, error) {
	dataDir := ""
	if len(dataDirOverride) > 0 {
		dataDir = dataDirOverride[0]
	}
	return findServerPortWithPID(configDir, dataDir, "")
}

func findServerPortWithPID(configDir, dataDirOverride, pidFileOverride string) (int, error) {
	// Try to read port from PID file first (it may contain port info)
	// Format: PID or PID:PORT
	pidFile := pidFileOverride
	if pidFile == "" {
		pidFile = getPIDFilePath(configDir)
		if dataDirOverride != "" {
			pidFile = filepath.Join(dataDirOverride, constants.InternalName+".pid")
		}
	}
	if data, err := os.ReadFile(pidFile); err == nil {
		parts := strings.Split(strings.TrimSpace(string(data)), ":")
		if len(parts) == 2 {
			port, err := strconv.Atoi(parts[1])
			if err == nil && port > 0 {
				return port, nil
			}
		}
	}

	settings, err := readStatusServerSettings(configDir)
	if err == nil && settings.Port > 0 {
		return settings.Port, nil
	}

	// Default: try common ports
	return 0, fmt.Errorf("cannot determine server port (no config or PID file found)")
}

type statusServerSettings struct {
	Port        int
	BaseURL     string
	APIVersion  string
	DataDir     string
	DatabaseDir string
}

// readStatusServerSettings reads listener and API routing values without
// creating or migrating configuration files as a side effect of --status.
func readStatusServerSettings(configDir string) (statusServerSettings, error) {
	configDir = getConfigDir(configDir)
	settings := statusServerSettings{BaseURL: "/", APIVersion: config.DefaultAPIVersion}
	files := []string{filepath.Join(configDir, "server.yml")}
	dropinDir := filepath.Join(configDir, "server.d")
	if _, err := os.Stat(dropinDir); os.IsNotExist(err) {
		dropinDir = filepath.Join(configDir, "yaml.d")
	}
	if entries, err := os.ReadDir(dropinDir); err == nil {
		var dropins []string
		for _, entry := range entries {
			if entry.IsDir() || (!strings.HasSuffix(entry.Name(), ".yml") && !strings.HasSuffix(entry.Name(), ".yaml")) {
				continue
			}
			dropins = append(dropins, filepath.Join(dropinDir, entry.Name()))
		}
		sort.Strings(dropins)
		files = append(files, dropins...)
	}
	for _, file := range files {
		data, err := os.ReadFile(file)
		if err != nil {
			if os.IsNotExist(err) {
				continue
			}
			return statusServerSettings{}, err
		}
		var document struct {
			Server struct {
				Port       any    `yaml:"port"`
				BaseURL    string `yaml:"baseurl"`
				APIVersion string `yaml:"api_version"`
				DataDir    string `yaml:"data_dir"`
				Database   struct {
					Dir string `yaml:"dir"`
				} `yaml:"database"`
			} `yaml:"server"`
			Port       any    `yaml:"port"`
			BaseURL    string `yaml:"baseurl"`
			APIVersion string `yaml:"api_version"`
			DataDir    string `yaml:"data_dir"`
			Database   struct {
				Dir string `yaml:"dir"`
			} `yaml:"database"`
		}
		if err := yaml.Unmarshal(data, &document); err != nil {
			return statusServerSettings{}, fmt.Errorf("parse %s: %w", file, err)
		}
		portValue := document.Server.Port
		baseURL := document.Server.BaseURL
		apiVersion := document.Server.APIVersion
		if portValue == nil {
			portValue = document.Port
		}
		if baseURL == "" {
			baseURL = document.BaseURL
		}
		if apiVersion == "" {
			apiVersion = document.APIVersion
		}
		dataDir := document.Server.DataDir
		if dataDir == "" {
			dataDir = document.DataDir
		}
		if portValue != nil {
			if port, err := configuredHTTPPort(fmt.Sprint(portValue)); err == nil {
				settings.Port = port
			}
		}
		if baseURL != "" {
			settings.BaseURL = baseURL
		}
		if apiVersion != "" {
			settings.APIVersion = apiVersion
		}
		if dataDir != "" {
			settings.DataDir = dataDir
		}
		databaseDir := document.Server.Database.Dir
		if databaseDir == "" {
			databaseDir = document.Database.Dir
		}
		if databaseDir != "" {
			settings.DatabaseDir = databaseDir
		}
	}
	if envDatabaseDir := strings.TrimSpace(os.Getenv("DATABASE_DIR")); envDatabaseDir != "" {
		settings.DatabaseDir = envDatabaseDir
	}
	if envPort := strings.TrimSpace(os.Getenv("PORT")); envPort != "" {
		port, err := configuredHTTPPort(envPort)
		if err != nil {
			return statusServerSettings{}, fmt.Errorf("invalid PORT: %w", err)
		}
		settings.Port = port
	}
	return settings, nil
}

func configuredHTTPPort(value string) (int, error) {
	parts := strings.Split(value, ",")
	port, err := strconv.Atoi(strings.TrimSpace(parts[0]))
	if err != nil || port < 1 || port > 65535 {
		return 0, fmt.Errorf("invalid HTTP port %q", parts[0])
	}
	return port, nil
}

// getPIDFilePath returns the PID file path
func getPIDFilePath(configDir string) string {
	dataDir := getDataDir(configDir)
	if os.Geteuid() == 0 {
		return filepath.Join("/var/run", constants.InternalOrg, constants.InternalName, constants.InternalName+".pid")
	}
	return filepath.Join(dataDir, constants.InternalName+".pid")
}

// getConfigDir returns the config directory
func getConfigDir(configDir string) string {
	if configDir != "" {
		return configDir
	}

	// Check if running as root
	if os.Geteuid() == 0 {
		return "/etc/" + constants.InternalOrg + "/" + constants.InternalName
	}

	// User mode
	homeDir, _ := os.UserHomeDir()
	return filepath.Join(homeDir, ".config", constants.InternalOrg, constants.InternalName)
}

// getDataDir returns the data directory
func getDataDir(configDir string) string {
	if envDataDir := strings.TrimSpace(os.Getenv("DATA_DIR")); envDataDir != "" {
		return envDataDir
	}
	if configDir != "" {
		if settings, err := readStatusServerSettings(configDir); err == nil && settings.DataDir != "" {
			return settings.DataDir
		}
	}
	// Check if running as root
	if os.Geteuid() == 0 {
		return "/var/lib/" + constants.InternalOrg + "/" + constants.InternalName
	}

	// User mode
	homeDir, _ := os.UserHomeDir()
	return filepath.Join(homeDir, ".local", "share", constants.InternalOrg, constants.InternalName)
}

// handleMaintenance processes --maintenance commands (PART 22)
// handleMaintenance processes --maintenance commands and returns an exit code (0 = success, 1 = error).
func handleMaintenance(cmd, configDir, dataDir string) int {
	// Parse command and arguments
	args := strings.Fields(cmd)
	if len(args) == 0 {
		fmt.Fprintf(os.Stderr, "Error: No maintenance command specified\n")
		fmt.Fprintf(os.Stderr, "Use: --maintenance help\n")
		return 1
	}

	operation := args[0]

	switch operation {
	case "backup":
		if len(args) > 1 && args[1] == "test" {
			backupFile := ""
			if len(args) > 2 {
				backupFile = args[2]
			}
			if err := performBackupTest(backupFile, configDir); err != nil {
				fmt.Fprintf(os.Stderr, "Error: Backup verification failed: %v\n", err)
				return 1
			}
			fmt.Printf("%s Backup verified successfully\n", okMark())
			return 0
		}
		filename := ""
		if len(args) > 1 {
			filename = args[1]
		}
		if err := performBackup(configDir, dataDir, filename); err != nil {
			fmt.Fprintf(os.Stderr, "Error: Backup failed: %v\n", err)
			return 1
		}
		fmt.Printf("%s Backup completed successfully\n", okMark())

	case "restore":
		backupFile := ""
		if len(args) > 1 {
			backupFile = args[1]
		}
		if err := performRestore(backupFile, configDir, dataDir); err != nil {
			fmt.Fprintf(os.Stderr, "Error: Restore failed: %v\n", err)
			return 1
		}
		fmt.Printf("%s Restore completed successfully\n", okMark())

	case "mode":
		// --maintenance mode {production|development|debug} — change server mode (requires token or root)
		if len(args) < 2 {
			fmt.Fprintf(os.Stderr, "Error: mode requires a value: production, development, or debug\n")
			fmt.Fprintf(os.Stderr, "Usage: --maintenance 'mode production'\n")
			return 1
		}
		newMode := args[1]
		if newMode != "production" && newMode != "development" && newMode != "debug" {
			fmt.Fprintf(os.Stderr, "Error: mode must be 'production', 'development', or 'debug'\n")
			return 1
		}
		cfg, err := config.LoadServerConfig(configDir)
		if err != nil {
			fmt.Fprintf(os.Stderr, "Error: could not load config: %v\n", err)
			return 1
		}
		cfg.Mode = newMode
		if saveErr := config.SetConfigValue(configDir, "server.mode", newMode); saveErr != nil {
			fmt.Fprintf(os.Stderr, "Error: could not save config: %v\n", saveErr)
			return 1
		}
		fmt.Printf("Mode set to %s. Restart the server for the change to take effect.\n", newMode)

	case "setup":
		// --maintenance setup — reset server configuration to defaults (first-run or root only)
		if os.Getuid() != 0 {
			fmt.Fprintf(os.Stderr, "Error: Setup requires root privileges or a fresh install.\n")
			fmt.Fprintf(os.Stderr, "  To reconfigure: edit server.yml directly and restart.\n")
			fmt.Fprintf(os.Stderr, "  Or run: sudo caswhois --maintenance setup\n")
			return 1
		}
		cfg := config.Default()
		cfg.ConfigDir = configDir
		if saveErr := cfg.Save(configDir); saveErr != nil {
			fmt.Fprintf(os.Stderr, "Error: could not write config: %v\n", saveErr)
			return 1
		}
		fmt.Println("Server configuration reset to defaults.")
		fmt.Printf("Edit %s/server.yml to customize, then restart.\n", configDir)

	case "pgp":
		// --maintenance pgp <action> — manage the project-level GPG keypair (PART 11)
		return handlePGP(args[1:], configDir)

	case "security":
		return runSecurityMaintenance(args[1:], configDir)

	case "secret":
		return handleSecretMaintenance(args[1:], configDir)

	case "update":
		// AI.md PART 22: --maintenance update [cmd] is an alias for --update [cmd]
		if len(args) < 2 {
			return handleUpdate("yes", constants.InternalName)
		}
		return handleUpdate(strings.Join(args[1:], " "), constants.InternalName)

	case "token":
		// --maintenance token {list,revoke <prefix>} — operator token administration (PART 14)
		return handleToken(args[1:], configDir)

	case "data":
		// --maintenance data {export [ip],delete <ip>} — GDPR/CCPA data rights (PART 12)
		return handleData(args[1:], configDir)

	case "compliance":
		// --maintenance compliance report — compliance summary (PART 12)
		return handleCompliance(args[1:], configDir)

	case "--help":
		printMaintenanceHelp()

	case "help":
		printMaintenanceHelp()

	default:
		fmt.Fprintf(os.Stderr, "Error: Unknown maintenance command: %s\n", operation)
		fmt.Fprintf(os.Stderr, "Use: --maintenance help\n")
		return 1
	}
	return 0
}

// handlePGP dispatches --maintenance pgp <action> sub-commands (AI.md PART 11).
func handlePGP(args []string, configDir string) int {
	if len(args) == 0 || args[0] == "--help" || args[0] == "help" {
		fmt.Println("PGP Keypair Management (caswhois --maintenance pgp <action>):")
		fmt.Println()
		fmt.Println("  generate                   Generate Ed25519+Curve25519 keypair")
		fmt.Println("  rotate                     Rotate to a new keypair (old kept 30 days)")
		fmt.Println("  publish [URL...]            Publish public key to keyservers")
		fmt.Println("  export public [path]        Write public key to path (or stdout if omitted)")
		fmt.Println("  export private <path>       Decrypt and write private key to path")
		fmt.Println("  import <file>              Import private key from file")
		fmt.Println("  delete                     Delete keypair (requires confirmation)")
		fmt.Println("  --help                     Show this help")
		fmt.Println()
		fmt.Println("Examples:")
		fmt.Println("  sudo caswhois --maintenance 'pgp generate'")
		fmt.Println("  caswhois --maintenance 'pgp export public /tmp/pubkey.asc'")
		fmt.Println("  caswhois --maintenance 'pgp publish'")
		return 0
	}

	action := args[0]

	// Load config to get installationSecret and branding info
	cfg, err := config.LoadServerConfig(configDir)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error: could not load config: %v\n", err)
		return 1
	}

	appName := cfg.Branding.Title
	if appName == "" {
		appName = constants.InternalName
	}
	contactEmail := cfg.Contact.Security.Email
	if requiresInstallationSecret(action, args) {
		database, dbErr := initDatabase(cfg)
		if dbErr != nil {
			fmt.Fprintf(os.Stderr, "Error: open database: %v\n", dbErr)
			return 1
		}
		secret, secretErr := database.AppSecret(context.Background(), "installation_secret")
		closeErr := database.Close()
		if secretErr != nil {
			fmt.Fprintf(os.Stderr, "Error: read installation secret: %v\n", secretErr)
			return 1
		}
		if closeErr != nil {
			fmt.Fprintf(os.Stderr, "Error: close database: %v\n", closeErr)
			return 1
		}
		cfg.InstallationSecret = hex.EncodeToString(secret)
	}

	switch action {
	case "generate":
		if security.PGPKeypairExists(configDir) {
			fmt.Fprintf(os.Stderr, "Error: keypair already exists. Use 'pgp rotate' to replace it.\n")
			return 1
		}
		if err := security.GeneratePGPKeypair(configDir, appName, contactEmail, cfg.InstallationSecret); err != nil {
			fmt.Fprintf(os.Stderr, "Error: generate keypair: %v\n", err)
			return 1
		}
		fp := security.PGPPublicKeyFingerprint(configDir)
		fmt.Printf("%s PGP keypair generated\n", okMark())
		fmt.Printf("  Fingerprint: %s\n", fp)
		fmt.Printf("  Public key:  %s/security/%s\n", configDir, security.PGPPublicKeyFile)
		fmt.Printf("  Private key: %s/security/%s (encrypted)\n", configDir, security.PGPPrivateKeyFile)

	case "rotate":
		if err := security.RotatePGPKeypair(configDir, appName, contactEmail, cfg.InstallationSecret); err != nil {
			fmt.Fprintf(os.Stderr, "Error: rotate keypair: %v\n", err)
			return 1
		}
		fp := security.PGPPublicKeyFingerprint(configDir)
		fmt.Printf("%s PGP keypair rotated\n", okMark())
		fmt.Printf("  New fingerprint: %s\n", fp)

	case "publish":
		var keyservers []string
		if len(args) > 1 {
			keyservers = args[1:]
		}
		if err := security.PublishPGPKey(configDir, keyservers); err != nil {
			fmt.Fprintf(os.Stderr, "Error: publish key: %v\n", err)
			return 1
		}
		fmt.Printf("%s PGP public key published to keyservers\n", okMark())

	case "export":
		if len(args) < 2 {
			fmt.Fprintf(os.Stderr, "Error: export requires 'public' or 'private'\n")
			fmt.Fprintf(os.Stderr, "Usage: --maintenance 'pgp export public [path]'\n")
			fmt.Fprintf(os.Stderr, "       --maintenance 'pgp export private <path>'\n")
			return 1
		}
		switch args[1] {
		case "public":
			outPath := ""
			if len(args) > 2 {
				outPath = args[2]
			}
			if err := security.ExportPGPPublicKey(configDir, outPath); err != nil {
				fmt.Fprintf(os.Stderr, "Error: export public key: %v\n", err)
				return 1
			}
		case "private":
			if len(args) < 3 {
				fmt.Fprintf(os.Stderr, "Error: export private requires output path\n")
				fmt.Fprintf(os.Stderr, "Usage: --maintenance 'pgp export private /path/to/output.asc'\n")
				return 1
			}
			outPath := args[2]
			if err := security.ExportPGPPrivateKey(configDir, outPath, cfg.InstallationSecret); err != nil {
				fmt.Fprintf(os.Stderr, "Error: export private key: %v\n", err)
				return 1
			}
			fmt.Printf("%s Private key exported to %s\n", okMark(), outPath)
			fmt.Println("  WARNING: Keep this file secure — it contains your private key.")
		default:
			fmt.Fprintf(os.Stderr, "Error: export requires 'public' or 'private', got %q\n", args[1])
			return 1
		}

	case "import":
		if len(args) < 2 {
			fmt.Fprintf(os.Stderr, "Error: import requires key file path\n")
			fmt.Fprintf(os.Stderr, "Usage: --maintenance 'pgp import /path/to/key.asc'\n")
			return 1
		}
		keyFile := args[1]
		if err := security.ImportPGPPrivateKey(configDir, keyFile, cfg.InstallationSecret); err != nil {
			fmt.Fprintf(os.Stderr, "Error: import key: %v\n", err)
			return 1
		}
		fp := security.PGPPublicKeyFingerprint(configDir)
		fmt.Printf("%s PGP keypair imported\n", okMark())
		fmt.Printf("  Fingerprint: %s\n", fp)

	case "delete":
		if !security.PGPKeypairExists(configDir) {
			fmt.Fprintln(os.Stderr, "Error: no keypair exists — nothing to delete")
			return 1
		}
		fmt.Println("WARNING: Deleting the PGP keypair makes in-flight encrypted security reports unrecoverable.")
		fmt.Print("Type 'delete keypair' to confirm: ")
		var confirm string
		if _, err := fmt.Fscan(os.Stdin, &confirm); err != nil || confirm != "delete" {
			fmt.Println("Aborted.")
			return 1
		}
		var confirm2 string
		if _, err := fmt.Fscan(os.Stdin, &confirm2); err != nil || confirm2 != "keypair" {
			fmt.Println("Aborted.")
			return 1
		}
		if err := security.DeletePGPKeypair(configDir); err != nil {
			fmt.Fprintf(os.Stderr, "Error: delete keypair: %v\n", err)
			return 1
		}
		fmt.Printf("%s PGP keypair deleted\n", okMark())

	default:
		fmt.Fprintf(os.Stderr, "Error: unknown pgp action %q\n", action)
		fmt.Fprintf(os.Stderr, "Use: --maintenance 'pgp --help'\n")
		return 1
	}
	return 0
}

func requiresInstallationSecret(action string, args []string) bool {
	switch action {
	case "generate", "rotate", "import":
		return true
	case "export":
		return len(args) > 1 && args[1] == "private"
	default:
		return false
	}
}

// printMaintenanceHelp prints the --maintenance --help / help output (AI.md PART 8).
func printMaintenanceHelp() {
	fmt.Println("Maintenance Commands:")
	fmt.Println()
	fmt.Println("  backup [test [FILE]] Create backup, or test an existing backup")
	fmt.Println("  restore [FILE]     Restore a backup (defaults to newest full; typed confirmation required)")
	fmt.Println("  update [CMD]       Alias for --update [CMD] (check|yes|branch NAME; default: yes)")
	fmt.Println("  mode MODE          Change server mode (production|development|debug) — requires root")
	fmt.Println("  setup              Reset server configuration to defaults — requires root or first-run")
	fmt.Println("  pgp ACTION         Manage the project GPG keypair (security reports / security.txt)")
	fmt.Println("  secret rotate NAME Rotate installation_secret or encryption_key")
	fmt.Println("  security ACTION    Manage encrypted coordinated-disclosure reports (list|show|update|export)")
	fmt.Println("  token ACTION       Manage API/resource tokens (list|revoke PREFIX)")
	fmt.Println("  data ACTION        GDPR/CCPA data rights (export [IP]|delete IP)")
	fmt.Println("  compliance ACTION  Compliance summary (report)")
	fmt.Println("  --help             Show this help message")
	fmt.Println()
	fmt.Println("Examples:")
	fmt.Println("  caswhois --maintenance backup")
	fmt.Println("  caswhois --maintenance 'restore /path/to/backup.tar.gz'")
	fmt.Println("  sudo caswhois --maintenance 'mode development'")
	fmt.Println("  sudo caswhois --maintenance setup")
	fmt.Println("  caswhois --maintenance 'pgp generate'")
	fmt.Println("  caswhois --maintenance 'security list'")
	fmt.Println("  caswhois --maintenance 'pgp --help'")
	fmt.Println("  caswhois --maintenance 'token list'")
	fmt.Println("  caswhois --maintenance 'token revoke abc123def456'")
	fmt.Println("  caswhois --maintenance 'data export'")
	fmt.Println("  caswhois --maintenance 'data delete 203.0.113.5'")
	fmt.Println("  caswhois --maintenance 'compliance report'")
}

// openMaintenanceDB loads the server config and opens the configured database
// for a --maintenance sub-command, creating schema/directories as needed.
func openMaintenanceDB(configDir string) (*config.ServerConfig, *db.DB, error) {
	cfg, err := config.LoadServerConfig(configDir)
	if err != nil {
		return nil, nil, fmt.Errorf("load config: %w", err)
	}
	database, err := initDatabase(cfg)
	if err != nil {
		return nil, nil, fmt.Errorf("open database: %w", err)
	}
	return cfg, database, nil
}

// handleToken dispatches --maintenance token <action> sub-commands (AI.md PART 14).
// Manages resource-owner API tokens stored (as SHA-256 hashes) in the api_tokens table.
func handleToken(args []string, configDir string) int {
	if len(args) == 0 || args[0] == "--help" || args[0] == "help" {
		fmt.Println("Token Management (caswhois --maintenance token <action>):")
		fmt.Println()
		fmt.Println("  list                List active (non-revoked) resource tokens")
		fmt.Println("  revoke PREFIX       Revoke a specific resource token by its prefix")
		fmt.Println("  --help              Show this help")
		fmt.Println()
		fmt.Println("Examples:")
		fmt.Println("  caswhois --maintenance 'token list'")
		fmt.Println("  caswhois --maintenance 'token revoke abc123def456'")
		return 0
	}

	_, database, err := openMaintenanceDB(configDir)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error: %v\n", err)
		return 1
	}
	defer func() { _ = database.Close() }()

	switch args[0] {
	case "list":
		rows, err := database.Read().Query(
			`SELECT token_prefix, name, kind, created_at, expires_at, last_used_at
			 FROM api_tokens WHERE revoked_at IS NULL ORDER BY created_at DESC`)
		if err != nil {
			fmt.Fprintf(os.Stderr, "Error: list tokens: %v\n", err)
			return 1
		}
		defer func() { _ = rows.Close() }()

		count := 0
		fmt.Println("Active tokens:")
		for rows.Next() {
			var prefix, kind string
			var name sql.NullString
			var createdAt int64
			var expiresAt, lastUsedAt sql.NullInt64
			if err := rows.Scan(&prefix, &name, &kind, &createdAt, &expiresAt, &lastUsedAt); err != nil {
				fmt.Fprintf(os.Stderr, "Error: scan token row: %v\n", err)
				return 1
			}
			count++
			created := formatCLIUserDateTime(time.Unix(createdAt, 0))
			expires := "never"
			if expiresAt.Valid {
				expires = formatCLIUserDateTime(time.Unix(expiresAt.Int64, 0))
			}
			lastUsed := "never"
			if lastUsedAt.Valid {
				lastUsed = formatCLIUserDateTime(time.Unix(lastUsedAt.Int64, 0))
			}
			label := "primary"
			if kind == "linked" {
				label = "linked:" + name.String
			}
			fmt.Printf("  %-16s %s  created=%s  expires=%s  last_used=%s\n",
				prefix, label, created, expires, lastUsed)
		}
		if err := rows.Err(); err != nil {
			fmt.Fprintf(os.Stderr, "Error: read token rows: %v\n", err)
			return 1
		}
		if count == 0 {
			fmt.Println("  (none)")
		}

	case "revoke":
		if len(args) < 2 {
			fmt.Fprintf(os.Stderr, "Error: revoke requires a token prefix\n")
			fmt.Fprintf(os.Stderr, "Usage: --maintenance 'token revoke PREFIX'\n")
			return 1
		}
		prefix := args[1]
		result, err := database.ExecResult(context.Background(),
			`UPDATE api_tokens SET revoked_at = strftime('%s', 'now'), revoked_reason = ?
			 WHERE token_prefix = ? AND revoked_at IS NULL`,
			"revoked via CLI", prefix)
		if err != nil {
			fmt.Fprintf(os.Stderr, "Error: revoke token: %v\n", err)
			return 1
		}
		affected, _ := result.RowsAffected()
		if affected == 0 {
			fmt.Fprintf(os.Stderr, "Error: no active token found with prefix %q\n", prefix)
			return 1
		}
		fmt.Printf("%s Token %s revoked\n", okMark(), prefix)

	default:
		fmt.Fprintf(os.Stderr, "Error: unknown token action %q\n", args[0])
		fmt.Fprintf(os.Stderr, "Use: --maintenance 'token --help'\n")
		return 1
	}
	return 0
}

// handleData dispatches --maintenance data <action> sub-commands (AI.md PART 12 — GDPR/CCPA
// "Data export" / "Data deletion" CLI commands). The only per-visitor identifier this
// application stores is the requesting IP address (audit_log.actor_ip); WHOIS record data
// concerns domain registrants, not site visitors, and is out of scope for these rights.
func handleData(args []string, configDir string) int {
	if len(args) == 0 || args[0] == "--help" || args[0] == "help" {
		fmt.Println("Data Rights Management (caswhois --maintenance data <action>):")
		fmt.Println()
		fmt.Println("  export [IP]         Export what data is collected (all, or for one IP)")
		fmt.Println("  delete IP           Anonymize all stored data referencing IP")
		fmt.Println("  --help              Show this help")
		fmt.Println()
		fmt.Println("Examples:")
		fmt.Println("  caswhois --maintenance 'data export'")
		fmt.Println("  caswhois --maintenance 'data export 203.0.113.5'")
		fmt.Println("  caswhois --maintenance 'data delete 203.0.113.5'")
		return 0
	}

	cfg, database, err := openMaintenanceDB(configDir)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error: %v\n", err)
		return 1
	}
	defer func() { _ = database.Close() }()

	switch args[0] {
	case "export":
		if len(args) < 2 {
			// No IP given — CCPA "what data is collected" disclosure (AI.md PART 12).
			summary := map[string]interface{}{
				"data_sold":             cfg.Privacy.Data.Sold,
				"stored_on_server_only": cfg.Privacy.Data.StoredOnServer,
				"retention_period":      cfg.Privacy.Retention.Period,
				"export_available":      cfg.Privacy.Retention.ExportAvailable,
				"deletion_available":    cfg.Privacy.Retention.DeletionAvailable,
				"categories_collected":  []string{"request IP address (audit/security log)", "rate-limit counters (ephemeral, in-memory)"},
				"third_party_sharing":   cfg.Privacy.ThirdParty.Services,
			}
			out, err := json.MarshalIndent(summary, "", "  ")
			if err != nil {
				fmt.Fprintf(os.Stderr, "Error: encode summary: %v\n", err)
				return 1
			}
			fmt.Println(string(out))
			return 0
		}

		ip := args[1]
		rows, err := database.Read().Query(
			`SELECT timestamp, level, category, action, target_type, target_id, details, success
			 FROM audit_log WHERE actor_ip = ? ORDER BY timestamp ASC`, ip)
		if err != nil {
			fmt.Fprintf(os.Stderr, "Error: export data: %v\n", err)
			return 1
		}
		defer func() { _ = rows.Close() }()

		type auditEntry struct {
			Timestamp  int64  `json:"timestamp"`
			Level      string `json:"level"`
			Category   string `json:"category"`
			Action     string `json:"action"`
			TargetType string `json:"target_type,omitempty"`
			TargetID   string `json:"target_id,omitempty"`
			Details    string `json:"details,omitempty"`
			Success    bool   `json:"success"`
		}
		var entries []auditEntry
		for rows.Next() {
			var e auditEntry
			var targetType, targetID, details sql.NullString
			var success int
			if err := rows.Scan(&e.Timestamp, &e.Level, &e.Category, &e.Action, &targetType, &targetID, &details, &success); err != nil {
				fmt.Fprintf(os.Stderr, "Error: scan audit row: %v\n", err)
				return 1
			}
			e.TargetType = targetType.String
			e.TargetID = targetID.String
			e.Details = details.String
			e.Success = success != 0
			entries = append(entries, e)
		}
		if err := rows.Err(); err != nil {
			fmt.Fprintf(os.Stderr, "Error: read audit rows: %v\n", err)
			return 1
		}

		out, err := json.MarshalIndent(map[string]interface{}{"ip": ip, "audit_log": entries}, "", "  ")
		if err != nil {
			fmt.Fprintf(os.Stderr, "Error: encode export: %v\n", err)
			return 1
		}
		fmt.Println(string(out))

	case "delete":
		if len(args) < 2 {
			fmt.Fprintf(os.Stderr, "Error: delete requires an IP address\n")
			fmt.Fprintf(os.Stderr, "Usage: --maintenance 'data delete IP'\n")
			return 1
		}
		ip := args[1]
		// AI.md PART 12 "Right to Erasure vs Retention": anonymize rather than
		// hard-delete so the audit trail is preserved; PII is replaced in place.
		result, err := database.ExecResult(context.Background(),
			`UPDATE audit_log SET actor_ip = '[REDACTED]' WHERE actor_ip = ?`, ip)
		if err != nil {
			fmt.Fprintf(os.Stderr, "Error: delete data: %v\n", err)
			return 1
		}
		affected, _ := result.RowsAffected()
		fmt.Printf("%s Anonymized %d record(s) referencing %s\n", okMark(), affected, ip)

	default:
		fmt.Fprintf(os.Stderr, "Error: unknown data action %q\n", args[0])
		fmt.Fprintf(os.Stderr, "Use: --maintenance 'data --help'\n")
		return 1
	}
	return 0
}

// handleCompliance dispatches --maintenance compliance <action> sub-commands.
// AI.md PART 12: "Operators run {project_name} --maintenance compliance report
// for a compliance summary."
func handleCompliance(args []string, configDir string) int {
	if len(args) == 0 || args[0] == "--help" || args[0] == "help" {
		fmt.Println("Compliance Summary (caswhois --maintenance compliance <action>):")
		fmt.Println()
		fmt.Println("  report              Print current compliance configuration summary")
		fmt.Println("  --help              Show this help")
		fmt.Println()
		fmt.Println("Examples:")
		fmt.Println("  caswhois --maintenance 'compliance report'")
		return 0
	}

	if args[0] != "report" {
		fmt.Fprintf(os.Stderr, "Error: unknown compliance action %q\n", args[0])
		fmt.Fprintf(os.Stderr, "Use: --maintenance 'compliance --help'\n")
		return 1
	}

	cfg, err := config.LoadServerConfig(configDir)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error: could not load config: %v\n", err)
		return 1
	}

	fmt.Println("Compliance Summary:")
	fmt.Println()
	fmt.Printf("  Compliance mode:      %v\n", cfg.Compliance.Enabled)
	fmt.Printf("  Backup encryption:    %v", cfg.Backup.Encryption.Enabled)
	if cfg.Compliance.Enabled && !cfg.Backup.Encryption.Enabled {
		fmt.Print("  (WARNING: compliance mode requires encrypted backups)")
	}
	fmt.Println()
	fmt.Printf("  Data sold to third parties: %v\n", cfg.Privacy.Data.Sold)
	fmt.Printf("  Data stored on this server only: %v\n", cfg.Privacy.Data.StoredOnServer)
	fmt.Printf("  Retention period:     %s\n", cfg.Privacy.Retention.Period)
	fmt.Printf("  Data export available: %v\n", cfg.Privacy.Retention.ExportAvailable)
	fmt.Printf("  Data deletion available: %v\n", cfg.Privacy.Retention.DeletionAvailable)
	if len(cfg.Privacy.ThirdParty.Services) == 0 {
		fmt.Println("  Third-party services: (none configured)")
	} else {
		fmt.Println("  Third-party services:")
		for _, svc := range cfg.Privacy.ThirdParty.Services {
			fmt.Printf("    - %s: %s (data sent: %s)\n", svc.Name, svc.Purpose, svc.DataSent)
		}
	}

	return 0
}

// handleUpdate processes --update commands and returns an exit code (0 = success, 1 = error).
func handleUpdate(cmd, binaryName string) int {
	args := strings.Fields(cmd)
	if len(args) == 0 {
		fmt.Fprintf(os.Stderr, "Error: No update command specified\n")
		fmt.Fprintf(os.Stderr, "Use: --update help\n")
		return 1
	}

	operation := args[0]

	switch operation {
	case "check":
		if err := checkForUpdates(binaryName); err != nil {
			fmt.Fprintf(os.Stderr, "Error: Update check failed: %v\n", err)
			return 1
		}

	case "yes":
		if err := performUpdate(binaryName); err != nil {
			if errors.Is(err, update.ErrRestartRequired) {
				return 75
			}
			fmt.Fprintf(os.Stderr, "Error: Update failed: %v\n", err)
			return 1
		}
		fmt.Printf("%s Update completed successfully\n", okMark())
		fmt.Println("  Restart the service to apply the update")

	case "branch":
		if len(args) < 2 {
			fmt.Fprintf(os.Stderr, "Error: Branch command requires channel name\n")
			fmt.Fprintf(os.Stderr, "Usage: --update 'branch stable|beta|daily'\n")
			return 1
		}
		channel := args[1]
		if err := switchUpdateChannel(channel, binaryName); err != nil {
			fmt.Fprintf(os.Stderr, "Error: Channel switch failed: %v\n", err)
			return 1
		}
		fmt.Printf("%s Switched to %s channel\n", okMark(), channel)

	case "help":
		fmt.Println("Update Commands (PART 23):")
		fmt.Println()
		fmt.Println("  check              Check for available updates")
		fmt.Println("  yes                Download and install update")
		fmt.Println("  branch CHANNEL     Switch update channel (stable|beta|daily)")
		fmt.Println("  help               Show this help message")
		fmt.Println()
		fmt.Println("Examples:")
		fmt.Println("  caswhois --update check")
		fmt.Println("  caswhois --update yes")
		fmt.Println("  caswhois --update 'branch beta'")

	default:
		fmt.Fprintf(os.Stderr, "Error: Unknown update command: %s\n", operation)
		fmt.Fprintf(os.Stderr, "Use: --update help\n")
		return 1
	}
	return 0
}

// performBackup creates an encrypted backup (PART 22)
func performBackup(configDir, dataDir string, requestedName ...string) error {
	resolvedConfigDir := getConfigDir(configDir)
	cfg, err := config.LoadServerConfig(resolvedConfigDir)
	if err != nil {
		return fmt.Errorf("load backup configuration: %w", err)
	}
	if cfg.Backup.Dir == "" {
		if envDir := strings.TrimSpace(os.Getenv("BACKUP_DIR")); envDir != "" {
			cfg.Backup.Dir = envDir
		}
	}
	password, err := config.LoadBackupPassword(resolvedConfigDir, cfg)
	if err != nil {
		return err
	}
	if cfg.Compliance.Enabled && password == "" {
		return fmt.Errorf("backups require encryption in compliance mode; set server.backup.encryption_password in secrets.yml")
	}
	if password == "" {
		fmt.Fprintln(os.Stderr, "WARN: backup encryption is not configured; this backup will not be encrypted")
	}

	backupDir := cfg.GetBackupDir()
	if err := backup.EnsureBackupDir(backupDir); err != nil {
		return err
	}
	if err := backup.SweepBackupArtifacts(backupDir); err != nil {
		return err
	}
	if err := backup.CheckBackupDiskSpace(backupDir, cfg.Maintenance.Cleanup.DiskThreshold); err != nil {
		return err
	}
	extension := ".tar.gz"
	if password != "" {
		extension += ".enc"
	}
	filename := fmt.Sprintf("%s_backup_%s%s", constants.InternalName, time.Now().UTC().Format("2006-01-02_150405"), extension)
	if len(requestedName) > 0 && strings.TrimSpace(requestedName[0]) != "" {
		filename = requestedName[0]
		if filepath.Base(filename) != filename || strings.ContainsAny(filename, `/\\`) {
			return fmt.Errorf("backup filename must be a name inside the configured backup directory")
		}
		if !strings.HasSuffix(filename, extension) {
			return fmt.Errorf("backup filename must end with %s", extension)
		}
	}
	outputFile := filepath.Join(backupDir, filename)
	resolvedDataDir := dataDir
	if resolvedDataDir == "" {
		resolvedDataDir = getDataDir(configDir)
	}
	appSecrets := map[string]string{}
	driver, _, dbPath := cfg.GetDatabaseConfig()
	localDBExists := false
	if info, statErr := os.Stat(filepath.Join(dbPath, "server.db")); statErr == nil && info.Mode().IsRegular() {
		localDBExists = true
	}
	if driver != "sqlite" || localDBExists {
		database, err := initDatabase(cfg)
		if err != nil {
			return fmt.Errorf("open database for backup secrets: %w", err)
		}
		appSecrets, err = database.ExportAppSecrets(context.Background())
		closeErr := database.Close()
		if err != nil {
			return fmt.Errorf("export application secrets: %w", err)
		}
		if closeErr != nil {
			return fmt.Errorf("close backup database: %w", closeErr)
		}
	}

	opts := &backup.BackupOptions{
		ConfigDir:   resolvedConfigDir,
		DataDir:     resolvedDataDir,
		OutputFile:  outputFile,
		Password:    password,
		IncludeSSL:  false,
		IncludeData: false,
		AdminUser:   "cli-user",
		AppVersion:  Version,
		AppSecrets:  appSecrets,
		ConnectionTLSFiles: []string{cfg.Cache.TLSCA, cfg.Cache.TLSCert, cfg.Cache.TLSKey,
			cfg.Logs.Remote.Syslog.TLS.CAFile, cfg.Logs.Remote.Syslog.TLS.ClientCertFile, cfg.Logs.Remote.Syslog.TLS.ClientKeyFile},
		ExternalTLSFiles: []backup.ExternalTLSFile{{Name: "cert.pem", Path: cfg.TLS.Cert}, {Name: "key.pem", Path: cfg.TLS.Key}},
	}

	// Create backup
	if err := backup.Create(opts); err != nil {
		return fmt.Errorf("create backup: %w", err)
	}

	// Verify backup immediately (PART 22 requirement)
	fmt.Println("Verifying backup...")
	if err := backup.VerifyBackup(opts.OutputFile, password); err != nil {
		// Delete failed backup
		_ = os.Remove(opts.OutputFile)
		return fmt.Errorf("backup verification failed: %w", err)
	}
	if err := backup.ApplyRetentionPolicy(backupDir, cfg.Backup.Retention.MaxBackups, cfg.Backup.Retention.KeepWeekly, cfg.Backup.Retention.KeepMonthly, cfg.Backup.Retention.KeepYearly, cfg.Backup.Retention.MaxTotalSize); err != nil {
		fmt.Fprintf(os.Stderr, "WARN: backup retention failed: %v\n", err)
	}

	fmt.Printf("%s Backup created: %s\n", okMark(), opts.OutputFile)
	return nil
}

func performBackupTest(backupFile, configDir string) error {
	cfg, err := config.LoadServerConfig(getConfigDir(configDir))
	if err != nil {
		return fmt.Errorf("load backup configuration: %w", err)
	}
	if cfg.Backup.Dir == "" {
		if envDir := strings.TrimSpace(os.Getenv("BACKUP_DIR")); envDir != "" {
			cfg.Backup.Dir = envDir
		}
	}
	if backupFile == "" {
		backupFile, err = backup.SelectLatestFullBackup(cfg.GetBackupDir(), constants.InternalName)
		if err != nil {
			return err
		}
	}
	archives := []string{backupFile}
	for _, suffix := range []string{"-daily.tar.gz", "-daily.tar.gz.enc", "-hourly.tar.gz", "-hourly.tar.gz.enc"} {
		candidate := filepath.Join(cfg.GetBackupDir(), constants.InternalName+suffix)
		if _, err := os.Stat(candidate); err == nil {
			archives = append(archives, candidate)
		}
	}
	seen := make(map[string]bool, len(archives))
	var failures []error
	for _, archiveFile := range archives {
		absolute, err := filepath.Abs(archiveFile)
		if err != nil {
			failures = append(failures, fmt.Errorf("resolve backup %s: %w", archiveFile, err))
			continue
		}
		if seen[absolute] {
			continue
		}
		seen[absolute] = true
		password := ""
		if strings.HasSuffix(archiveFile, ".enc") {
			password, err = promptBackupPassword()
			if err != nil {
				failure := fmt.Errorf("verify backup %s: %w", filepath.Base(archiveFile), err)
				failures = append(failures, failure)
				fmt.Fprintf(os.Stderr, "%s %v\n", failMark(), failure)
				continue
			}
		}
		fmt.Printf("Verifying backup and base: %s\n", filepath.Base(archiveFile))
		if err := backup.VerifyBackup(archiveFile, password); err != nil {
			failure := fmt.Errorf("verify backup %s: %w", filepath.Base(archiveFile), err)
			failures = append(failures, failure)
			fmt.Fprintf(os.Stderr, "%s %v\n", failMark(), failure)
			continue
		}
		fmt.Printf("%s Backup and base verified: %s\n", okMark(), filepath.Base(archiveFile))
	}
	return errors.Join(failures...)
}

// performRestore restores from backup (PART 22)
func performRestore(backupFile, configDir, dataDir string) error {
	cfg, err := config.LoadServerConfig(getConfigDir(configDir))
	if err != nil {
		return fmt.Errorf("load restore configuration: %w", err)
	}
	if cfg.Backup.Dir == "" {
		if envDir := strings.TrimSpace(os.Getenv("BACKUP_DIR")); envDir != "" {
			cfg.Backup.Dir = envDir
		}
	}
	resolvedDataDir := dataDir
	if resolvedDataDir == "" {
		resolvedDataDir = getDataDir(configDir)
	}
	if !restoreDatabaseEmpty(cfg, resolvedDataDir) && !authorizeOperatorMaintenance(cfg, "Restore") {
		return fmt.Errorf("restore authorization failed")
	}
	if backupFile == "" {
		backupFile, err = backup.SelectLatestFullBackup(cfg.GetBackupDir(), constants.InternalName)
		if err != nil {
			return err
		}
	}
	if _, err := os.Stat(backupFile); err != nil {
		return fmt.Errorf("stat backup file: %w", err)
	}

	// Check if backup file is encrypted
	isEncrypted := strings.HasSuffix(backupFile, ".enc")

	// Prompt for password if encrypted
	password := ""
	if isEncrypted {
		var err error
		password, err = promptBackupPassword()
		if err != nil {
			return err
		}
	}
	if !optsConfirmRestore() {
		return fmt.Errorf("restore cancelled or confirmation unavailable")
	}
	opts := &backup.RestoreOptions{
		BackupFile: backupFile,
		Password:   password,
		ConfigDir:  getConfigDir(configDir),
		DataDir:    resolvedDataDir,
		Limits: backup.RestoreLimits{
			MaxArchiveSize:  cfg.Restore.MaxArchiveSize,
			MaxExpandedSize: cfg.Restore.MaxExpandedSize,
			MaxFiles:        cfg.Restore.MaxFiles,
			MaxPathLength:   cfg.Restore.MaxPathLength,
		},
		Force: false,
		ApplyRemoteRestore: func(sqlitePath string, secrets map[string]string) error {
			restoredConfig, err := config.LoadServerConfig(getConfigDir(configDir))
			if err != nil {
				return err
			}
			driver, _, _ := restoredConfig.GetDatabaseConfig()
			if driver == "sqlite" {
				return nil
			}
			database, err := initDatabase(restoredConfig)
			if err != nil {
				return err
			}
			defer func() { _ = database.Close() }()
			if info, err := os.Stat(sqlitePath); err == nil && info.Mode().IsRegular() {
				if err := database.SeedFromSQLite(context.Background(), sqlitePath); err != nil {
					return err
				}
			} else if err != nil && !os.IsNotExist(err) {
				return fmt.Errorf("inspect restored SQLite database: %w", err)
			}
			return database.RestoreAppSecretsIfEmpty(context.Background(), secrets)
		},
	}

	if err := backup.Restore(opts); err != nil {
		return err
	}
	if auditLogger, err := caslogger.OpenConfigured(cfg.GetLogDir(), cfg.Logs.Audit.Filename, false); err == nil {
		auditLogger.WriteAudit(caslogger.AuditEntry{Category: "backup", Action: "backup.restored", Source: "system", TargetType: "backup", TargetID: filepath.Base(backupFile), Success: true})
		auditLogger.Close()
	}
	return nil
}

func restoreDatabaseEmpty(cfg *config.ServerConfig, dataDir string) bool {
	if cfg == nil || (cfg.Database.Driver != "" && cfg.Database.Driver != "sqlite") || cfg.Database.URL != "" {
		return false
	}
	info, err := os.Stat(filepath.Join(dataDir, "server.db"))
	return os.IsNotExist(err) || (err == nil && info.Size() == 0)
}

func optsConfirmRestore() bool {
	if !terminal.IsStdinTerminal() {
		return false
	}
	fmt.Fprint(os.Stderr, "Type RESTORE to continue: ")
	var confirmation string
	if _, err := fmt.Fscanln(os.Stdin, &confirmation); err != nil {
		return false
	}
	return confirmation == "RESTORE"
}

func promptBackupPassword() (string, error) {
	if !terminal.IsStdinTerminal() {
		return "", fmt.Errorf("encrypted backup password requires an interactive terminal")
	}
	fmt.Fprint(os.Stderr, "Enter backup password: ")
	password, err := terminal.ReadPasswordFromStdin()
	fmt.Fprintln(os.Stderr)
	if err != nil {
		return "", fmt.Errorf("read backup password: %w", err)
	}
	return string(password), nil
}

// checkForUpdates checks GitHub releases for updates (PART 23)
func checkForUpdates(binaryName string) error {
	// Read update channel from config
	cfg, err := config.LoadServerConfig(getConfigDir(""))
	// Default to the stable channel; overridden below if server.yml configures otherwise.
	channel := update.ChannelStable
	if err == nil && cfg.Update.Branch != "" {
		switch cfg.Update.Branch {
		case "stable":
			channel = update.ChannelStable
		case "beta":
			channel = update.ChannelBeta
		case "daily":
			channel = update.ChannelDaily
		}
	}

	info, err := update.CheckForUpdates(Version, channel)
	if err != nil {
		return err
	}
	if cfg != nil {
		database, dbErr := initDatabase(cfg)
		if dbErr != nil {
			return fmt.Errorf("open database to save update check: %w", dbErr)
		}
		persistErr := update.PersistCheck(context.Background(), database, channel, info)
		_ = database.Close()
		if persistErr != nil {
			return fmt.Errorf("save update check result: %w", persistErr)
		}
	}

	if !info.Available {
		fmt.Printf("%s You are running the latest version: %s\n", okMark(), info.CurrentVersion)
		return nil
	}

	fmt.Printf("Update available!\n")
	fmt.Printf("  Current version: %s\n", info.CurrentVersion)
	fmt.Printf("  Latest version:  %s\n", info.LatestVersion)
	fmt.Printf("  Release notes:   %s\n", info.ReleaseNotes)
	fmt.Printf("\nRun '%s --update yes' to install\n", binaryName)

	return nil
}

// performUpdate downloads and installs update (PART 23)
func performUpdate(binaryName string) error {
	// Read update channel from config
	cfg, err := config.LoadServerConfig(getConfigDir(""))
	if err != nil {
		return fmt.Errorf("load server configuration: %w", err)
	}
	// Default to the stable channel; overridden below if server.yml configures otherwise.
	channel := update.ChannelStable
	if cfg.Update.Branch != "" {
		switch cfg.Update.Branch {
		case "stable":
			channel = update.ChannelStable
		case "beta":
			channel = update.ChannelBeta
		case "daily":
			channel = update.ChannelDaily
		}
	}

	fmt.Println("Checking for updates...")
	info, err := update.CheckForUpdates(Version, channel)
	if err != nil {
		return err
	}

	if !info.Available {
		fmt.Printf("Already on latest version: %s\n", Version)
		return nil
	}

	fmt.Printf("Updating from %s to %s...\n", info.CurrentVersion, info.LatestVersion)
	binaryPath, err := os.Executable()
	if err != nil {
		return fmt.Errorf("resolve current executable: %w", err)
	}
	if !update.CanManageInstall(binaryPath) {
		return errors.New("current user cannot safely replace this installation")
	}
	dataDir := cfg.DataDir
	if dataDir == "" {
		dataDir = getDataDir(cfg.ConfigDir)
	}
	expectedUID, err := expectedUpdateServiceUID(cfg.User)
	if err != nil {
		return fmt.Errorf("resolve update service UID: %w", err)
	}
	if err := update.StageUpdate(context.Background(), dataDir, info); err != nil {
		if errors.Is(err, update.ErrPreviouslyFailed) {
			return err
		}
		writeUpdateAudit(cfg, "update.failed", info.LatestVersion, "failure_stage=stage reason=release_staging_failed", false)
		notifyUpdateFailure(cfg, info.LatestVersion, Version, "stage", "release_staging_failed")
		return fmt.Errorf("stage update: %w", err)
	}
	writeUpdateAudit(cfg, "update.staged", info.LatestVersion, "", true)
	installErr := update.InstallStagedUpdate(context.Background(), dataDir, Version, expectedUID, update.LifecycleHooks{
		Audit: func(action, version, details string, success bool) {
			writeUpdateAudit(cfg, action, version, details, success)
		},
		Notify: func(previousVersion, attemptedVersion, stage, reason string) {
			notifyUpdateFailure(cfg, attemptedVersion, previousVersion, stage, reason)
		},
	})
	if installErr != nil {
		if errors.Is(installErr, update.ErrRestartRequired) || errors.Is(installErr, update.ErrUpdateRolledBack) {
			return installErr
		}
		writeUpdateAudit(cfg, "update.failed", info.LatestVersion, "failure_stage=install reason=protected_install_failed", false)
		notifyUpdateFailure(cfg, info.LatestVersion, Version, "install", "protected_install_failed")
		return installErr
	}
	return update.ErrRestartRequired
}

// switchUpdateChannel changes update channel (PART 23)
func switchUpdateChannel(channel, binaryName string) error {
	var updateChannel update.UpdateChannel
	switch channel {
	case "stable":
		updateChannel = update.ChannelStable
	case "beta":
		updateChannel = update.ChannelBeta
	case "daily":
		updateChannel = update.ChannelDaily
	default:
		return fmt.Errorf("invalid channel: %s (must be: stable, beta, or daily)", channel)
	}

	// Get config path from the supported every-start variable or use the default.
	configPath := os.Getenv("CONFIG_DIR")
	if configPath == "" {
		configPath = getConfigDir("")
	}

	return update.SetUpdateChannel(updateChannel, configPath)
}
