package config

import (
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"gopkg.in/yaml.v3"
	"log"
	"math/big"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

const tokenAlphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"

// GenerateInstallationSecret generates a 64-char hex installation secret (AI.md PART 11).
// This is the root KDF input for PGP private-key encryption and derived material.
func GenerateInstallationSecret() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", fmt.Errorf("generate installation secret: %w", err)
	}
	result := make([]byte, 64)
	const hexChars = "0123456789abcdef"
	for i, byt := range b {
		result[i*2] = hexChars[byt>>4]
		result[i*2+1] = hexChars[byt&0xf]
	}
	return string(result), nil
}

// GenerateEncryptionKey returns a base64-encoded 32-byte AES-256-GCM key.
func GenerateEncryptionKey() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", fmt.Errorf("generate encryption key: %w", err)
	}
	return base64.StdEncoding.EncodeToString(b), nil
}

// GenerateWebhookSecret returns a base64-encoded per-webhook HMAC key.
func GenerateWebhookSecret() (string, error) {
	secret, err := GenerateEncryptionKey()
	if err != nil {
		return "", fmt.Errorf("generate webhook signing secret: %w", err)
	}
	return secret, nil
}

// GenerateToken generates the operator token: "adm_" + 32 base62 chars.
func GenerateToken() (string, error) {
	return generatePrefixedToken("adm")
}

// GenerateMetricsToken generates one per-service metrics token.
func GenerateMetricsToken() (string, error) {
	return generatePrefixedToken("mtr")
}

func generatePrefixedToken(prefix string) (string, error) {
	b := make([]byte, 32)
	for i := range b {
		n, err := rand.Int(rand.Reader, big.NewInt(int64(len(tokenAlphabet))))
		if err != nil {
			return "", err
		}
		b[i] = tokenAlphabet[n.Int64()]
	}
	return prefix + "_" + string(b), nil
}

func GenerateDefaultConfig(configDir string) error {
	configPath := filepath.Join(configDir, "server.yml")

	// Check if config already exists
	if _, err := os.Stat(configPath); err == nil {
		return nil
	}

	// Ensure config directory exists
	if err := secureConfigDir(configDir); err != nil {
		return err
	}

	// Containers use the image's fixed internal HTTP port; bare-host installs
	// receive a free port from the documented high-port range.
	port, err := initialPort(isApplicationContainer(), randomPort)
	if err != nil {
		return err
	}

	// Reuse the operator credential if server.yml was removed independently.
	token, err := readOperatorToken(filepath.Join(configDir, "secrets.yml"))
	if err != nil {
		return err
	}
	newToken := token == ""
	if newToken {
		token, err = GenerateToken()
		if err != nil {
			return fmt.Errorf("failed to generate server token: %w", err)
		}
	}
	encryptionKey, err := readEncryptionKey(filepath.Join(configDir, "secrets.yml"))
	if err != nil {
		return err
	}
	if encryptionKey == "" {
		encryptionKey, err = GenerateEncryptionKey()
		if err != nil {
			return err
		}
	}

	// A fresh installation writes the merged base settings and credentials only.
	serverConfig := Default()
	seedInitEnvironment(serverConfig)
	serverConfig.Port = port
	configData, seededSecrets, err := marshalServerConfig(serverConfig)
	if err != nil {
		return fmt.Errorf("marshal initial configuration: %w", err)
	}

	// Write the public configuration without credentials.
	if err := atomicPrivateWrite(configPath, configData); err != nil {
		return fmt.Errorf("failed to write config file: %w", err)
	}
	if len(seededSecrets) > 0 {
		if err := writeSecretMap(filepath.Join(configDir, "secrets.yml"), seededSecrets); err != nil {
			return fmt.Errorf("persist init-only credentials: %w", err)
		}
	}
	if err := writeServerSecrets(filepath.Join(configDir, "secrets.yml"), token, encryptionKey); err != nil {
		return fmt.Errorf("failed to write secrets file: %w", err)
	}
	return nil
}

func initialPort(isContainer bool, chooseRandom func() (int, error)) (int, error) {
	if isContainer {
		return 80, nil
	}
	port, err := chooseRandom()
	if err != nil {
		return 0, fmt.Errorf("generate random initial port: %w", err)
	}
	return port, nil
}

func seedInitEnvironment(cfg *ServerConfig) {
	if value := os.Getenv("APPLICATION_NAME"); value != "" {
		cfg.Branding.Title = value
	}
	if value := os.Getenv("APPLICATION_TAGLINE"); value != "" {
		cfg.Branding.Tagline = value
	}
	seedDatabaseEnvironment(cfg)
	if value := strings.TrimSpace(os.Getenv("CACHE_URL")); value != "" {
		cfg.Cache.URL = value
		if parsed, err := url.Parse(value); err == nil {
			cfg.Cache.Type = strings.ToLower(parsed.Scheme)
		}
	}
	if value := strings.TrimSpace(os.Getenv("I2P_ENABLED")); value != "" {
		switch strings.ToLower(value) {
		case "1", "true", "yes", "on":
			cfg.I2P.Enabled = true
		case "0", "false", "no", "off":
			cfg.I2P.Enabled = false
		default:
			log.Printf("WARN: invalid I2P_ENABLED value; using the default")
		}
	} else if isApplicationContainer() {
		cfg.I2P.Enabled = true
	}
	if value := os.Getenv("SMTP_HOST"); value != "" {
		cfg.Notifications.Email.SMTP.Host = value
	}
	if value := os.Getenv("SMTP_PORT"); value != "" {
		if port, err := strconv.Atoi(value); err == nil && port > 0 && port <= 65535 {
			cfg.Notifications.Email.SMTP.Port = port
		} else {
			log.Printf("WARN: invalid SMTP_PORT value; using the default")
		}
	}
	if value := os.Getenv("SMTP_USERNAME"); value != "" {
		cfg.Notifications.Email.SMTP.Username = value
	}
	if value := os.Getenv("SMTP_PASSWORD"); value != "" {
		cfg.Notifications.Email.SMTP.Password = value
	}
	if value := os.Getenv("SMTP_TLS"); value != "" {
		cfg.Notifications.Email.SMTP.TLS = value
	}
	if value := os.Getenv("SMTP_FROM_NAME"); value != "" {
		cfg.Notifications.Email.From.Name = value
	}
	if value := os.Getenv("SMTP_FROM_EMAIL"); value != "" {
		cfg.Notifications.Email.From.Email = value
	}
}

func seedDatabaseEnvironment(cfg *ServerConfig) {
	if cfg == nil {
		return
	}
	databaseURL := strings.TrimSpace(os.Getenv("DATABASE_URL"))
	dbType := strings.TrimSpace(os.Getenv("DB_TYPE"))
	legacyType := strings.TrimSpace(os.Getenv("DATABASE_DRIVER"))
	if dbType != "" && legacyType != "" && !strings.EqualFold(dbType, legacyType) {
		logDatabaseConfigWarning("database-driver-alias", "WARN: DB_TYPE and DATABASE_DRIVER differ; DB_TYPE wins")
	}
	requestedType := dbType
	if requestedType == "" {
		requestedType = legacyType
	}
	if databaseURL != "" {
		cfg.Database.URL = databaseURL
		selected, _, _ := databaseConnection(requestedType, databaseURL, cfg.GetDatabaseDir())
		cfg.Database.Driver = selected
		ignored := []string{}
		for _, name := range []string{"DB_TYPE", "DB_HOST", "DB_PORT", "DB_NAME", "DB_USER", "DB_PASSWORD", "DB_TOKEN"} {
			if strings.TrimSpace(os.Getenv(name)) != "" {
				ignored = append(ignored, name)
			}
		}
		if len(ignored) > 0 {
			logDatabaseConfigWarning("database-url-overrides-fields", "WARN: DATABASE_URL overrides "+strings.Join(ignored, ", "))
		}
		if value := strings.TrimSpace(os.Getenv("DB_TOKEN")); value != "" {
			cfg.Database.Token = value
		}
		return
	}

	cfg.Database.Host = strings.TrimSpace(os.Getenv("DB_HOST"))
	if requestedType != "" {
		cfg.Database.Driver = requestedType
	} else if cfg.Database.Host != "" {
		cfg.Database.Driver = ""
	}
	cfg.Database.Port = strings.TrimSpace(os.Getenv("DB_PORT"))
	cfg.Database.Name = strings.TrimSpace(os.Getenv("DB_NAME"))
	cfg.Database.Username = strings.TrimSpace(os.Getenv("DB_USER"))
	cfg.Database.Password = os.Getenv("DB_PASSWORD")
	cfg.Database.Token = os.Getenv("DB_TOKEN")
	if cfg.Database.Host == "" {
		if requestedType == "" {
			for _, name := range []string{"DB_PORT", "DB_NAME", "DB_USER", "DB_PASSWORD", "DB_TOKEN"} {
				if strings.TrimSpace(os.Getenv(name)) != "" {
					logDatabaseConfigWarning("db-type-required", "ERROR: DB_TYPE is required when separate DB_* settings are used without DB_HOST")
					cfg.Database.Driver = "invalid"
					return
				}
			}
		}
		return
	}
	if cfg.Database.Driver == "" {
		if strings.HasPrefix(strings.ToLower(cfg.Database.Host), "file:") || filepath.IsAbs(cfg.Database.Host) || isWindowsDatabasePath(cfg.Database.Host) {
			cfg.Database.Driver = "sqlite"
			cfg.Database.URL = cfg.Database.Host
			cfg.Database.Host = ""
		} else {
			logDatabaseConfigWarning("db-type-required", "ERROR: DB_HOST requires DB_TYPE unless it names a SQLite file")
			cfg.Database.Driver = "invalid"
		}
	}
	if normalizeDatabaseDriver(cfg.Database.Driver) == "sqlite" && cfg.Database.URL == "" {
		if strings.HasPrefix(strings.ToLower(cfg.Database.Host), "file:") || filepath.IsAbs(cfg.Database.Host) || isWindowsDatabasePath(cfg.Database.Host) {
			cfg.Database.URL = cfg.Database.Host
			cfg.Database.Host = ""
		}
	}
}

func writeServerSecrets(path, token, encryptionKey string) error {
	secrets := map[string]any{}
	if data, err := os.ReadFile(path); err == nil {
		if err := yaml.Unmarshal(data, &secrets); err != nil {
			return fmt.Errorf("parse secrets file: %w", err)
		} else if secrets == nil {
			secrets = map[string]any{}
		}
	} else if !os.IsNotExist(err) {
		return err
	}
	server, _ := secrets["server"].(map[string]any)
	if server == nil {
		server = map[string]any{}
	}
	if token != "" {
		server["token"] = token
	}
	security, _ := server["security"].(map[string]any)
	if security == nil {
		security = map[string]any{}
	}
	if encryptionKey != "" {
		security["encryption_key"] = encryptionKey
		security["encryption_key_version"] = 1
	}
	server["security"] = security
	secrets["server"] = server
	data, err := yaml.Marshal(secrets)
	if err != nil {
		return fmt.Errorf("marshal secrets file: %w", err)
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".secrets-*")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	defer func() { _ = os.Remove(tmpPath) }()
	if err := tmp.Chmod(0600); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmpPath, path)
}

func readEncryptionKey(path string) (string, error) {
	data, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return "", nil
	}
	if err != nil {
		return "", fmt.Errorf("read secrets file: %w", err)
	}
	var secrets map[string]any
	if err := yaml.Unmarshal(data, &secrets); err != nil {
		return "", fmt.Errorf("parse secrets file: %w", err)
	}
	return firstNonempty(nestedString(secrets, "security", "encryption_key"), nestedString(secrets, "server", "security", "encryption_key")), nil
}

// randomPort generates a random port in the 64000-64999 range
func randomPort() (int, error) {
	n, err := rand.Int(rand.Reader, big.NewInt(1000))
	if err != nil {
		return 0, err
	}
	return int(n.Int64()) + 64000, nil
}
