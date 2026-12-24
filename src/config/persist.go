package config

import (
	"encoding/json"
	"fmt"
	"html"
	"log"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"time"

	"github.com/apimgr/whois/src/security"
	"gopkg.in/yaml.v3"
)

const serverHeader = "# Base configuration. Files in server.d/ override it, credentials are in secrets.yml; see docs/configuration.md.\n"

func secureConfigSource(path string) error {
	info, err := os.Lstat(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	if info.Mode()&os.ModeSymlink != 0 {
		info, err = os.Stat(path)
		if err != nil {
			return err
		}
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("must be a regular file")
	}
	if info.Mode().Perm() == 0600 {
		return nil
	}
	if err := os.Chmod(path, 0600); err == nil {
		return nil
	} else if info.Mode().Perm()&0077 != 0 {
		return fmt.Errorf("group or world accessible file cannot be secured")
	}
	fmt.Printf("WARNING: using read-only configuration file with existing permissions %s\n", path)
	return nil
}

// SetConfigValue persists one value in the file that currently supplies it.
func SetConfigValue(configDir, dottedPath string, value any) error {
	if configDir == "" || dottedPath == "" {
		return fmt.Errorf("config directory and setting path are required")
	}
	parts := strings.Split(dottedPath, ".")
	target := filepath.Join(configDir, "server.yml")
	if isSecretPath(dottedPath) || (strings.HasSuffix(dottedPath, ".url") && urlHasCredentials(value)) {
		target = filepath.Join(configDir, "secrets.yml")
	} else {
		paths := []string{target}
		dropDir := configDropinDirectory(configDir)
		if entries, err := os.ReadDir(dropDir); err == nil {
			for _, entry := range entries {
				if entry.Type().IsRegular() && (strings.HasSuffix(entry.Name(), ".yml") || strings.HasSuffix(entry.Name(), ".yaml")) {
					paths = append(paths, filepath.Join(dropDir, entry.Name()))
				}
			}
			sort.Strings(paths[1:])
		} else if !os.IsNotExist(err) {
			return err
		}
		for _, path := range paths {
			data, err := os.ReadFile(path)
			if err != nil {
				if os.IsNotExist(err) {
					continue
				}
				return err
			}
			var doc map[string]any
			if yaml.Unmarshal(data, &doc) == nil && pathExists(doc, parts) {
				target = path
			}
		}
	}
	var root yaml.Node
	if data, err := os.ReadFile(target); err == nil {
		if err := yaml.Unmarshal(data, &root); err != nil {
			return fmt.Errorf("parse %s: %w", target, err)
		}
	} else if !os.IsNotExist(err) {
		return err
	}
	if len(root.Content) == 0 {
		root.Kind = yaml.DocumentNode
		root.Content = []*yaml.Node{{Kind: yaml.MappingNode, Tag: "!!map"}}
	}
	if isDNSCredentialPath(dottedPath) {
		plain, ok := value.(string)
		if !ok {
			return fmt.Errorf("DNS credential must be a string")
		}
		encodedKey, err := readEncryptionKey(filepath.Join(configDir, "secrets.yml"))
		if err != nil {
			return fmt.Errorf("read DNS credential encryption key: %w", err)
		}
		key, err := decodeEncryptionKey(encodedKey)
		if err != nil {
			return err
		}
		value, err = security.EncryptAESGCM(key, plain)
		if err != nil {
			return fmt.Errorf("encrypt DNS credential: %w", err)
		}
	}
	encoded, err := yaml.Marshal(value)
	if err != nil {
		return err
	}
	var valueNode yaml.Node
	if err := yaml.Unmarshal(encoded, &valueNode); err != nil || len(valueNode.Content) == 0 {
		return fmt.Errorf("encode configuration value")
	}
	if err := setYAMLNodePath(root.Content[0], parts, valueNode.Content[0]); err != nil {
		return err
	}
	data, err := yaml.Marshal(&root)
	if err != nil {
		return err
	}
	return atomicPrivateWrite(target, data)
}

func isSecretPath(path string) bool {
	if isDNSCredentialPath(path) {
		return true
	}
	return isCanonicalSecretPath(path, "") || strings.Contains(path, ".webhooks.") || strings.HasPrefix(path, "metrics.auth.tokens.") || strings.Contains(path, ".metrics.auth.tokens.") || strings.Contains(path, ".logs.remote.loki.auth.")
}

func isDNSCredentialPath(path string) bool {
	for _, prefix := range []string{"ssl.letsencrypt.dns_credentials.", "server.ssl.letsencrypt.dns_credentials."} {
		if strings.HasPrefix(path, prefix) {
			return strings.TrimPrefix(path, prefix) != DNSUpdateTSIGFileKey
		}
	}
	return false
}

func setYAMLNodePath(node *yaml.Node, path []string, value *yaml.Node) error {
	if node.Kind != yaml.MappingNode {
		return fmt.Errorf("configuration path parent is not a mapping")
	}
	for i := 0; i+1 < len(node.Content); i += 2 {
		if node.Content[i].Value != path[0] {
			continue
		}
		if len(path) == 1 {
			value.HeadComment = node.Content[i+1].HeadComment
			value.LineComment = node.Content[i+1].LineComment
			node.Content[i+1] = value
			return nil
		}
		return setYAMLNodePath(node.Content[i+1], path[1:], value)
	}
	key := &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: path[0]}
	if len(path) == 1 {
		node.Content = append(node.Content, key, value)
		return nil
	}
	child := &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
	if err := setYAMLNodePath(child, path[1:], value); err != nil {
		return err
	}
	node.Content = append(node.Content, key, child)
	return nil
}

func (c *ServerConfig) Save(configDir string) error {
	if configDir == "" {
		configDir = c.ConfigDir
	}
	if configDir == "" {
		return fmt.Errorf("config directory not specified")
	}
	if err := secureConfigDir(configDir); err != nil {
		return err
	}
	data, fullSecrets, err := marshalServerConfig(c)
	if err != nil {
		return err
	}
	if len(fullSecrets) > 0 {
		if err = writeSecretMap(filepath.Join(configDir, "secrets.yml"), fullSecrets); err != nil {
			return err
		}
	}
	return atomicPrivateWrite(filepath.Join(configDir, "server.yml"), data)
}

func marshalServerConfig(c *ServerConfig) ([]byte, map[string]any, error) {
	var output *OutputConfig
	if c.Output.Color != nil || c.Output.Emoji != nil {
		output = &c.Output
	}
	b, err := yaml.Marshal(ConfigFile{Server: *c, Web: c.Web, CLI: c.CLI, Update: c.Update, Output: output, Extra: c.ConfigExtra})
	if err != nil {
		return nil, nil, err
	}
	var doc map[string]any
	if err = yaml.Unmarshal(b, &doc); err != nil {
		return nil, nil, err
	}
	secrets := extractSecrets(doc)
	if err := encryptDNSCredentialSecretMap(secrets, c.Security.EncryptionKey); err != nil {
		return nil, nil, err
	}
	stripSecrets(doc)
	if c.HTTPPort > 0 && c.HTTPSPort > 0 {
		server, _ := doc["server"].(map[string]any)
		server["port"] = fmt.Sprintf("%d,%d", c.HTTPPort, c.HTTPSPort)
	}
	body, err := yaml.Marshal(doc)
	if err != nil {
		return nil, nil, err
	}
	return append([]byte(serverHeader), body...), secrets, nil
}

func (c *ServerConfig) SaveSecrets(configDir string) error {
	if configDir == "" {
		configDir = c.ConfigDir
	}
	if configDir == "" {
		return fmt.Errorf("config directory not specified")
	}
	if err := secureConfigDir(configDir); err != nil {
		return err
	}
	return writeConfigSecrets(filepath.Join(configDir, "secrets.yml"), c)
}

func writeConfigSecrets(path string, c *ServerConfig) error {
	data, err := yaml.Marshal(ConfigFile{Server: *c, Web: c.Web, Update: c.Update, Extra: c.ConfigExtra})
	if err != nil {
		return err
	}
	var full map[string]any
	if err = yaml.Unmarshal(data, &full); err != nil {
		return err
	}
	secrets := extractSecrets(full)
	if err := encryptDNSCredentialSecretMap(secrets, c.Security.EncryptionKey); err != nil {
		return err
	}
	if len(secrets) == 0 {
		return nil
	}
	old := map[string]any{}
	if b, e := os.ReadFile(path); e == nil {
		if yaml.Unmarshal(b, &old) != nil {
			old = map[string]any{}
		}
	} else if !os.IsNotExist(e) {
		return e
	}
	mergeConfigMaps(old, secrets)
	b, err := yaml.Marshal(old)
	if err != nil {
		return err
	}
	return atomicPrivateWrite(path, b)
}

func extractSecrets(node map[string]any) map[string]any {
	out := map[string]any{}
	secretKeys := map[string]bool{"token": true, "encryption_key": true, "encryption_key_version": true, "password": true, "database_token": true, "captcha_secret_key": true, "dns_credentials": true, "api_key": true, "encryption_password": true}
	var walk func(dst, src map[string]any, path string)
	walk = func(dst, src map[string]any, prefix string) {
		for k, v := range src {
			p := k
			if prefix != "" {
				p = prefix + "." + k
			}
			if p == "ssl.letsencrypt.dns_credentials" || p == "server.ssl.letsencrypt.dns_credentials" {
				credentials, ok := v.(map[string]any)
				if !ok {
					continue
				}
				secrets := make(map[string]any)
				for name, value := range credentials {
					if name != DNSUpdateTSIGFileKey {
						secrets[name] = value
					}
				}
				if len(secrets) > 0 {
					dst[k] = secrets
				}
				continue
			}
			if m, ok := v.(map[string]any); ok {
				child := map[string]any{}
				walk(child, m, p)
				if len(child) > 0 {
					dst[k] = child
				}
				continue
			}
			secret := secretKeys[k] || isCanonicalSecretPath(p, v) || strings.Contains(prefix, ".webhooks") || strings.Contains(prefix, "metrics.auth.tokens") || (k == "url" && urlHasCredentials(v))
			if secret {
				dst[k] = v
			}
		}
	}
	walk(out, node, "")
	return out
}

func isCanonicalSecretPath(path string, value any) bool {
	parts := strings.Split(path, ".")
	switch path {
	case "server.token", "security.encryption_key", "security.encryption_key_version", "notify.email.smtp_password", "cache.password", "db.password", "db.token", "page.contact.captcha_secret_key", "data.cve.api_key", "backup.encryption.password", "metrics.prometheus.token", "metrics.grafana.token", "metrics.loki.token.push", "metrics.loki.token.pull", "metrics.loki.username", "metrics.loki.password", "reverse_whois.api_key":
		return true
	}
	if (path == "db.url" || path == "cache.url") && urlHasCredentials(value) {
		return true
	}
	if path == "ssl.letsencrypt.dns_credentials" {
		return true
	}
	if len(parts) == 3 && parts[0] == "webhooks" && parts[2] == "secret" {
		return true
	}
	if len(parts) == 3 && parts[0] == "contact" && (strings.HasPrefix(parts[2], "webhooks_") || strings.HasSuffix(parts[2], "_secret")) {
		return true
	}
	return false
}

func urlHasCredentials(value any) bool {
	s, ok := value.(string)
	if !ok {
		return false
	}
	trimmed := strings.TrimSpace(s)
	lower := strings.ToLower(trimmed)
	if hasConnectionSecretKey(lower) {
		return true
	}
	if _, remainder, hasScheme := strings.Cut(trimmed, "://"); hasScheme {
		if at := strings.LastIndex(remainder, "@"); at >= 0 && strings.Contains(remainder[:at], ":") {
			return true
		}
	}
	u, err := url.Parse(s)
	if err != nil {
		return false
	}
	if u.User != nil {
		if _, hasPassword := u.User.Password(); hasPassword {
			return true
		}
	}
	query := u.Query()
	for key := range query {
		switch strings.ToLower(key) {
		case "password", "pwd", "token", "authtoken", "auth_token", "jwt":
			return true
		}
	}
	return false
}

func hasConnectionSecretKey(value string) bool {
	for _, key := range []string{"password", "pwd", "token", "authtoken", "auth_token", "jwt"} {
		needle := key + "="
		for offset := 0; ; {
			index := strings.Index(value[offset:], needle)
			if index < 0 {
				break
			}
			index += offset
			if index == 0 || strings.ContainsRune("?&; \t", rune(value[index-1])) {
				return true
			}
			offset = index + len(needle)
			if offset >= len(value) {
				break
			}
		}
	}
	return false
}

func ensureMap(v any) map[string]any {
	if m, ok := v.(map[string]any); ok {
		return m
	}
	return map[string]any{}
}

func atomicPrivateWrite(path string, data []byte) error {
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".config-*")
	if err != nil {
		return err
	}
	name := tmp.Name()
	defer func() { _ = os.Remove(name) }()
	if err = tmp.Chmod(0600); err == nil {
		_, err = tmp.Write(data)
	}
	if err == nil {
		err = tmp.Sync()
	}
	closeErr := tmp.Close()
	if err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	if err = os.Rename(name, path); err != nil {
		return err
	}
	if dir, e := os.Open(filepath.Dir(path)); e == nil {
		_ = dir.Sync()
		_ = dir.Close()
	}
	return nil
}

func migrateConfigLayout(configDir string) error {
	drop := configDropinDirectory(configDir)
	paths := []string{filepath.Join(configDir, "server.yml")}
	entries, err := os.ReadDir(drop)
	if err == nil {
		root, rootErr := filepath.EvalSymlinks(drop)
		if rootErr != nil {
			return fmt.Errorf("resolve config drop-in directory: %w", rootErr)
		}
		for _, entry := range entries {
			name := entry.Name()
			if strings.HasPrefix(name, ".") || (!strings.HasSuffix(name, ".yml") && !strings.HasSuffix(name, ".yaml")) || strings.HasSuffix(name, ".bak") || strings.HasSuffix(name, ".orig") || strings.HasSuffix(name, "~") {
				continue
			}
			path := filepath.Join(drop, name)
			info, statErr := os.Lstat(path)
			if statErr != nil || !info.Mode().IsRegular() {
				if statErr == nil && info.Mode()&os.ModeSymlink != 0 {
					real, resolveErr := filepath.EvalSymlinks(path)
					if resolveErr != nil || (real != root && !strings.HasPrefix(real, root+string(filepath.Separator))) {
						continue
					}
					info, statErr = os.Stat(path)
				}
				if statErr != nil || !info.Mode().IsRegular() {
					continue
				}
			}
			paths = append(paths, path)
		}
	} else if !os.IsNotExist(err) {
		return err
	}
	secrets := map[string]any{}
	providerConflict, canonicalProviderPresent := legacyDNSProviderState(paths)
	type pendingConfigRewrite struct {
		path      string
		original  []byte
		rewritten []byte
	}
	var pending []pendingConfigRewrite
	for index, path := range paths {
		original, readErr := os.ReadFile(path)
		if os.IsNotExist(readErr) {
			continue
		}
		if readErr != nil {
			return readErr
		}
		var doc map[string]any
		if yaml.Unmarshal(original, &doc) != nil || doc == nil {
			continue
		}
		if providerConflict {
			cfgMigrationFailed.Store(configDir, "config_conflict")
		}
		migrated, migrateErr := migrateLegacyEncryptedDNSCredentials(doc, configDir, secrets)
		if migrateErr != nil {
			if backupErr := atomicPrivateWrite(path+".bak", original); backupErr != nil {
				return fmt.Errorf("preserve encrypted DNS credential backup: %w", backupErr)
			}
			return migrateErr
		}
		changed := migrateLegacyKeysWithDNSProviderState(doc, providerConflict, canonicalProviderPresent)
		if migrated {
			changed = true
		}
		found := extractSecrets(doc)
		if len(found) > 0 {
			mergeConfigMaps(secrets, found)
			stripSecrets(doc)
			changed = true
		}
		if !changed {
			continue
		}
		rewritten, marshalErr := rewriteYAMLDocument(original, doc)
		if marshalErr != nil {
			return marshalErr
		}
		if index == 0 {
			rewritten = append([]byte(serverHeader), rewritten...)
		}
		pending = append(pending, pendingConfigRewrite{path: path, original: original, rewritten: rewritten})
	}
	if len(secrets) > 0 {
		secretPath := filepath.Join(configDir, "secrets.yml")
		if encodedKey, err := readEncryptionKey(secretPath); err == nil && encodedKey != "" {
			if err := encryptDNSCredentialSecretMap(secrets, encodedKey); err != nil {
				return err
			}
		} else if encodedKey := firstNonempty(nestedString(secrets, "security", "encryption_key"), nestedString(secrets, "server", "security", "encryption_key")); encodedKey != "" {
			if err := encryptDNSCredentialSecretMap(secrets, encodedKey); err != nil {
				return err
			}
		}
		if err := writeSecretMap(secretPath, secrets); err != nil {
			return err
		}
	}
	for _, rewrite := range pending {
		if err := atomicPrivateWrite(rewrite.path+".bak", rewrite.original); err != nil {
			return err
		}
		if err := atomicPrivateWrite(rewrite.path, rewrite.rewritten); err != nil {
			return err
		}
	}
	return nil
}

func rewriteYAMLDocument(original []byte, desired map[string]any) ([]byte, error) {
	var document yaml.Node
	if err := yaml.Unmarshal(original, &document); err != nil {
		return nil, err
	}
	if len(document.Content) == 0 || document.Content[0].Kind != yaml.MappingNode {
		return nil, fmt.Errorf("configuration root must be a mapping")
	}
	if err := reconcileYAMLMapping(document.Content[0], desired); err != nil {
		return nil, err
	}
	return yaml.Marshal(&document)
}

func reconcileYAMLMapping(node *yaml.Node, desired map[string]any) error {
	if node.Kind != yaml.MappingNode {
		return fmt.Errorf("configuration value is not a mapping")
	}
	seen := make(map[string]bool, len(desired))
	for i := 0; i+1 < len(node.Content); {
		key, value := node.Content[i], node.Content[i+1]
		wanted, exists := desired[key.Value]
		if !exists {
			node.Content = append(node.Content[:i], node.Content[i+2:]...)
			continue
		}
		seen[key.Value] = true
		if reflectYAMLNodeValue(value, wanted) {
			i += 2
			continue
		}
		if values, ok := wanted.(map[string]any); ok {
			if value.Kind == yaml.MappingNode {
				if err := reconcileYAMLMapping(value, values); err != nil {
					return err
				}
			} else {
				replacement, err := yamlValueNode(wanted)
				if err != nil {
					return err
				}
				copyNodeComments(replacement, value)
				node.Content[i+1] = replacement
			}
		} else {
			replacement, err := yamlValueNode(wanted)
			if err != nil {
				return err
			}
			copyNodeComments(replacement, value)
			node.Content[i+1] = replacement
		}
		i += 2
	}
	keys := make([]string, 0, len(desired))
	for key := range desired {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	for _, key := range keys {
		if seen[key] {
			continue
		}
		keyNode := &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: key}
		valueNode, err := yamlValueNode(desired[key])
		if err != nil {
			return err
		}
		node.Content = append(node.Content, keyNode, valueNode)
	}
	return nil
}

func reflectYAMLNodeValue(node *yaml.Node, desired any) bool {
	var actual any
	if err := node.Decode(&actual); err != nil {
		return false
	}
	return reflect.DeepEqual(actual, desired)
}

func yamlValueNode(value any) (*yaml.Node, error) {
	encoded, err := yaml.Marshal(value)
	if err != nil {
		return nil, err
	}
	var document yaml.Node
	if err := yaml.Unmarshal(encoded, &document); err != nil || len(document.Content) == 0 {
		return nil, fmt.Errorf("encode migrated configuration value")
	}
	return document.Content[0], nil
}

func copyNodeComments(destination, source *yaml.Node) {
	destination.HeadComment = source.HeadComment
	destination.LineComment = source.LineComment
	destination.FootComment = source.FootComment
}

func migrateLegacyEncryptedDNSCredentials(doc map[string]any, configDir string, accumulatedSecrets map[string]any) (bool, error) {
	paths := [][]string{{"server", "ssl", "dns01", "credentials_encrypted"}, {"server", "ssl", "letsencrypt", "credentials_encrypted"}}
	var encryptedValues []struct {
		path  []string
		value string
	}
	for _, path := range paths {
		value, ok := pathValue(doc, path).(string)
		if ok {
			encryptedValues = append(encryptedValues, struct {
				path  []string
				value string
			}{path, value})
		}
	}
	if len(encryptedValues) == 0 {
		return false, nil
	}
	encodedKey := nestedString(doc, "server", "security", "encryption_key")
	if encodedKey == "" {
		encodedKey = nestedString(doc, "security", "encryption_key")
	}
	if encodedKey == "" {
		encodedKey = nestedString(accumulatedSecrets, "security", "encryption_key")
	}
	if encodedKey == "" {
		encodedKey, _ = readEncryptionKey(filepath.Join(configDir, "secrets.yml"))
	}
	providerA := stringValue(pathValue(doc, []string{"server", "ssl", "dns01", "provider"}))
	providerB := stringValue(pathValue(doc, []string{"server", "ssl", "letsencrypt", "provider"}))
	canonicalProvider := pathValue(doc, []string{"server", "ssl", "letsencrypt", "dns_provider"})
	if canonicalProvider == nil {
		canonicalProvider = pathValue(doc, []string{"ssl", "letsencrypt", "dns_provider"})
	}
	if providerA != "" && providerB != "" && providerA != providerB && canonicalProvider == nil {
		return false, fmt.Errorf("config_conflict: legacy DNS provider aliases conflict")
	}
	provider := firstNonempty(stringValue(pathValue(doc, []string{"server", "ssl", "letsencrypt", "dns_provider"})), stringValue(pathValue(doc, []string{"server", "ssl", "letsencrypt", "provider"})), stringValue(pathValue(doc, []string{"server", "ssl", "dns01", "provider"})), stringValue(pathValue(doc, []string{"ssl", "letsencrypt", "dns_provider"})))
	if provider == "" {
		return false, fmt.Errorf("config_migration_failed: legacy DNS provider is unavailable")
	}
	key, err := decodeEncryptionKey(encodedKey)
	if err != nil {
		return false, fmt.Errorf("config_migration_failed: legacy DNS encryption key is unavailable")
	}
	credentialsPath := []string{"server", "ssl", "letsencrypt", "dns_credentials"}
	credentials := mapValue(pathValue(doc, credentialsPath))
	if credentials == nil {
		credentials = map[string]any{}
	}
	decoded := make([]map[string]string, 0, len(encryptedValues))
	for _, item := range encryptedValues {
		plaintext, decryptErr := security.DecryptAESGCM(key, item.value)
		if decryptErr != nil {
			return false, fmt.Errorf("config_migration_failed: legacy DNS credential decryption failed")
		}
		var values map[string]string
		if jsonErr := json.Unmarshal([]byte(plaintext), &values); jsonErr != nil || values == nil {
			return false, fmt.Errorf("config_migration_failed: legacy DNS credentials are not a JSON string map")
		}
		for name := range values {
			if !validDNSCredentialName(name) || name == DNSUpdateTSIGFileKey {
				return false, fmt.Errorf("config_migration_failed: invalid legacy DNS credential name")
			}
			if _, exists := credentials[name]; exists {
				return false, fmt.Errorf("config_migration_failed: legacy DNS credentials collide with the canonical map")
			}
		}
		decoded = append(decoded, values)
	}
	for _, values := range decoded {
		for name, value := range values {
			credentials[name] = value
		}
	}
	putPath(doc, credentialsPath, credentials)
	for _, item := range encryptedValues {
		takePath(doc, item.path)
	}
	return true, nil
}

func legacyDNSProviderConflict(doc map[string]any) bool {
	providerA := pathValue(doc, []string{"server", "ssl", "dns01", "provider"})
	providerB := pathValue(doc, []string{"server", "ssl", "letsencrypt", "provider"})
	canonical := pathValue(doc, []string{"server", "ssl", "letsencrypt", "dns_provider"})
	if emptyValue(canonical) {
		canonical = pathValue(doc, []string{"ssl", "letsencrypt", "dns_provider"})
	}
	return !emptyValue(providerA) && !emptyValue(providerB) && fmt.Sprint(providerA) != fmt.Sprint(providerB) && emptyValue(canonical)
}

func legacyDNSProviderState(paths []string) (bool, bool) {
	docs := make([]map[string]any, 0, len(paths))
	for _, path := range paths {
		data, err := os.ReadFile(path)
		if err != nil {
			continue
		}
		var doc map[string]any
		if yaml.Unmarshal(data, &doc) == nil && doc != nil {
			docs = append(docs, doc)
		}
	}
	return legacyDNSProviderStateFromDocs(docs)
}

func legacyDNSProviderStateForDirectory(configDir string) (bool, bool) {
	paths := []string{filepath.Join(configDir, "server.yml")}
	drop := configDropinDirectory(configDir)
	entries, err := os.ReadDir(drop)
	if err == nil {
		root, rootErr := filepath.EvalSymlinks(drop)
		if rootErr != nil {
			return legacyDNSProviderState(paths)
		}
		for _, entry := range entries {
			name := entry.Name()
			if strings.HasPrefix(name, ".") || strings.HasSuffix(name, ".bak") || strings.HasSuffix(name, ".orig") || strings.HasSuffix(name, "~") || (!strings.HasSuffix(name, ".yml") && !strings.HasSuffix(name, ".yaml")) {
				continue
			}
			path := filepath.Join(drop, name)
			info, statErr := os.Lstat(path)
			if statErr != nil {
				continue
			}
			if info.Mode()&os.ModeSymlink != 0 {
				real, resolveErr := filepath.EvalSymlinks(path)
				if resolveErr != nil || (real != root && !strings.HasPrefix(real, root+string(filepath.Separator))) {
					continue
				}
				info, statErr = os.Stat(path)
			}
			if statErr == nil && info.Mode().IsRegular() {
				paths = append(paths, path)
			}
		}
	}
	return legacyDNSProviderState(paths)
}

func legacyDNSProviderStateFromDocs(docs []map[string]any) (bool, bool) {
	canonicalPresent := false
	values := make(map[string]bool)
	for _, doc := range docs {
		if !emptyValue(pathValue(doc, []string{"server", "ssl", "letsencrypt", "dns_provider"})) || !emptyValue(pathValue(doc, []string{"ssl", "letsencrypt", "dns_provider"})) {
			canonicalPresent = true
		}
		for _, path := range [][]string{{"server", "ssl", "dns01", "provider"}, {"server", "ssl", "letsencrypt", "provider"}} {
			if value := pathValue(doc, path); !emptyValue(value) {
				values[fmt.Sprint(value)] = true
			}
		}
	}
	return len(values) > 1 && !canonicalPresent, canonicalPresent
}

func validDNSCredentialName(name string) bool {
	if name == "" || name[0] < 'A' || name[0] > 'Z' {
		return false
	}
	for _, char := range name {
		if (char < 'A' || char > 'Z') && (char < '0' || char > '9') && char != '_' {
			return false
		}
	}
	return true
}

func nestedString(root map[string]any, path ...string) string {
	var current any = root
	for _, key := range path {
		mapping, ok := current.(map[string]any)
		if !ok {
			return ""
		}
		current = mapping[key]
	}
	value, _ := current.(string)
	return value
}

func firstNonempty(values ...string) string {
	for _, value := range values {
		if value != "" {
			return value
		}
	}
	return ""
}

func stringValue(value any) string {
	text, _ := value.(string)
	return text
}

func legacyAppSecrets(data []byte) map[string]string {
	var root map[string]any
	if yaml.Unmarshal(data, &root) != nil {
		return nil
	}
	security := mapValue(pathValue(root, []string{"security"}))
	legacySecurity := mapValue(pathValue(root, []string{"server", "security"}))
	if len(security) == 0 && len(legacySecurity) == 0 {
		return nil
	}
	result := make(map[string]string)
	for _, key := range []string{"installation_secret", "installation_secret_previous", "installation_secret_previous_expires", "encryption_key_previous", "encryption_key_previous_expires"} {
		value, ok := legacySecretString(security[key])
		if !ok || value == "" {
			value, ok = legacySecretString(legacySecurity[key])
		}
		if !ok || value == "" {
			continue
		}
		name := key
		if strings.HasSuffix(name, "_previous_expires") {
			name = strings.TrimSuffix(name, "_expires") + "_until"
		}
		result[name] = value
	}
	return result
}

func legacySecretString(value any) (string, bool) {
	if text, ok := value.(string); ok {
		return text, true
	}
	if timestamp, ok := value.(time.Time); ok {
		return timestamp.UTC().Format(time.RFC3339), true
	}
	return "", false
}

func RemoveLegacyAppSecrets(configDir string) error {
	paths := []string{filepath.Join(configDir, "server.yml")}
	drop := configDropinDirectory(configDir)
	entries, err := os.ReadDir(drop)
	if err != nil && !os.IsNotExist(err) {
		return err
	}
	for _, entry := range entries {
		if entry.Type().IsRegular() && (strings.HasSuffix(entry.Name(), ".yml") || strings.HasSuffix(entry.Name(), ".yaml")) {
			paths = append(paths, filepath.Join(drop, entry.Name()))
		}
	}
	for _, path := range paths {
		original, err := os.ReadFile(path)
		if os.IsNotExist(err) {
			continue
		}
		if err != nil {
			return err
		}
		var doc map[string]any
		if yaml.Unmarshal(original, &doc) != nil || doc == nil {
			continue
		}
		changed := false
		for _, key := range []string{"installation_secret", "installation_secret_previous", "installation_secret_previous_expires", "encryption_key_previous", "encryption_key_previous_expires"} {
			for _, path := range [][]string{{"server", "security", key}, {"security", key}} {
				if _, ok := takePath(doc, path); ok {
					changed = true
				}
			}
		}
		if !changed {
			continue
		}
		if err := atomicPrivateWrite(path+".bak", original); err != nil {
			return err
		}
		rewritten, err := rewriteYAMLDocument(original, doc)
		if err != nil {
			return err
		}
		if err := atomicPrivateWrite(path, rewritten); err != nil {
			return err
		}
	}
	return nil
}

func stripSecrets(node map[string]any) {
	keys := map[string]bool{"token": true, "encryption_key": true, "encryption_key_version": true, "password": true, "database_token": true, "captcha_secret_key": true, "dns_credentials": true, "api_key": true, "encryption_password": true}
	var walk func(map[string]any, string)
	walk = func(m map[string]any, prefix string) {
		for k, v := range m {
			if (prefix == "server.ssl.letsencrypt" || prefix == "ssl.letsencrypt") && k == "dns_credentials" {
				if credentials, ok := v.(map[string]any); ok {
					for name := range credentials {
						if name != DNSUpdateTSIGFileKey {
							delete(credentials, name)
						}
					}
					if len(credentials) == 0 {
						delete(m, k)
					}
				}
				continue
			}
			if child, ok := v.(map[string]any); ok {
				childPrefix := k
				if prefix != "" {
					childPrefix = prefix + "." + k
				}
				walk(child, childPrefix)
				if len(child) == 0 {
					delete(m, k)
				}
				continue
			}
			path := k
			if prefix != "" {
				path = prefix + "." + k
			}
			if keys[k] || isCanonicalSecretPath(path, v) || strings.Contains(prefix, ".webhooks") || strings.Contains(prefix, "metrics.auth.tokens") || (k == "url" && urlHasCredentials(v)) {
				delete(m, k)
			}
		}
	}
	walk(node, "")
}

func writeSecretMap(path string, secrets map[string]any) error {
	old := map[string]any{}
	if b, e := os.ReadFile(path); e == nil {
		if yaml.Unmarshal(b, &old) != nil {
			return fmt.Errorf("parse secrets file")
		}
	} else if !os.IsNotExist(e) {
		return e
	}
	mergeConfigMaps(old, secrets)
	b, e := yaml.Marshal(old)
	if e != nil {
		return e
	}
	return atomicPrivateWrite(path, b)
}

func migrateLegacyKeys(doc map[string]any) bool {
	conflict, canonical := legacyDNSProviderStateFromDocs([]map[string]any{doc})
	return migrateLegacyKeysWithDNSProviderState(doc, conflict, canonical)
}

func migrateLegacyKeysWithDNSProviderState(doc map[string]any, globalConflict, canonicalProviderPresent bool) bool {
	changed := false
	if !canonicalProviderPresent && (!emptyValue(pathValue(doc, []string{"server", "ssl", "letsencrypt", "dns_provider"})) || !emptyValue(pathValue(doc, []string{"ssl", "letsencrypt", "dns_provider"}))) {
		canonicalProviderPresent = true
	}
	preserveProviderAliases := !canonicalProviderPresent && (globalConflict || legacyDNSProviderConflict(doc))
	type providerAlias struct {
		path  []string
		value any
	}
	var preservedProviders []providerAlias
	if preserveProviderAliases {
		for _, path := range [][]string{{"server", "ssl", "dns01", "provider"}, {"server", "ssl", "letsencrypt", "provider"}} {
			if value, ok := takePath(doc, path); ok {
				preservedProviders = append(preservedProviders, providerAlias{path: path, value: value})
			}
		}
	}
	server := ensureMap(doc["server"])
	doc["server"] = server
	web := ensureMap(doc["web"])
	move := func(from, to []string) {
		v, ok := takePath(doc, from)
		if !ok {
			return
		}
		if !pathExists(doc, to) || emptyValue(pathValue(doc, to)) {
			putPath(doc, to, v)
		}
		changed = true
	}
	remove := func(path []string) {
		if _, ok := takePath(doc, path); ok {
			changed = true
		}
	}
	for _, prefix := range [][]string{{"ssl", "letsencrypt"}, {"server", "ssl", "letsencrypt"}} {
		letsencrypt := mapValue(pathValue(doc, prefix))
		if letsencrypt == nil {
			continue
		}
		credentials := ensureMap(letsencrypt["dns_credentials"])
		for key, value := range letsencrypt {
			if !strings.HasPrefix(key, "dns_credentials_") {
				continue
			}
			name := strings.TrimPrefix(key, "dns_credentials_")
			if _, exists := credentials[name]; exists {
				if _, loaded := legacyDropinWarnings.LoadOrStore("dns-credential:"+name, struct{}{}); !loaded {
					log.Printf("WARN: canonical ssl.letsencrypt.dns_credentials.%s overrides legacy flat key; the flat key was removed", name)
				}
			} else {
				credentials[name] = value
			}
			delete(letsencrypt, key)
			changed = true
		}
		if len(credentials) > 0 {
			letsencrypt["dns_credentials"] = credentials
		}
	}
	// Rename legacy logging fields and preserve per-kind options.
	if logging, ok := server["logging"].(map[string]any); ok {
		for k, v := range logging {
			switch k {
			case "access_format":
				moveValue(doc, []string{"server", "logging", k}, []string{"server", "logs", "access", "format"}, v, &changed)
			case "level":
				moveValue(doc, []string{"server", "logging", k}, []string{"server", "logs", "level"}, v, &changed)
			default:
				if section, ok := v.(map[string]any); ok {
					for sk, sv := range section {
						moveValue(doc, []string{"server", "logging", k, sk}, []string{"server", "logs", k, sk}, sv, &changed)
					}
				}
			}
		}
		delete(server, "logging")
	}
	if schedule, ok := server["schedule"].(map[string]any); ok {
		known := make(map[string]bool)
		for id := range Default().Scheduler.Tasks {
			known[id] = true
		}
		known["whois_records_refresh"] = true
		known["rdap_bootstrap_update"] = true
		for k, v := range schedule {
			if !known[k] {
				if _, loaded := legacyDropinWarnings.LoadOrStore("schedule:"+k, struct{}{}); !loaded {
					log.Printf("WARN: unknown legacy schedule ID %q was removed; its value remains in the configuration backup", k)
				}
				delete(schedule, k)
				changed = true
			} else if _, ok := v.(map[string]any); ok {
				moveValue(doc, []string{"server", "schedule", k}, []string{"server", "scheduler", k}, v, &changed)
			} else if _, ok := v.(string); ok {
				moveValue(doc, []string{"server", "schedule", k}, []string{"server", "scheduler", k, "schedule"}, v, &changed)
			} else {
				if _, loaded := legacyDropinWarnings.LoadOrStore("schedule-value:"+k, struct{}{}); !loaded {
					log.Printf("WARN: malformed legacy schedule for %q was removed; its value remains in the configuration backup", k)
				}
				delete(schedule, k)
				changed = true
			}
		}
		delete(server, "schedule")
	}
	// Split the former server.web namespace into top-level web and privacy config.
	if legacy, ok := server["web"].(map[string]any); ok {
		if cc, ok := legacy["cookie_consent"].(map[string]any); ok {
			moveValue(doc, []string{"server", "web", "cookie_consent", "message"}, []string{"server", "privacy", "consent", "message"}, cc["message"], &changed)
			moveValue(doc, []string{"server", "web", "cookie_consent", "policy_url"}, []string{"server", "privacy", "consent", "policy_url"}, cc["policy_url"], &changed)
			if _, ok := cc["enabled"]; ok {
				changed = true
			}
			delete(legacy, "cookie_consent")
		}
		mergeConfigMaps(legacy, web)
		normalizeLegacyTail(legacy, []string{"web"})
		doc["web"] = legacy
		delete(server, "web")
		changed = true
	}
	if old, ok := server["security_headers"].(map[string]any); ok {
		if v, ok := old["hsts"]; ok {
			moveValue(doc, []string{"server", "security_headers", "hsts"}, []string{"web", "hsts", "enabled"}, v, &changed)
		}
		if v, ok := old["hsts_max_age"]; ok {
			moveValue(doc, []string{"server", "security_headers", "hsts_max_age"}, []string{"web", "hsts", "max_age_seconds"}, v, &changed)
		}
		if len(old) > 0 {
			changed = true
		}
		delete(server, "security_headers")
	}
	if sec, ok := server["security"].(map[string]any); ok {
		for _, rule := range []struct{ old, new []string }{{[]string{"server", "security", "hsts"}, []string{"web", "hsts"}}, {[]string{"server", "security", "csrf"}, []string{"web", "csrf"}}} {
			if v, ok := takePath(doc, rule.old); ok {
				if !pathExists(doc, rule.new) {
					putPath(doc, rule.new, v)
				}
				changed = true
			}
		}
		if nel, ok := takePath(doc, []string{"server", "security", "nel"}); ok {
			if values, ok := nel.(map[string]any); ok {
				headers := ensurePath(doc, []string{"web", "headers"})
				for key, value := range values {
					destination := "nel_" + key
					if _, exists := headers[destination]; !exists {
						headers[destination] = value
					}
				}
			}
			changed = true
		}
		if clear, ok := takePath(doc, []string{"server", "security", "headers", "clear_site_data"}); ok {
			if values, ok := clear.(map[string]any); ok {
				headers := ensurePath(doc, []string{"web", "headers"})
				for key, value := range values {
					destination := "clear_site_data_" + key
					if _, exists := headers[destination]; !exists {
						headers[destination] = value
					}
				}
			}
			changed = true
		}
		if h, ok := sec["headers"].(map[string]any); ok && len(h) > 0 {
			delete(h, "clear_site_data")
			if len(h) > 0 {
				changed = true
				delete(sec, "headers")
			}
		}
	}
	// Legacy top-level database section, including primary's flattened keys.
	if db, ok := doc["database"].(map[string]any); ok {
		if typ, ok := db["type"]; ok {
			if _, exists := db["driver"]; !exists {
				db["driver"] = typ
			}
			delete(db, "type")
		}
		if primary, ok := db["primary"].(map[string]any); ok {
			delete(db, "primary")
			mergeConfigMaps(db, primary)
		}
		target := ensureMap(server["database"])
		mergeConfigMaps(db, target)
		server["database"] = db
		delete(doc, "database")
		changed = true
	}
	move([]string{"server", "title"}, []string{"branding", "title"})
	move([]string{"server", "description"}, []string{"branding", "description"})
	for _, pair := range [][2]string{{"default_title", "title"}, {"default_description", "description"}} {
		v := pathValue(doc, []string{"server", "seo", pair[0]})
		if v != nil && (!pathExists(doc, []string{"branding", pair[1]}) || emptyValue(pathValue(doc, []string{"branding", pair[1]}))) {
			putPath(doc, []string{"branding", pair[1]}, v)
		}
		remove([]string{"server", "seo", pair[0]})
	}
	if v := pathValue(doc, []string{"server", "seo", "opengraph", "image"}); v != nil {
		if !pathExists(doc, []string{"server", "seo", "og_image"}) {
			putPath(doc, []string{"server", "seo", "og_image"}, v)
		}
		remove([]string{"server", "seo", "opengraph", "image"})
	}
	remove([]string{"server", "seo", "opengraph", "description"})
	if v := pathValue(doc, []string{"server", "seo", "twitter", "site"}); v != nil {
		if !pathExists(doc, []string{"server", "seo", "twitter_handle"}) {
			putPath(doc, []string{"server", "seo", "twitter_handle"}, v)
		}
		remove([]string{"server", "seo", "twitter", "site"})
	}
	for _, p := range [][]string{{"server", "seo", "enabled"}, {"server", "seo", "sitemap", "enabled"}, {"server", "seo", "feed", "enabled"}} {
		remove(p)
	}
	move([]string{"server", "branding", "logo_url"}, []string{"branding", "logo"})
	move([]string{"server", "branding", "favicon_url"}, []string{"branding", "favicon"})
	move([]string{"server", "branding", "primary_color"}, []string{"web", "ui", "accent"})
	if v, ok := takePath(doc, []string{"server", "branding", "footer_text"}); ok {
		body := map[string]any{"format": "html", "body": "<p>" + html.EscapeString(fmt.Sprint(v)) + "</p>"}
		if !pathExists(doc, []string{"branding", "content", "footer"}) {
			putPath(doc, []string{"branding", "content", "footer"}, body)
		}
		changed = true
	}
	for _, p := range [][]string{{"server", "branding", "theme_color"}, {"server", "branding", "source_code_url"}, {"server", "admin", "path"}, {"server", "admin", "password"}, {"server", "admin", "token"}, {"server", "admin", "username"}, {"server", "admin", "two_factor"}, {"server", "seo", "sitemap", "enabled"}, {"server", "seo", "feed", "enabled"}} {
		remove(p)
	}
	move([]string{"web", "favicon_url"}, []string{"branding", "favicon"})
	move([]string{"web", "ui", "favicon"}, []string{"branding", "favicon"})
	move([]string{"web", "ui", "logo"}, []string{"branding", "logo"})
	if v, ok := takePath(doc, []string{"web", "footer", "custom_html"}); ok {
		if !pathExists(doc, []string{"branding", "content", "footer"}) {
			putPath(doc, []string{"branding", "content", "footer"}, map[string]any{"format": "html", "body": v})
		}
		changed = true
	}
	for _, page := range []string{"about", "privacy", "terms"} {
		p := []string{"server", "pages", page, "content"}
		if v, ok := takePath(doc, p); ok {
			if !pathExists(doc, []string{"branding", "content", page}) {
				putPath(doc, []string{"branding", "content", page}, map[string]any{"format": "md", "body": v})
			}
			changed = true
		}
	}
	move([]string{"server", "admin", "email"}, []string{"contact", "admin", "email"})
	// The split-port listener is represented textually by the current spec; if
	// the legacy values are numeric, preserve the requested pair for migration.
	if https, ok := takePath(doc, []string{"server", "https_port"}); ok {
		port := pathValue(doc, []string{"server", "port"})
		if n, ok := number(port); ok && n > 0 {
			if h, ok := number(https); ok && h > 0 {
				putPath(doc, []string{"server", "port"}, fmt.Sprintf("%d,%d", n, h))
			}
		}
		changed = true
	}
	providerConflict := preserveProviderAliases
	if dns, ok := takePath(doc, []string{"server", "ssl", "dns01"}); ok {
		target := ensurePath(doc, []string{"server", "ssl", "letsencrypt"})
		if m, ok := dns.(map[string]any); ok {
			for k, v := range m {
				switch k {
				case "provider":
					if providerConflict {
						ensurePath(doc, []string{"server", "ssl", "dns01"})["provider"] = v
					} else if canonicalProviderPresent {
						continue
					} else if _, exists := target["dns_provider"]; !exists {
						target["dns_provider"] = v
					}
				case "credentials":
					if _, exists := target["dns_credentials"]; !exists {
						target["dns_credentials"] = v
					}
				}
			}
		}
		if providerConflict {
			changed = true
		}
		changed = true
	}
	for old, new := range map[string]string{"provider": "dns_provider"} {
		if old == "provider" && providerConflict {
			continue
		}
		p := []string{"server", "ssl", "letsencrypt", old}
		if v, ok := takePath(doc, p); ok {
			q := []string{"server", "ssl", "letsencrypt", new}
			if canonicalProviderPresent {
				changed = true
			} else if !pathExists(doc, q) {
				putPath(doc, q, v)
			}
			changed = true
		}
	}
	for _, key := range []string{"validated_at", "domain", "domains"} {
		remove([]string{"server", "ssl", "letsencrypt", key})
	}
	for _, p := range [][]string{{"web", "llms", "enabled"}, {"server", "privacy", "content"}, {"server", "mcp"}, {"server", "security", "webhook_secret"}, {"server", "rate_limit", "enabled"}, {"server", "rate_limit", "requests"}, {"server", "rate_limit", "window"}, {"server", "scheduler", "enabled"}, {"server", "maintenance_mode"}, {"server", "i18n", "auto_detect"}, {"server", "i18n", "rtl_languages"}, {"server", "i18n", "show_selector"}, {"server", "i18n", "translations_dir"}, {"server", "geoip", "dir"}, {"server", "geoip", "databases"}, {"server", "geoip", "country_mode"}, {"server", "database", "sqlite"}, {"server", "metrics", "endpoint"}, {"server", "notifications", "email_enabled"}, {"server", "notifications", "webhook_enabled"}, {"server", "secret_key"}, {"web", "permissions_policy"}, {"web", "honor_dnt"}, {"web", "robots", "ai_bots"}} {
		remove(p)
	}
	// Legacy app_secrets values stay in their source until database startup
	// imports them transactionally and confirms the primary is writable.
	for _, prefix := range [][]string{{"server", "email", "smtp"}, {"server", "notifications", "email", "smtp"}} {
		for _, field := range []struct{ old, new string }{{"host", "smtp_host"}, {"port", "smtp_port"}, {"username", "smtp_username"}, {"tls", "smtp_tls"}, {"password", "smtp_password"}} {
			from := append(append([]string{}, prefix...), field.old)
			to := []string{"notify", "email", field.new}
			move(from, to)
		}
	}
	for _, prefix := range [][]string{{"server", "email"}, {"server", "notifications", "email"}} {
		move(append(append([]string{}, prefix...), "from_name"), []string{"notify", "email", "from_name"})
		move(append(append([]string{}, prefix...), "from_email"), []string{"notify", "email", "from_email"})
	}
	for _, prefix := range [][]string{{"server", "logs", "loki"}, {"server", "logging", "loki"}, {"logs", "loki"}} {
		for _, field := range []struct{ old, new string }{{"push_url", "url"}, {"tenant_id", "tenant"}} {
			move(append(append([]string{}, prefix...), field.old), []string{"metrics", "loki", field.new})
		}
		move(append(append([]string{}, prefix...), "auth_bearer_token"), []string{"metrics", "loki", "token", "push"})
	}
	if oldToken, ok := takePath(doc, []string{"metrics", "loki", "token"}); ok {
		if token, scalar := oldToken.(string); scalar {
			if !pathExists(doc, []string{"metrics", "loki", "token", "push"}) {
				putPath(doc, []string{"metrics", "loki", "token", "push"}, token)
			}
			changed = true
		} else {
			putPath(doc, []string{"metrics", "loki", "token"}, oldToken)
		}
	}
	if tokens, ok := pathValue(doc, []string{"metrics", "auth", "tokens"}).(map[string]any); ok {
		for service, token := range tokens {
			if service == "loki" {
				moveValue(doc, []string{"metrics", "auth", "tokens", service}, []string{"metrics", "loki", "token", "pull"}, token, &changed)
			} else {
				moveValue(doc, []string{"metrics", "auth", "tokens", service}, []string{"metrics", service, "token"}, token, &changed)
			}
		}
	}
	if legacy, ok := takePath(doc, []string{"scheduler", "log_rotation", "compress"}); ok {
		if !pathExists(doc, []string{"log", "compress"}) && !pathExists(doc, []string{"log", "audit", "compress"}) {
			putPath(doc, []string{"log", "compress"}, legacy)
		}
		changed = true
	}
	if tasks, ok := pathValue(doc, []string{"server", "scheduler", "tasks"}).(map[string]any); ok {
		for name, value := range tasks {
			if task, ok := value.(map[string]any); ok {
				for key := range task {
					if key != "enabled" && key != "schedule" && key != "retry_on_fail" && key != "retry_delay" && key != "timeout" {
						delete(task, key)
						changed = true
					}
				}
				tasks[name] = task
			} else {
				delete(tasks, name)
				changed = true
			}
		}
	}
	if normalizeLegacyServerLayout(doc) {
		changed = true
	}
	for _, alias := range preservedProviders {
		putPath(doc, alias.path, alias.value)
		changed = true
	}
	for _, legacy := range [][]string{
		{"log", "include_debug"}, {"privacy", "content"}, {"mcp"},
		{"limit", "enabled"}, {"limit", "requests"}, {"limit", "window"}, {"limit", "auth"},
		{"rate_limit", "auth"}, {"limits", "auth"}, {"scheduler", "enabled"}, {"maintenance_mode"},
		{"i18n", "auto_detect"}, {"i18n", "rtl_languages"}, {"i18n", "show_selector"}, {"i18n", "translations_dir"},
		{"geoip", "enabled"}, {"geoip", "dir"}, {"geoip", "databases"}, {"geoip", "country_mode"},
		{"db", "sqlite"}, {"db", "cache", "enabled"}, {"db", "cache", "offline_mode"},
		{"metrics", "endpoint"}, {"notify", "email_enabled"}, {"notify", "webhook_enabled"},
	} {
		if _, ok := takePath(doc, legacy); ok {
			changed = true
		}
	}
	return changed
}

func normalizeLegacyServerLayout(doc map[string]any) bool {
	server := ensureMap(doc["server"])
	identity := map[string]bool{"port": true, "address": true, "mode": true, "fqdn": true, "api_version": true, "pid": true, "daemonize": true, "baseurl": true, "token": true, "user": true, "group": true}
	sections := map[string]string{"database": "db", "logs": "log", "logging": "log", "rate_limit": "limit", "limits": "limit", "notifications": "notify", "pages": "page", "tokens": "token", "trusted_proxies": "proxy", "users": "user", "orgs": "org"}
	changed := false
	if web, ok := doc["web"].(map[string]any); ok {
		if legacy, ok := web["cors"].(map[string]any); ok {
			web["cors"] = legacyCORSOriginList(legacy)
			changed = true
		}
	}
	keys := make([]string, 0, len(server))
	for key := range server {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	for _, key := range keys {
		value := server[key]
		if _, known := configFieldType("server", key); !known {
			if _, legacySection := sections[key]; !legacySection && key != "https_port" && key != "cors" && key != "csrf" {
				if _, loaded := legacyDropinWarnings.LoadOrStore("unknown-server-key:"+key, struct{}{}); !loaded {
					log.Printf("WARN: ignoring unknown legacy server key %q", key)
				}
				continue
			}
		}
		if key == "config_dir" {
			if config := ensureMap(doc["config"]); config["dir"] == nil {
				config["dir"] = value
				doc["config"] = config
			}
			delete(server, key)
			changed = true
			continue
		}
		if key == "pidfile" {
			if _, exists := server["pid"]; !exists {
				server["pid"] = value
			}
			delete(server, key)
			changed = true
			continue
		}
		if identity[key] {
			continue
		}
		destination := key
		if mapped, ok := sections[key]; ok {
			destination = mapped
		}
		normalizeLegacyTail(value, []string{destination})
		if key == "csrf" || key == "cors" {
			web := ensureMap(doc["web"])
			if _, exists := web[key]; !exists {
				if key == "cors" {
					web[key] = legacyCORSOriginList(value)
				} else {
					web[key] = value
				}
			}
			doc["web"] = web
			delete(server, key)
			changed = true
			continue
		}
		if _, exists := doc[destination]; !exists {
			doc[destination] = value
		} else if target, ok := doc[destination].(map[string]any); ok {
			if source, ok := value.(map[string]any); ok {
				mergeMissingConfigValues(target, source)
			}
		}
		delete(server, key)
		changed = true
	}
	if logGroup, ok := doc["log"].(map[string]any); ok {
		for kind, value := range logGroup {
			entry, ok := value.(map[string]any)
			if !ok {
				continue
			}
			if format, exists := entry["format"]; exists {
				if _, canonicalExists := entry["type"]; !canonicalExists {
					entry["type"] = format
				}
				delete(entry, "format")
				changed = true
			}
			if filename, exists := entry["filename"]; exists {
				if _, canonicalExists := entry["file"]; !canonicalExists {
					entry["file"] = filename
				}
				delete(entry, "filename")
				changed = true
			}
			logGroup[kind] = entry
		}
		if access, ok := logGroup["access"].(map[string]any); ok {
			if accessFormat, exists := access["access_format"]; exists {
				if _, canonicalExists := access["type"]; !canonicalExists {
					access["type"] = accessFormat
				}
				delete(access, "access_format")
				changed = true
			}
		}
	}
	if db, ok := doc["db"].(map[string]any); ok {
		normalizeLegacyDatabaseMap(db)
	}
	if len(server) == 0 {
		delete(doc, "server")
	}
	return changed
}

func legacyCORSOriginList(value any) string {
	legacy, ok := value.(map[string]any)
	if !ok {
		if policy, ok := value.(string); ok {
			return policy
		}
		return "*"
	}
	value = legacy["allowed_origins"]
	var origins []string
	switch list := value.(type) {
	case []any:
		for _, item := range list {
			if origin, ok := item.(string); ok && strings.TrimSpace(origin) != "" {
				origins = append(origins, strings.TrimSpace(origin))
			}
		}
	case []string:
		for _, origin := range list {
			if origin = strings.TrimSpace(origin); origin != "" {
				origins = append(origins, origin)
			}
		}
	case string:
		if strings.TrimSpace(list) != "" {
			origins = append(origins, strings.TrimSpace(list))
		}
	}
	if len(origins) == 0 {
		return "*"
	}
	return strings.Join(origins, ",")
}

func normalizeLegacyTail(value any, path []string) {
	mapping := mapValue(value)
	if mapping == nil {
		return
	}
	if len(path) == 3 {
		for key, child := range mapping {
			childMap := mapValue(child)
			if childMap == nil {
				continue
			}
			if path[0] == "branding" && path[1] == "content" && key == "body" {
				continue
			}
			flattenLegacyTail(mapping, key, childMap)
		}
		return
	}
	for key, child := range mapping {
		normalizeLegacyTail(child, append(append([]string{}, path...), key))
	}
}

func flattenLegacyTail(parent map[string]any, prefix string, nested map[string]any) {
	flattened := make(map[string]any)
	var walk func(string, map[string]any)
	walk = func(current string, values map[string]any) {
		for key, value := range values {
			if child := mapValue(value); child != nil {
				walk(current+"_"+key, child)
			} else {
				flattened[current+"_"+key] = value
			}
		}
	}
	walk(prefix, nested)
	delete(parent, prefix)
	for key, value := range flattened {
		if _, exists := parent[key]; !exists {
			parent[key] = value
		}
	}
}

func normalizeLegacyDatabaseMap(db map[string]any) {
	if value, exists := db["type"]; exists {
		if _, canonicalExists := db["driver"]; !canonicalExists {
			db["driver"] = value
		}
		delete(db, "type")
	}
	if primary, ok := db["primary"].(map[string]any); ok {
		delete(db, "primary")
		mergeMissingConfigValues(db, primary)
	}
}

func moveValue(doc map[string]any, from, to []string, value any, changed *bool) {
	if value == nil {
		return
	}
	if !pathExists(doc, to) {
		putPath(doc, to, value)
	}
	takePath(doc, from)
	*changed = true
}
func pathValue(root map[string]any, path []string) any {
	var cur any = root
	for _, key := range path {
		m, ok := cur.(map[string]any)
		if !ok {
			return nil
		}
		cur = m[key]
	}
	return cur
}
func pathExists(root map[string]any, path []string) bool {
	if len(path) == 0 {
		return false
	}
	m := root
	for _, key := range path[:len(path)-1] {
		n, ok := m[key].(map[string]any)
		if !ok {
			return false
		}
		m = n
	}
	_, ok := m[path[len(path)-1]]
	return ok
}
func putPath(root map[string]any, path []string, value any) {
	if len(path) == 0 {
		return
	}
	m := root
	for _, key := range path[:len(path)-1] {
		n, ok := m[key].(map[string]any)
		if !ok {
			n = map[string]any{}
			m[key] = n
		}
		m = n
	}
	m[path[len(path)-1]] = value
}
func takePath(root map[string]any, path []string) (any, bool) {
	if len(path) == 0 {
		return nil, false
	}
	m := root
	for _, key := range path[:len(path)-1] {
		n, ok := m[key].(map[string]any)
		if !ok {
			return nil, false
		}
		m = n
	}
	v, ok := m[path[len(path)-1]]
	if ok {
		delete(m, path[len(path)-1])
	}
	return v, ok
}
func ensurePath(root map[string]any, path []string) map[string]any {
	if len(path) == 0 {
		return root
	}
	v, ok := pathValue(root, path).(map[string]any)
	if ok {
		return v
	}
	v = map[string]any{}
	putPath(root, path, v)
	return v
}
func emptyValue(v any) bool { return v == nil || v == "" }
func number(v any) (int, bool) {
	switch n := v.(type) {
	case int:
		return n, true
	case int64:
		return int(n), true
	case uint64:
		return int(n), true
	case float64:
		return int(n), n == float64(int(n))
	}
	return 0, false
}
