package config

import (
	"fmt"
	"html"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"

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
	if !info.Mode().IsRegular() {
		return fmt.Errorf("must be a regular file")
	}
	if info.Mode().Perm() == 0600 {
		return nil
	}
	if err := os.Chmod(path, 0600); err == nil {
		return nil
	} else if info.Mode().Perm()&0022 != 0 {
		return fmt.Errorf("group or world writable file cannot be secured")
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
	for _, suffix := range []string{"server.token", "server.security.encryption_key", "server.security.encryption_key_version", "server.notifications.email.smtp.password", "server.cache.password", "server.database.token", "server.pages.contact.captcha_secret_key", "server.ssl.letsencrypt.dns_credentials", "data.cve.api_key", "server.backup.encryption_password"} {
		if path == suffix {
			return true
		}
	}
	return strings.Contains(path, ".webhooks.") || strings.Contains(path, ".metrics.auth.tokens.") || strings.Contains(path, ".logs.remote.loki.auth.")
}

func isDNSCredentialPath(path string) bool {
	prefix := "server.ssl.letsencrypt.dns_credentials."
	return strings.HasPrefix(path, prefix) && strings.TrimPrefix(path, prefix) != DNSUpdateTSIGFileKey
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
	b, err := yaml.Marshal(ConfigFile{Server: *c, Web: c.Web, CLI: c.CLI, Output: output})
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
	data, err := yaml.Marshal(ConfigFile{Server: *c, Web: c.Web})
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
			if p == "server.ssl.letsencrypt.dns_credentials" {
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
			remoteLokiAuth := strings.Contains(prefix, ".logs.remote.loki.auth") && (k == "bearer_token" || k == "username" || k == "password")
			secret := secretKeys[k] || remoteLokiAuth || strings.Contains(prefix, ".webhooks") || strings.Contains(prefix, ".metrics.auth.tokens") || (k == "url" && urlHasCredentials(v))
			if secret {
				dst[k] = v
			}
		}
	}
	walk(out, node, "")
	return out
}

func urlHasCredentials(value any) bool {
	s, ok := value.(string)
	if !ok {
		return false
	}
	u, err := url.Parse(s)
	return err == nil && u.User != nil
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
		changed := migrateLegacyKeys(doc)
		found := extractSecrets(doc)
		if len(found) > 0 {
			mergeConfigMaps(secrets, found)
			stripSecrets(doc)
			changed = true
		}
		if !changed {
			continue
		}
		if err := atomicPrivateWrite(path+".bak", original); err != nil {
			return err
		}
		rewritten, marshalErr := yaml.Marshal(doc)
		if marshalErr != nil {
			return marshalErr
		}
		if index == 0 {
			rewritten = append([]byte(serverHeader), rewritten...)
		}
		if err := atomicPrivateWrite(path, rewritten); err != nil {
			return err
		}
	}
	if len(secrets) > 0 {
		secretPath := filepath.Join(configDir, "secrets.yml")
		if encodedKey, err := readEncryptionKey(secretPath); err == nil && encodedKey != "" {
			if err := encryptDNSCredentialSecretMap(secrets, encodedKey); err != nil {
				return err
			}
		} else if encodedKey := nestedString(secrets, "server", "security", "encryption_key"); encodedKey != "" {
			if err := encryptDNSCredentialSecretMap(secrets, encodedKey); err != nil {
				return err
			}
		}
		return writeSecretMap(secretPath, secrets)
	}
	return nil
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

func stripSecrets(node map[string]any) {
	keys := map[string]bool{"token": true, "encryption_key": true, "encryption_key_version": true, "password": true, "database_token": true, "captcha_secret_key": true, "dns_credentials": true, "api_key": true, "encryption_password": true}
	var walk func(map[string]any, string)
	walk = func(m map[string]any, prefix string) {
		for k, v := range m {
			if prefix == "server.ssl.letsencrypt" && k == "dns_credentials" {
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
				walk(child, prefix+"."+k)
				if len(child) == 0 {
					delete(m, k)
				}
				continue
			}
			if keys[k] || strings.Contains(prefix, ".webhooks") || strings.Contains(prefix, ".metrics.auth.tokens") || (k == "url" && urlHasCredentials(v)) {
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
	changed := false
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
		for k, v := range schedule {
			if _, ok := v.(map[string]any); ok {
				moveValue(doc, []string{"server", "schedule", k}, []string{"server", "scheduler", k}, v, &changed)
			} else {
				changed = true
			}
		}
		delete(server, "schedule")
	}
	// Split the former server.web namespace into top-level web and privacy config.
	if legacy, ok := server["web"].(map[string]any); ok {
		if cc, ok := legacy["cookie_consent"].(map[string]any); ok {
			moveValue(doc, []string{"server", "web", "cookie_consent", "message"}, []string{"server", "privacy", "consent", "message"}, cc["message"], &changed)
			moveValue(doc, []string{"server", "web", "cookie_consent", "policy_url"}, []string{"server", "privacy", "consent", "policy", "url"}, cc["policy_url"], &changed)
			if _, ok := cc["enabled"]; ok {
				changed = true
			}
			delete(legacy, "cookie_consent")
		}
		mergeConfigMaps(legacy, web)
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
		for _, rule := range []struct{ old, new []string }{{[]string{"server", "security", "hsts"}, []string{"web", "hsts"}}, {[]string{"server", "security", "nel"}, []string{"web", "headers", "nel"}}, {[]string{"server", "security", "headers", "clear_site_data"}, []string{"web", "headers", "clear_site_data"}}, {[]string{"server", "security", "csrf"}, []string{"server", "csrf"}}} {
			if v, ok := takePath(doc, rule.old); ok {
				if !pathExists(doc, rule.new) {
					putPath(doc, rule.new, v)
				}
				changed = true
			}
		}
		if h, ok := sec["headers"].(map[string]any); ok && len(h) > 0 {
			delete(h, "clear_site_data")
			if len(h) > 0 {
				changed = true
				delete(sec, "headers")
			}
		}
	}
	if v, ok := takePath(doc, []string{"web", "csrf"}); ok {
		if !pathExists(doc, []string{"server", "csrf"}) {
			putPath(doc, []string{"server", "csrf"}, v)
		}
		changed = true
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
	move([]string{"server", "title"}, []string{"server", "branding", "title"})
	move([]string{"server", "description"}, []string{"server", "branding", "description"})
	for _, pair := range [][2]string{{"default_title", "title"}, {"default_description", "description"}} {
		v := pathValue(doc, []string{"server", "seo", pair[0]})
		if v != nil && (!pathExists(doc, []string{"server", "branding", pair[1]}) || emptyValue(pathValue(doc, []string{"server", "branding", pair[1]}))) {
			putPath(doc, []string{"server", "branding", pair[1]}, v)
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
	move([]string{"server", "branding", "logo_url"}, []string{"server", "branding", "logo"})
	move([]string{"server", "branding", "favicon_url"}, []string{"server", "branding", "favicon"})
	move([]string{"server", "branding", "primary_color"}, []string{"web", "ui", "accent"})
	if v, ok := takePath(doc, []string{"server", "branding", "footer_text"}); ok {
		body := map[string]any{"format": "html", "body": "<p>" + html.EscapeString(fmt.Sprint(v)) + "</p>"}
		if !pathExists(doc, []string{"server", "branding", "content", "footer"}) {
			putPath(doc, []string{"server", "branding", "content", "footer"}, body)
		}
		changed = true
	}
	for _, p := range [][]string{{"server", "branding", "theme_color"}, {"server", "branding", "source_code_url"}, {"server", "admin", "path"}, {"server", "admin", "password"}, {"server", "admin", "token"}, {"server", "admin", "username"}, {"server", "admin", "two_factor"}, {"server", "seo", "sitemap", "enabled"}, {"server", "seo", "feed", "enabled"}} {
		remove(p)
	}
	move([]string{"web", "favicon_url"}, []string{"server", "branding", "favicon"})
	move([]string{"web", "ui", "favicon"}, []string{"server", "branding", "favicon"})
	move([]string{"web", "ui", "logo"}, []string{"server", "branding", "logo"})
	if v, ok := takePath(doc, []string{"web", "footer", "custom_html"}); ok {
		if !pathExists(doc, []string{"server", "branding", "content", "footer"}) {
			putPath(doc, []string{"server", "branding", "content", "footer"}, map[string]any{"format": "html", "body": v})
		}
		changed = true
	}
	for _, page := range []string{"about", "privacy", "terms"} {
		p := []string{"server", "pages", page, "content"}
		if v, ok := takePath(doc, p); ok {
			if !pathExists(doc, []string{"server", "branding", "content", page}) {
				putPath(doc, []string{"server", "branding", "content", page}, map[string]any{"format": "md", "body": v})
			}
			changed = true
		}
	}
	move([]string{"server", "admin", "email"}, []string{"server", "contact", "admin", "email"})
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
	if dns, ok := takePath(doc, []string{"server", "ssl", "dns01"}); ok {
		target := ensurePath(doc, []string{"server", "ssl", "letsencrypt"})
		if m, ok := dns.(map[string]any); ok {
			for k, v := range m {
				switch k {
				case "provider":
					if _, exists := target["dns_provider"]; !exists {
						target["dns_provider"] = v
					}
				case "credentials":
					if _, exists := target["dns_credentials"]; !exists {
						target["dns_credentials"] = v
					}
				}
			}
		}
		changed = true
	}
	for old, new := range map[string]string{"provider": "dns_provider", "credentials_encrypted": "dns_credentials"} {
		p := []string{"server", "ssl", "letsencrypt", old}
		if v, ok := takePath(doc, p); ok {
			q := []string{"server", "ssl", "letsencrypt", new}
			if !pathExists(doc, q) {
				putPath(doc, q, v)
			}
			changed = true
		}
	}
	for _, key := range []string{"validated_at", "domain", "domains"} {
		remove([]string{"server", "ssl", "letsencrypt", key})
	}
	for _, p := range [][]string{{"web", "llms", "enabled"}, {"server", "privacy", "content"}, {"server", "mcp"}, {"server", "rate_limit", "enabled"}, {"server", "rate_limit", "requests"}, {"server", "rate_limit", "window"}, {"server", "scheduler", "enabled"}, {"server", "maintenance_mode"}, {"server", "i18n", "auto_detect"}, {"server", "i18n", "rtl_languages"}, {"server", "i18n", "show_selector"}, {"server", "i18n", "translations_dir"}, {"server", "geoip", "dir"}, {"server", "geoip", "databases"}, {"server", "geoip", "country_mode"}, {"server", "database", "sqlite"}, {"server", "metrics", "endpoint"}, {"server", "notifications", "email_enabled"}, {"server", "notifications", "webhook_enabled"}, {"server", "secret_key"}, {"web", "permissions_policy"}, {"web", "honor_dnt"}, {"web", "robots", "ai_bots"}} {
		remove(p)
	}
	for _, p := range [][]string{{"server", "security", "installation_secret"}, {"server", "security", "installation_secret_previous"}, {"server", "security", "installation_secret_previous_expires"}, {"server", "security", "encryption_key_previous"}, {"server", "security", "encryption_key_previous_expires"}} {
		if pathExists(doc, p) {
			fmt.Printf("WARNING: legacy database secret %s must be imported to app_secrets before removal\n", strings.Join(p, "."))
		}
	}
	if tasks, ok := pathValue(doc, []string{"server", "scheduler", "tasks"}).(map[string]any); ok {
		for name, value := range tasks {
			if task, ok := value.(map[string]any); ok {
				for key := range task {
					if key != "enabled" && key != "schedule" && key != "retry_on_fail" && key != "retry_delay" {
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
	return changed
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
