package config

import (
	"fmt"
	"reflect"
	"strings"

	"gopkg.in/yaml.v3"
)

type configFileAlias ConfigFile

var canonicalConfigGroups = map[string]string{
	"backup":        "backup",
	"branding":      "branding",
	"cache":         "cache",
	"cli":           "cli",
	"compliance":    "compliance",
	"compression":   "compression",
	"contact":       "contact",
	"db":            "database",
	"geoip":         "geoip",
	"healthz":       "healthz",
	"i18n":          "i18n",
	"i2p":           "i2p",
	"log":           "logs",
	"maintenance":   "maintenance",
	"metrics":       "metrics",
	"notify":        "notifications",
	"page":          "pages",
	"privacy":       "privacy",
	"proxy":         "trusted_proxies",
	"reverse_whois": "reverse_whois",
	"restore":       "restore",
	"scheduler":     "scheduler",
	"security":      "security",
	"seo":           "seo",
	"ssl":           "ssl",
	"token":         "tokens",
	"tor":           "tor",
	"tracking":      "tracking",
	"update":        "update",
}

func (c *ConfigFile) UnmarshalYAML(node *yaml.Node) error {
	var root map[string]any
	if err := node.Decode(&root); err != nil {
		return err
	}
	if root == nil {
		return fmt.Errorf("configuration root must be a mapping")
	}
	canonicalData, err := yaml.Marshal(root)
	if err != nil {
		return err
	}
	var canonical map[string]any
	if err := yaml.Unmarshal(canonicalData, &canonical); err != nil {
		return err
	}
	server := mapValue(root["server"])
	if server == nil {
		server = map[string]any{}
	}
	canonicalToRuntime(root, server)
	root["server"] = server
	data, err := yaml.Marshal(root)
	if err != nil {
		return err
	}
	var decoded configFileAlias
	if err := yaml.Unmarshal(data, &decoded); err != nil {
		return err
	}
	*c = ConfigFile(decoded)
	c.Extra = canonical
	return nil
}

func (c ConfigFile) MarshalYAML() (any, error) {
	data, err := yaml.Marshal(configFileAlias(c))
	if err != nil {
		return nil, err
	}
	var root map[string]any
	if err := yaml.Unmarshal(data, &root); err != nil {
		return nil, err
	}
	server := mapValue(root["server"])
	if server == nil {
		server = map[string]any{}
	}
	runtimeToCanonical(root, server)
	root["server"] = server
	for key, value := range c.Extra {
		if existing := mapValue(root[key]); existing != nil && mapValue(value) != nil {
			mergeUnsetConfigValues(existing, mapValue(value))
		} else if _, exists := root[key]; !exists {
			root[key] = value
		}
	}
	return root, nil
}

func mergeUnsetConfigValues(target, source map[string]any) {
	for key, value := range source {
		if sourceMap := mapValue(value); sourceMap != nil {
			if targetMap := mapValue(target[key]); targetMap != nil {
				mergeUnsetConfigValues(targetMap, sourceMap)
				continue
			}
		}
		if existing, exists := target[key]; exists && existing != nil && !reflect.ValueOf(existing).IsZero() {
			continue
		}
		target[key] = value
	}
}

func canonicalToRuntime(root, server map[string]any) {
	if value, ok := root["config"]; ok {
		if dir, found := mapValue(value)["dir"]; found {
			server["config_dir"] = dir
		}
		delete(root, "config")
	}
	if value, ok := root["data"]; ok {
		group := mapValue(value)
		if dir, found := group["dir"]; found {
			server["data_dir"] = dir
			delete(group, "dir")
		}
		if len(group) > 0 {
			server["data"] = group
		}
		delete(root, "data")
	}
	for _, key := range []string{"url_detection", "debug", "third_party"} {
		if value, ok := root[key]; ok {
			server[key] = value
			delete(root, key)
		}
	}
	if value, ok := root["log"]; ok {
		group := mapValue(value)
		if dir, found := group["dir"]; found {
			server["log_dir"] = dir
			delete(group, "dir")
		}
		convertLogFields(group, true)
		mergeIntoConfigMap(server, "logs", group)
		delete(root, "log")
	}
	if value, ok := root["cache"]; ok {
		group := mapValue(value)
		if dir, found := group["dir"]; found {
			server["cache_dir"] = dir
			delete(group, "dir")
		}
		mergeIntoConfigMap(server, "cache", group)
		delete(root, "cache")
	}
	if value, ok := root["limit"]; ok {
		group := mapValue(value)
		rate := mapValue(server["rate_limit"])
		limits := mapValue(server["limits"])
		if rate == nil {
			rate = map[string]any{}
		}
		if limits == nil {
			limits = map[string]any{}
		}
		for key, item := range group {
			switch key {
			case "read", "write", "health", "strict", "auth_failures", "global_burst":
				rate[key] = item
			default:
				limits[key] = item
			}
		}
		server["rate_limit"] = rate
		server["limits"] = limits
		delete(root, "limit")
	}
	if value, ok := root["web"]; ok {
		web := mapValue(value)
		if csrf, found := web["csrf"]; found {
			server["csrf"] = csrf
			delete(web, "csrf")
		}
	}
	if value, ok := root["scheduler"]; ok {
		group := mapValue(value)
		if group != nil {
			global := map[string]bool{"timezone": true, "catch_up_window": true, "max_retries": true, "retry_delay": true, "backoff": true}
			tasks := mapValue(group["tasks"])
			if tasks == nil {
				tasks = map[string]any{}
			}
			for key, item := range group {
				if !global[key] && key != "tasks" {
					tasks[key] = item
					delete(group, key)
				}
			}
			group["tasks"] = tasks
			mergeIntoConfigMap(server, "scheduler", group)
		}
		delete(root, "scheduler")
	}
	if value, ok := root["notify"]; ok {
		group := mapValue(value)
		convertNotifyFields(group, true)
		mergeIntoConfigMap(server, "notifications", group)
		delete(root, "notify")
	}
	for canonical, runtime := range canonicalConfigGroups {
		if canonical == "cache" || canonical == "log" || canonical == "notify" || canonical == "scheduler" || canonical == "update" || canonical == "cli" {
			continue
		}
		if value, ok := root[canonical]; ok {
			mergeIntoConfigMap(server, runtime, mapValue(value))
			delete(root, canonical)
		}
	}
	if value, ok := root["output"]; ok {
		serverOutput := mapValue(value)
		if len(serverOutput) > 0 {
			root["output"] = serverOutput
		}
	}
}

func runtimeToCanonical(root, server map[string]any) {
	for key, value := range server {
		if isServerIdentityKey(key) {
			continue
		}
		delete(server, key)
		switch key {
		case "config_dir":
			setNestedConfigValue(root, []string{"config", "dir"}, value)
		case "data_dir":
			setNestedConfigValue(root, []string{"data", "dir"}, value)
		case "data":
			mergeNestedConfigValue(root, []string{"data"}, mapValue(value))
		case "url_detection":
			mergeNestedConfigValue(root, []string{"url_detection"}, mapValue(value))
		case "debug":
			mergeNestedConfigValue(root, []string{"debug"}, mapValue(value))
		case "third_party":
			mergeNestedConfigValue(root, []string{"third_party"}, mapValue(value))
		case "log_dir":
			setNestedConfigValue(root, []string{"log", "dir"}, value)
		case "cache_dir":
			setNestedConfigValue(root, []string{"cache", "dir"}, value)
		case "rate_limit":
			mergeIntoConfigMap(root, "limit", mapValue(value))
		case "limits":
			mergeIntoConfigMap(root, "limit", mapValue(value))
		case "scheduler":
			group := mapValue(value)
			if group != nil {
				output := map[string]any{}
				for key, item := range group {
					if key != "tasks" {
						output[key] = item
					}
				}
				mergeConfigMaps(output, mapValue(group["tasks"]))
				mergeNestedConfigValue(root, []string{"scheduler"}, output)
			}
		case "notifications":
			canonicalGroup := mapValue(value)
			convertNotifyFields(canonicalGroup, false)
			mergeNestedConfigValue(root, []string{"notify"}, canonicalGroup)
		default:
			canonical := key
			for candidate, runtime := range canonicalConfigGroups {
				if runtime == key {
					canonical = candidate
					break
				}
			}
			if canonical == "csrf" || canonical == "cors" {
				setNestedConfigValue(root, []string{"web", canonical}, value)
				continue
			}
			if canonical == "logs" {
				canonical = "log"
				convertLogFields(mapValue(value), false)
			}
			if canonical == "notifications" {
				canonical = "notify"
			}
			if canonical == "pages" {
				canonical = "page"
			}
			if canonical == "trusted_proxies" {
				canonical = "proxy"
			}
			if canonical == "database" {
				canonical = "db"
			}
			mergeNestedConfigValue(root, []string{canonical}, mapValue(value))
		}
	}
}

func convertNotifyFields(group map[string]any, toRuntime bool) {
	if group == nil {
		return
	}
	email := mapValue(group["email"])
	if email == nil {
		return
	}
	if toRuntime {
		smtp := mapValue(email["smtp"])
		if smtp == nil {
			smtp = map[string]any{}
		}
		for _, field := range []string{"host", "port", "username", "password", "tls"} {
			canonical := "smtp_" + field
			if value, exists := email[canonical]; exists {
				if _, hasRuntime := smtp[field]; !hasRuntime {
					smtp[field] = value
				}
				delete(email, canonical)
			}
		}
		if len(smtp) > 0 {
			email["smtp"] = smtp
		}
		if value, exists := email["from_name"]; exists {
			from := mapValue(email["from"])
			if from == nil {
				from = map[string]any{}
			}
			if _, hasRuntime := from["name"]; !hasRuntime {
				from["name"] = value
			}
			email["from"] = from
			delete(email, "from_name")
		}
		if value, exists := email["from_email"]; exists {
			from := mapValue(email["from"])
			if from == nil {
				from = map[string]any{}
			}
			if _, hasRuntime := from["email"]; !hasRuntime {
				from["email"] = value
			}
			email["from"] = from
			delete(email, "from_email")
		}
		if events := mapValue(email["events"]); events != nil {
			for key, value := range events {
				canonical := "events_" + key
				if _, exists := email[canonical]; !exists {
					email[canonical] = value
				}
			}
			delete(email, "events")
		}
		return
	}
	smtp := mapValue(email["smtp"])
	if smtp != nil {
		for _, field := range []string{"host", "port", "username", "password", "tls"} {
			if value, exists := smtp[field]; exists {
				email["smtp_"+field] = value
			}
		}
		delete(email, "smtp")
	}
	if from := mapValue(email["from"]); from != nil {
		if value, exists := from["name"]; exists {
			email["from_name"] = value
		}
		if value, exists := from["email"]; exists {
			email["from_email"] = value
		}
		delete(email, "from")
	}
	events := map[string]any{}
	for key, value := range email {
		if strings.HasPrefix(key, "events_") {
			events[strings.TrimPrefix(key, "events_")] = value
			delete(email, key)
		}
	}
	if len(events) > 0 {
		email["events"] = events
	}
}

func isServerIdentityKey(key string) bool {
	switch key {
	case "port", "address", "mode", "fqdn", "daemonize", "pidfile", "api_version", "user", "group", "baseurl", "token":
		return true
	default:
		return false
	}
}

func mapValue(value any) map[string]any {
	if value == nil {
		return nil
	}
	if result, ok := value.(map[string]any); ok {
		return result
	}
	return nil
}

func mergeSchemaConfigMaps(target, source map[string]any) {
	if target == nil || source == nil {
		return
	}
	for key, value := range source {
		if sourceMap := mapValue(value); sourceMap != nil {
			if targetMap := mapValue(target[key]); targetMap != nil {
				mergeSchemaConfigMaps(targetMap, sourceMap)
				continue
			}
		}
		target[key] = value
	}
}

func mergeMissingConfigValues(target, source map[string]any) {
	for key, value := range source {
		if sourceMap := mapValue(value); sourceMap != nil {
			if targetMap := mapValue(target[key]); targetMap != nil {
				mergeMissingConfigValues(targetMap, sourceMap)
				continue
			}
		}
		if _, exists := target[key]; !exists {
			target[key] = value
		}
	}
}

func setNestedConfigValue(root map[string]any, path []string, value any) {
	current := root
	for _, key := range path[:len(path)-1] {
		next := mapValue(current[key])
		if next == nil {
			next = map[string]any{}
			current[key] = next
		}
		current = next
	}
	current[path[len(path)-1]] = value
}

func mergeNestedConfigValue(root map[string]any, path []string, source map[string]any) {
	if source == nil {
		return
	}
	current := root
	for _, key := range path {
		next := mapValue(current[key])
		if next == nil {
			next = map[string]any{}
			current[key] = next
		}
		current = next
	}
	mergeSchemaConfigMaps(current, source)
}

func mergeIntoConfigMap(parent map[string]any, key string, source map[string]any) {
	if source == nil {
		return
	}
	target := mapValue(parent[key])
	if target == nil {
		target = map[string]any{}
		parent[key] = target
	}
	mergeSchemaConfigMaps(target, source)
}

func convertLogFields(group map[string]any, toRuntime bool) {
	for _, value := range group {
		kind := mapValue(value)
		if kind == nil {
			continue
		}
		if toRuntime {
			if format, ok := kind["type"]; ok {
				kind["format"] = format
				delete(kind, "type")
			}
			if filename, ok := kind["file"]; ok {
				kind["filename"] = filename
				delete(kind, "file")
			}
		} else {
			if format, ok := kind["format"]; ok {
				kind["type"] = format
				delete(kind, "format")
			}
			if filename, ok := kind["filename"]; ok {
				kind["file"] = filename
				delete(kind, "filename")
			}
		}
	}
}
