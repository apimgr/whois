package server

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/apimgr/whois/src/metrics"
	"github.com/apimgr/whois/src/swagger"
	"github.com/go-chi/chi/v5"
)

func TestRegisteredRoutesDispatch(t *testing.T) {
	s := newTestServer(t)
	root := t.TempDir()
	s.config.ConfigDir = filepath.Join(root, "config")
	s.config.DataDir = filepath.Join(root, "data")
	s.config.CacheDir = filepath.Join(root, "cache")
	s.config.LogDir = filepath.Join(root, "log")
	s.config.Backup.Dir = filepath.Join(root, "backup")
	if err := os.MkdirAll(s.config.ConfigDir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(s.config.ConfigDir, "server.yml"), []byte("server:\n  port: 8080\n"), 0600); err != nil {
		t.Fatal(err)
	}
	s.config.ServerToken = "adm_route_inventory_test_token"
	handler := s.setupRoutes()

	var routes []struct {
		method string
		path   string
	}
	if err := chi.Walk(s.apiRouter, func(method, path string, _ http.Handler, _ ...func(http.Handler) http.Handler) error {
		routes = append(routes, struct {
			method string
			path   string
		}{method: method, path: path})
		return nil
	}); err != nil {
		t.Fatalf("walk registered routes: %v", err)
	}
	if len(routes) < 100 {
		t.Fatalf("route inventory contains %d method/path pairs, want at least 100", len(routes))
	}

	for _, route := range routes {
		t.Run(fmt.Sprintf("%s %s", route.method, route.path), func(t *testing.T) {
			if route.path == "/api/v1/server/reports/{name}" {
				t.Skip("browser reporting payload and limits are covered by direct handler tests")
			}
			if strings.Contains(route.path, "/whois/domain/") || strings.Contains(route.path, "/whois/ip/") || strings.Contains(route.path, "/whois/asn/") {
				t.Skip("lookup routes make external WHOIS/RDAP requests")
			}
			path := sampleRoutePath(route.path)
			if route.path == "/debug/pprof/profile" || route.path == "/debug/pprof/trace" {
				path += "?seconds=1"
			}
			request := httptest.NewRequest(route.method, path, nil)
			request.Header.Set("Accept", "application/json")
			request.Header.Set("Authorization", "Bearer "+s.config.ServerToken)
			response := httptest.NewRecorder()
			handler.ServeHTTP(response, request)
			if response.Code == 0 {
				t.Fatalf("%s %s wrote no HTTP response", route.method, path)
			}
		})
	}
}

func TestIDEAProjectAPIRoutesAreRegistered(t *testing.T) {
	idea, err := os.ReadFile(filepath.Join("..", "..", "IDEA.md"))
	if err != nil {
		t.Fatal(err)
	}
	declared := parseProjectAPIRoutes(string(idea))
	if len(declared) == 0 {
		t.Fatal("IDEA.md must define a non-empty ### API routes inventory")
	}
	s := newTestServer(t)
	_ = s.setupRoutes()
	var registered []struct{ method, path string }
	if err := chi.Walk(s.apiRouter, func(method, path string, _ http.Handler, _ ...func(http.Handler) http.Handler) error {
		registered = append(registered, struct{ method, path string }{method, path})
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	declaredSet := make(map[projectAPIRoute]bool, len(declared))
	for _, route := range declared {
		route.path = strings.ReplaceAll(route.path, "{api_version}", s.config.APIVersion)
		declaredSet[route] = true
	}
	registeredSet := make(map[projectAPIRoute]bool)
	for _, route := range registered {
		if !strings.HasPrefix(route.path, s.config.APIBasePath()+"/whois") {
			continue
		}
		registeredSet[projectAPIRoute{method: route.method, path: route.path}] = true
	}
	for route := range declaredSet {
		if !registeredSet[route] {
			t.Errorf("IDEA.md API route %s %s is not registered", route.method, route.path)
		}
	}
	for route := range registeredSet {
		if !declaredSet[route] {
			t.Errorf("registered project API route %s %s is missing from IDEA.md", route.method, route.path)
		}
	}
}

func TestIDEAProjectPageRoutesAreRegistered(t *testing.T) {
	idea, err := os.ReadFile(filepath.Join("..", "..", "IDEA.md"))
	if err != nil {
		t.Fatal(err)
	}
	declared := parseProjectPageRoutes(string(idea))
	if len(declared) == 0 {
		t.Fatal("IDEA.md must define a non-empty ### Page routes inventory")
	}
	if len(projectPageRegistry) == 0 {
		t.Fatal("project page registry is empty")
	}
	registrySet := make(map[projectAPIRoute]bool, len(projectPageRegistry))
	for _, route := range projectPageRegistry {
		registrySet[projectAPIRoute{method: route.Method, path: route.Path}] = true
	}
	s := newTestServer(t)
	_ = s.setupRoutes()
	registered := make(map[projectAPIRoute]bool)
	if err := chi.Walk(s.apiRouter, func(method, path string, _ http.Handler, _ ...func(http.Handler) http.Handler) error {
		if path == "/" || path == "/whois" || strings.HasPrefix(path, "/whois/") {
			registered[projectAPIRoute{method: method, path: path}] = true
		}
		return nil
	}); err != nil {
		t.Fatalf("walk registered project pages: %v", err)
	}
	declaredSet := make(map[projectAPIRoute]bool, len(declared))
	for _, route := range declared {
		declaredSet[route] = true
		if !registrySet[route] {
			t.Errorf("IDEA.md page route %s %s is missing from the project page registry", route.method, route.path)
		}
		if !registered[route] {
			t.Errorf("IDEA.md page route %s %s is not registered", route.method, route.path)
		}
	}
	for route := range registrySet {
		if !declaredSet[route] {
			t.Errorf("project page registry route %s %s is missing from IDEA.md", route.method, route.path)
		}
		if !registered[route] {
			t.Errorf("project page registry route %s %s is not registered", route.method, route.path)
		}
	}
	for route := range registered {
		if !registrySet[route] {
			t.Errorf("registered project page %s %s is missing from the project page registry", route.method, route.path)
		}
		if !declaredSet[route] {
			t.Errorf("registered project page %s %s is missing from IDEA.md", route.method, route.path)
		}
	}
}

func TestAITemplateRoutesAreRegistered(t *testing.T) {
	ai, err := os.ReadFile(filepath.Join("..", "..", "AI.md"))
	if err != nil {
		t.Fatal(err)
	}
	s := newTestServer(t)
	s.config.Debug = true
	s.config.Healthz.Root.Enabled = true
	s.metrics = metrics.New("caswhois_template_routes_test", metrics.MetricsConfig{Enabled: true})
	s.config.Metrics.Enabled = true
	s.config.Metrics.Root.Enabled = true
	_ = s.setupRoutes()
	if s.openAPISpec == nil {
		t.Fatal("runtime OpenAPI specification is unavailable")
	}
	registered := make(map[projectAPIRoute]bool)
	if err := chi.Walk(s.apiRouter, func(method, path string, _ http.Handler, _ ...func(http.Handler) http.Handler) error {
		registered[projectAPIRoute{method: method, path: path}] = true
		return nil
	}); err != nil {
		t.Fatalf("walk registered template routes: %v", err)
	}
	routes, prefixes := parseAITemplateRoutes(string(ai), s.config.APIVersion, templateRouteOptions{
		DebugEnabled:       s.config.Debug,
		HealthzRootEnabled: s.config.Healthz.Root.Enabled,
		MetricsEnabled:     s.config.Metrics.Enabled,
		MetricsRootEnabled: s.config.Metrics.Root.Enabled,
	})
	if len(routes) == 0 {
		t.Fatal("AI.md must define template routes with explicit method and path columns")
	}
	for route := range routes {
		virtualSitemapChild := route.method == http.MethodGet && route.path == "/sitemap-{n}.xml"
		if !registered[route] && !virtualSitemapChild {
			t.Errorf("AI.md template route %s %s is not registered", route.method, route.path)
		}
		if virtualSitemapChild {
			request := httptest.NewRequest(http.MethodGet, "/sitemap-1.xml", nil)
			response := httptest.NewRecorder()
			s.apiRouter.ServeHTTP(response, request)
			if response.Code != http.StatusNotFound {
				t.Errorf("unsplit sitemap child status = %d, want %d", response.Code, http.StatusNotFound)
			}
		}
		if !strings.HasPrefix(route.path, "/api/") && route.path != "/mcp" {
			continue
		}
		contract, exists := s.routeRegistry.Match(route.method, route.path)
		if !exists {
			t.Errorf("AI.md API route %s %s is missing from the API registry", route.method, route.path)
			continue
		}
		item, pathExists := s.openAPISpec.Paths[route.path]
		operation := templateOpenAPIOperation(item, route.method)
		if contract.Internal || contract.Auth == "service" {
			if pathExists && operation != nil {
				t.Errorf("internal AI.md route %s %s appears in OpenAPI", route.method, route.path)
			}
			continue
		}
		if !pathExists || operation == nil {
			t.Errorf("public AI.md route %s %s is missing from OpenAPI", route.method, route.path)
			continue
		}
		if operation.OperationID != contract.OperationID {
			t.Errorf("OpenAPI %s %s operation ID = %q, want %q", route.method, route.path, operation.OperationID, contract.OperationID)
		}
	}
	for _, prefix := range prefixes {
		found := false
		for route := range registered {
			if route.method != "OPTIONS" && strings.HasPrefix(route.path, prefix) && route.path != prefix {
				found = true
			}
		}
		if !found {
			t.Errorf("AI.md template prefix %s has no registered routes", prefix)
		}
	}
}

func TestAPIRegistryDrivesOpenAPIAndDiscovery(t *testing.T) {
	s := newTestServer(t)
	handler := s.setupRoutes()
	registered := s.apiRoutes()
	if len(registered) == 0 {
		t.Fatal("API route registry is empty")
	}
	mounted := make(map[projectAPIRoute]bool)
	if err := chi.Walk(s.apiRouter, func(method, path string, _ http.Handler, _ ...func(http.Handler) http.Handler) error {
		mounted[projectAPIRoute{method: method, path: path}] = true
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	for _, route := range registered {
		if !mounted[projectAPIRoute{method: route.Method, path: route.Path}] {
			t.Errorf("registered route %s %s was not mounted from the registry", route.Method, route.Path)
		}
	}
	openAPIRecorder := httptest.NewRecorder()
	openAPIRequest := httptest.NewRequest(http.MethodGet, "/api/swagger", nil)
	openAPIRequest.Header.Set("Accept", "application/json")
	handler.ServeHTTP(openAPIRecorder, openAPIRequest)
	if openAPIRecorder.Code != http.StatusOK {
		t.Fatalf("OpenAPI status = %d", openAPIRecorder.Code)
	}
	var spec struct {
		Paths map[string]map[string]struct {
			OperationID string                     `json:"operationId"`
			Responses   map[string]json.RawMessage `json:"responses"`
		} `json:"paths"`
	}
	if err := json.Unmarshal(openAPIRecorder.Body.Bytes(), &spec); err != nil {
		t.Fatalf("decode generated OpenAPI: %v", err)
	}
	expectedOpenAPI := make(map[projectAPIRoute]string)
	for _, route := range registered {
		if route.Internal || route.Auth == "service" || (!strings.HasPrefix(route.Path, "/api/") && route.Path != "/mcp") {
			continue
		}
		path := strings.Replace(route.Path, "/api/v1", s.config.APIBasePath(), 1)
		expectedOpenAPI[projectAPIRoute{method: route.Method, path: path}] = route.OperationID
		operations, exists := spec.Paths[path]
		if !exists {
			t.Errorf("route %s %s missing from OpenAPI", route.Method, path)
			continue
		}
		method := strings.ToLower(route.Method)
		operation, exists := operations[method]
		if !exists || operation.OperationID != route.OperationID {
			t.Errorf("route %s %s has no matching OpenAPI operation ID %q", route.Method, path, route.OperationID)
			continue
		}
		status := route.SuccessStatus
		if status == 0 {
			status = http.StatusOK
		}
		if _, exists := operation.Responses[fmt.Sprint(status)]; !exists {
			t.Errorf("OpenAPI %s %s omits success status %d", route.Method, path, status)
		}
	}
	for path, operations := range spec.Paths {
		for method, operation := range operations {
			route := projectAPIRoute{method: strings.ToUpper(method), path: path}
			if expectedID, exists := expectedOpenAPI[route]; !exists {
				t.Errorf("OpenAPI has unregistered or unpublished operation %s %s", route.method, route.path)
			} else if operation.OperationID != expectedID {
				t.Errorf("OpenAPI %s %s has operation ID %q, want %q", route.method, route.path, operation.OperationID, expectedID)
			}
		}
	}
	llmsRecorder := httptest.NewRecorder()
	llmsRequest := httptest.NewRequest(http.MethodGet, "/llms.txt", nil)
	handler.ServeHTTP(llmsRecorder, llmsRequest)
	for _, route := range registered {
		if route.Listed && !route.Internal && route.Auth != "operator" && route.Auth != "service" && strings.HasPrefix(route.Path, "/api/") && !strings.Contains(llmsRecorder.Body.String(), route.Path) {
			t.Errorf("listed route %s %s missing from llms.txt", route.Method, route.Path)
		}
	}
}

type projectAPIRoute struct{ method, path string }

func templateOpenAPIOperation(item swagger.PathItem, method string) *swagger.Operation {
	switch method {
	case http.MethodGet:
		return item.Get
	case http.MethodPost:
		return item.Post
	case http.MethodPut:
		return item.Put
	case http.MethodPatch:
		return item.Patch
	case http.MethodDelete:
		return item.Delete
	default:
		return nil
	}
}

func splitMarkdownTableCells(line string) []string {
	line = strings.TrimSpace(line)
	cells := make([]string, 0, strings.Count(line, "|")+1)
	start := 0
	codeTicks := 0
	for index := 0; index < len(line); {
		switch line[index] {
		case '`':
			runEnd := index + 1
			for runEnd < len(line) && line[runEnd] == '`' {
				runEnd++
			}
			runLength := runEnd - index
			switch codeTicks {
			case 0:
				codeTicks = runLength
			case runLength:
				codeTicks = 0
			}
			index = runEnd
		case '|':
			if codeTicks == 0 {
				backslashes := 0
				for previous := index - 1; previous >= 0 && line[previous] == '\\'; previous-- {
					backslashes++
				}
				if backslashes%2 == 0 {
					cells = append(cells, strings.TrimSpace(line[start:index]))
					start = index + 1
				}
			}
			index++
		default:
			index++
		}
	}
	cells = append(cells, strings.TrimSpace(line[start:]))
	if len(cells) > 0 && cells[0] == "" {
		cells = cells[1:]
	}
	if len(cells) > 0 && cells[len(cells)-1] == "" {
		cells = cells[:len(cells)-1]
	}
	return cells
}

func TestSplitMarkdownTableCellsKeepsPipesInsideCodeAndEscapes(t *testing.T) {
	cells := splitMarkdownTableCells("| `GET /api/{version}/a|b` | `GET /api/a\\|b` | plain |")
	want := []string{"`GET /api/{version}/a|b`", "`GET /api/a\\|b`", "plain"}
	if len(cells) != len(want) {
		t.Fatalf("table cells = %#v, want %#v", cells, want)
	}
	for index := range want {
		if cells[index] != want[index] {
			t.Fatalf("table cells = %#v, want %#v", cells, want)
		}
	}
}

func TestAITemplateRouteParserAppliesMountedConditions(t *testing.T) {
	document := "| Endpoint | Method | Description |\n|----------|--------|-------------|\n" +
		"| `/healthz` | GET | Optional alias when `server.healthz.root.enabled` is true |\n" +
		"| `/metrics` | GET | Root alias when `server.metrics.root.enabled` is true |\n" +
		"| `/debug/config` | GET | Debug endpoint (`--debug` or `DEBUG=true`) |\n" +
		"| `/optional` | GET | Optional route when `server.optional.enabled` is true |\n"
	routes, _ := parseAITemplateRoutes(document, "v1", templateRouteOptions{})
	if len(routes) != 0 {
		t.Fatalf("disabled optional routes were parsed: %#v", routes)
	}
	routes, _ = parseAITemplateRoutes(document, "v1", templateRouteOptions{
		DebugEnabled: true, HealthzRootEnabled: true, MetricsEnabled: true, MetricsRootEnabled: true,
		MountedConditions: map[string]bool{"server.optional.enabled": true},
	})
	for _, route := range []projectAPIRoute{{method: "GET", path: "/healthz"}, {method: "GET", path: "/metrics"}, {method: "GET", path: "/debug/config"}, {method: "GET", path: "/optional"}} {
		if !routes[route] {
			t.Errorf("enabled optional route %s %s was not parsed", route.method, route.path)
		}
	}
	routes, _ = parseAITemplateRoutes(document, "v1", templateRouteOptions{
		MountedConditions: map[string]bool{"server.optional.enabled": false},
	})
	if routes[projectAPIRoute{method: "GET", path: "/optional"}] {
		t.Fatal("route with a false generic mount condition was parsed")
	}
	sectionDocument := "### Optional integrations (when `server.optional.enabled` is true)\n" +
		"| Endpoint | Method | Description |\n|----------|--------|-------------|\n" +
		"| `/section-optional` | GET | Integration route |\n"
	routes, _ = parseAITemplateRoutes(sectionDocument, "v1", templateRouteOptions{
		MountedConditions: map[string]bool{"server.optional.enabled": true},
	})
	if !routes[projectAPIRoute{method: "GET", path: "/section-optional"}] {
		t.Fatal("route under an enabled optional section was not parsed")
	}
	routes, _ = parseAITemplateRoutes(sectionDocument, "v1", templateRouteOptions{
		MountedConditions: map[string]bool{"server.optional.enabled": false},
	})
	if routes[projectAPIRoute{method: "GET", path: "/section-optional"}] {
		t.Fatal("route under a disabled optional section was parsed")
	}
}

func TestAITemplateRouteParserExpandsScopedBaseRoutes(t *testing.T) {
	document := "| Endpoint | Method | Description |\n|----------|--------|-------------|\n" +
		"| `{base}/tokens` | GET | Scoped token list |\n"
	routes, _ := parseAITemplateRoutes(document, "v1", templateRouteOptions{})
	if len(routes) != 0 {
		t.Fatalf("scoped routes without enabled bases = %#v, want none", routes)
	}
	routes, _ = parseAITemplateRoutes(document, "v1", templateRouteOptions{
		BaseRoutes: []string{"/api/v1/admin", "/api/v1/users", "/api/v1/orgs"},
	})
	for _, route := range []projectAPIRoute{
		{method: "GET", path: "/api/v1/admin/tokens"},
		{method: "GET", path: "/api/v1/users/tokens"},
		{method: "GET", path: "/api/v1/orgs/tokens"},
	} {
		if !routes[route] {
			t.Errorf("scoped route %s %s was not expanded", route.method, route.path)
		}
	}
}

func TestAITemplateRouteParserRejectsInvalidMethodsAndPrefixes(t *testing.T) {
	document := "| Endpoint | Method | Description |\n|----------|--------|-------------|\n" +
		"| `/admin/*` | ALL | Admin prefix |\n" +
		"| `/not-a-prefix` | ALL | Invalid ALL row |\n" +
		"| `/trace` | TRACE | Unsupported method |\n" +
		"| `/mixed` | GET/TRACE | Invalid method list |\n" +
		"| `/valid` | GET, POST | Valid methods |\n"
	routes, prefixes := parseAITemplateRoutes(document, "v1", templateRouteOptions{
		DebugEnabled: true, HealthzRootEnabled: true, MetricsEnabled: true, MetricsRootEnabled: true,
	})
	if len(prefixes) != 1 || prefixes[0] != "/admin/" {
		t.Fatalf("prefixes = %#v, want [/admin/]", prefixes)
	}
	if len(routes) != 2 || !routes[projectAPIRoute{method: "GET", path: "/valid"}] || !routes[projectAPIRoute{method: "POST", path: "/valid"}] {
		t.Fatalf("parsed routes = %#v, want only GET and POST /valid", routes)
	}
}

func TestAITemplateRouteParserIgnoresTildeFencedExamples(t *testing.T) {
	document := "~~~markdown\n| Endpoint | Method | Description |\n|----------|--------|-------------|\n| `/fake` | GET | Example only |\n~~~\n" +
		"| Endpoint | Method | Description |\n|----------|--------|-------------|\n| `/real` | GET | Registered route |\n"
	routes, _ := parseAITemplateRoutes(document, "v1", templateRouteOptions{
		DebugEnabled: true, HealthzRootEnabled: true, MetricsEnabled: true, MetricsRootEnabled: true,
	})
	if len(routes) != 1 || !routes[projectAPIRoute{method: "GET", path: "/real"}] {
		t.Fatalf("routes = %#v, want only GET /real", routes)
	}
}

type templateRouteOptions struct {
	DebugEnabled       bool
	HealthzRootEnabled bool
	MetricsEnabled     bool
	MetricsRootEnabled bool
	MountedConditions  map[string]bool
	BaseRoutes         []string
}

func templateRouteEnabled(path, description string, options templateRouteOptions) bool {
	conditionText := strings.ToLower(description)
	if condition := templateRouteCondition(description); condition != "" {
		if enabled, exists := options.MountedConditions[condition]; exists {
			return enabled
		} else {
			switch condition {
			case "server.healthz.root.enabled":
				return options.HealthzRootEnabled
			case "server.metrics.enabled":
				return options.MetricsEnabled
			case "server.metrics.root.enabled":
				return options.MetricsEnabled && options.MetricsRootEnabled
			default:
				return false
			}
		}
	}
	if strings.HasPrefix(path, "/debug/") || strings.Contains(conditionText, "debug=true") || strings.Contains(conditionText, "--debug") {
		return options.DebugEnabled
	}
	if path == "/healthz" || strings.Contains(conditionText, "server.healthz.root.enabled") {
		return options.HealthzRootEnabled
	}
	if strings.HasPrefix(path, "/metrics") || strings.HasPrefix(path, "/api/metrics") || strings.HasPrefix(path, "/server/metrics") || strings.Contains(conditionText, "server.metrics.enabled") {
		if !options.MetricsEnabled {
			return false
		}
		if path == "/metrics" || strings.HasPrefix(path, "/metrics/") || strings.Contains(conditionText, "server.metrics.root.enabled") {
			return options.MetricsRootEnabled
		}
	}
	return true
}

func templateRouteCondition(description string) string {
	lower := strings.ToLower(description)
	marker := strings.Index(lower, "when ")
	if marker < 0 {
		return ""
	}
	condition := strings.TrimSpace(description[marker+len("when "):])
	if strings.HasPrefix(condition, "`") {
		condition = condition[1:]
		if end := strings.IndexByte(condition, '`'); end >= 0 {
			return strings.ToLower(strings.TrimSpace(condition[:end]))
		}
		return ""
	}
	if end := strings.IndexAny(condition, " `,;:)"); end >= 0 {
		condition = condition[:end]
	}
	return strings.ToLower(strings.TrimSpace(condition))
}

func parseAITemplateRoutes(document, apiVersion string, options templateRouteOptions) (map[projectAPIRoute]bool, []string) {
	routes := make(map[projectAPIRoute]bool)
	var prefixes []string
	var headers []string
	fenceCharacter := byte(0)
	fenceLength := 0
	previousText := ""
	sectionOptional := false
	sectionCondition := ""
	for _, line := range strings.Split(document, "\n") {
		trimmed := strings.TrimSpace(line)
		if fenceLength > 0 {
			if markdownFenceLength(trimmed, fenceCharacter) >= fenceLength {
				fenceCharacter = 0
				fenceLength = 0
			}
			headers = nil
			continue
		}
		if len(trimmed) > 0 && (trimmed[0] == '`' || trimmed[0] == '~') {
			if length := markdownFenceLength(trimmed, trimmed[0]); length >= 3 {
				fenceCharacter = trimmed[0]
				fenceLength = length
				headers = nil
				continue
			}
		}
		if !strings.HasPrefix(trimmed, "|") {
			if trimmed != "" {
				previousText = strings.ToLower(trimmed)
				if strings.HasPrefix(trimmed, "#") {
					sectionOptional = strings.Contains(strings.ToLower(trimmed), "optional")
					sectionCondition = ""
				}
				if condition := templateRouteCondition(trimmed); condition != "" {
					sectionCondition = condition
				}
			}
			headers = nil
			continue
		}
		cells := splitMarkdownTableCells(trimmed)
		if headers == nil {
			candidate := make([]string, len(cells))
			pathColumn, methodColumn := -1, -1
			for index, cell := range cells {
				candidate[index] = strings.ToLower(strings.TrimSpace(cell))
				switch candidate[index] {
				case "endpoint", "path", "route", "api route":
					pathColumn = index
				case "method", "methods":
					methodColumn = index
				}
			}
			if pathColumn >= 0 && methodColumn >= 0 && !strings.Contains(previousText, "illustrative") {
				headers = candidate
			}
			continue
		}
		pathColumn, methodColumn := -1, -1
		for index, header := range headers {
			switch header {
			case "endpoint", "path", "route", "api route":
				pathColumn = index
			case "method", "methods":
				methodColumn = index
			}
		}
		if pathColumn < 0 || methodColumn < 0 || pathColumn >= len(cells) || methodColumn >= len(cells) {
			continue
		}
		pathCell := strings.TrimSpace(cells[pathColumn])
		if len(pathCell) < 3 || pathCell[0] != '`' || pathCell[len(pathCell)-1] != '`' {
			continue
		}
		path := strings.ReplaceAll(pathCell[1:len(pathCell)-1], "{api_version}", apiVersion)
		paths := []string{path}
		if strings.HasPrefix(path, "{base}") {
			if len(path) > len("{base}") && path[len("{base}")] != '/' {
				continue
			}
			paths = make([]string, 0, len(options.BaseRoutes))
			suffix := strings.TrimPrefix(path, "{base}")
			if strings.Contains(suffix, "{base}") {
				continue
			}
			for _, base := range options.BaseRoutes {
				if !strings.HasPrefix(base, "/") {
					continue
				}
				base = strings.TrimSuffix(base, "/")
				paths = append(paths, base+suffix)
			}
		} else if !strings.HasPrefix(path, "/") {
			continue
		}
		methodCell := strings.ToUpper(strings.TrimSpace(cells[methodColumn]))
		description := strings.Join(cells, " ")
		if sectionOptional && templateRouteCondition(description) == "" {
			if sectionCondition == "" {
				continue
			}
			description += " when `" + sectionCondition + "` is true"
		}
		if methodCell == "ALL" {
			if !strings.HasSuffix(path, "/*") {
				continue
			}
			for _, expandedPath := range paths {
				if templateRouteEnabled(expandedPath, description, options) {
					prefixes = append(prefixes, strings.TrimSuffix(expandedPath, "*"))
				}
			}
			continue
		}
		methods := strings.FieldsFunc(methodCell, func(char rune) bool { return char == '/' || char == ',' })
		if len(methods) == 0 {
			continue
		}
		validMethods := true
		for index := range methods {
			methods[index] = strings.TrimSpace(methods[index])
			if !isTemplateHTTPMethod(methods[index]) {
				validMethods = false
				break
			}
		}
		if !validMethods {
			continue
		}
		for _, expandedPath := range paths {
			if !templateRouteEnabled(expandedPath, description, options) {
				continue
			}
			pathOptions := []string{expandedPath}
			if open := strings.Index(expandedPath, "["); open >= 0 {
				close := strings.Index(expandedPath[open:], "]")
				if close >= 0 {
					close += open
					pathOptions = []string{expandedPath[:open] + expandedPath[close+1:], expandedPath[:open] + expandedPath[open+1:close]}
				}
			}
			for _, method := range methods {
				for _, pathOption := range pathOptions {
					routes[projectAPIRoute{method: method, path: pathOption}] = true
				}
			}
		}
	}
	return routes, prefixes
}

func markdownFenceLength(line string, character byte) int {
	length := 0
	for length < len(line) && line[length] == character {
		length++
	}
	return length
}

func isTemplateHTTPMethod(method string) bool {
	switch method {
	case http.MethodGet, http.MethodHead, http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete, http.MethodOptions:
		return true
	default:
		return false
	}
}

func parseProjectAPIRoutes(idea string) []projectAPIRoute {
	lines := strings.Split(idea, "\n")
	start, end := -1, len(lines)
	for i, line := range lines {
		if strings.TrimSpace(line) == "### API routes" {
			start = i + 1
			continue
		}
		if start >= 0 && (strings.HasPrefix(strings.TrimSpace(line), "### ") || strings.HasPrefix(strings.TrimSpace(line), "## ")) {
			end = i
			break
		}
	}
	if start < 0 {
		return nil
	}
	var headers []string
	var routes []projectAPIRoute
	for _, line := range lines[start:end] {
		if !strings.HasPrefix(strings.TrimSpace(line), "|") {
			continue
		}
		cells := splitMarkdownTableCells(strings.TrimSpace(line))
		if len(headers) == 0 {
			headers = make([]string, len(cells))
			for i, cell := range cells {
				headers[i] = strings.ToLower(strings.TrimSpace(cell))
			}
			continue
		}
		if strings.HasPrefix(strings.TrimSpace(cells[0]), "-") {
			continue
		}
		methodCol, pathCol := -1, -1
		for i, header := range headers {
			if header == "method" || header == "methods" {
				methodCol = i
			}
			if header == "path" || header == "route" || header == "endpoint" || header == "api route" {
				pathCol = i
			}
		}
		if methodCol < 0 || pathCol < 0 || methodCol >= len(cells) || pathCol >= len(cells) {
			continue
		}
		method, path := strings.TrimSpace(cells[methodCol]), strings.TrimSpace(cells[pathCol])
		if len(path) < 3 || path[0] != '`' || path[len(path)-1] != '`' {
			continue
		}
		path = path[1 : len(path)-1]
		for _, part := range strings.FieldsFunc(method, func(r rune) bool { return r == '/' || r == ',' }) {
			routes = append(routes, projectAPIRoute{strings.TrimSpace(part), path})
		}
	}
	return routes
}

func parseProjectPageRoutes(idea string) []projectAPIRoute {
	lines := strings.Split(idea, "\n")
	start, end := -1, len(lines)
	for i, line := range lines {
		if strings.TrimSpace(line) == "### Page routes" {
			start = i + 1
			continue
		}
		if start >= 0 && (strings.HasPrefix(strings.TrimSpace(line), "### ") || strings.HasPrefix(strings.TrimSpace(line), "## ")) {
			end = i
			break
		}
	}
	if start < 0 {
		return nil
	}
	var headers []string
	var routes []projectAPIRoute
	for _, line := range lines[start:end] {
		if !strings.HasPrefix(strings.TrimSpace(line), "|") {
			continue
		}
		cells := splitMarkdownTableCells(strings.TrimSpace(line))
		if len(headers) == 0 {
			headers = make([]string, len(cells))
			for i, cell := range cells {
				headers[i] = strings.ToLower(strings.TrimSpace(cell))
			}
			continue
		}
		methodCol, pathCol := -1, -1
		for i, header := range headers {
			if header == "method" || header == "methods" {
				methodCol = i
			}
			if header == "path" || header == "route" || header == "endpoint" || header == "api route" {
				pathCol = i
			}
		}
		if methodCol < 0 || pathCol < 0 || methodCol >= len(cells) || pathCol >= len(cells) {
			continue
		}
		method, path := strings.TrimSpace(cells[methodCol]), strings.TrimSpace(cells[pathCol])
		if strings.HasPrefix(method, "-") || len(path) < 3 || path[0] != '`' || path[len(path)-1] != '`' {
			continue
		}
		routes = append(routes, projectAPIRoute{method: strings.ToUpper(method), path: path[1 : len(path)-1]})
	}
	return routes
}

func sampleRoutePath(pattern string) string {
	path := strings.ReplaceAll(pattern, "/*", "/invalid..example")
	for {
		start := strings.IndexByte(path, '{')
		if start < 0 {
			return path
		}
		end := strings.IndexByte(path[start:], '}')
		if end < 0 {
			return path
		}
		path = path[:start] + "test-id" + path[start+end+1:]
	}
}
