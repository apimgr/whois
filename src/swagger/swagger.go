// Package swagger generates the OpenAPI 3.0 specification and serves the
// Swagger UI for caswhois (AI.md PART 3, PART 14).
package swagger

import (
	_ "embed"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
)

//go:embed openapi.json
var openAPISnapshot []byte

// OpenAPISpec represents the OpenAPI 3.0 specification structure.
type OpenAPISpec struct {
	OpenAPI    string              `json:"openapi"`
	Info       OpenAPIInfo         `json:"info"`
	Servers    []OpenAPIServer     `json:"servers"`
	Paths      map[string]PathItem `json:"paths"`
	Components Components          `json:"components,omitempty"`
}

// OpenAPIInfo holds API metadata.
type OpenAPIInfo struct {
	Title       string         `json:"title"`
	Description string         `json:"description"`
	Version     string         `json:"version"`
	Contact     OpenAPIContact `json:"contact,omitempty"`
	License     OpenAPILicense `json:"license,omitempty"`
}

// OpenAPIContact holds contact information.
type OpenAPIContact struct {
	Name  string `json:"name,omitempty"`
	Email string `json:"email,omitempty"`
	URL   string `json:"url,omitempty"`
}

// OpenAPILicense holds license information.
type OpenAPILicense struct {
	Name string `json:"name"`
	URL  string `json:"url,omitempty"`
}

// OpenAPIServer defines a server endpoint.
type OpenAPIServer struct {
	URL         string `json:"url"`
	Description string `json:"description,omitempty"`
}

// PathItem describes operations on a single path.
type PathItem struct {
	Get    *Operation `json:"get,omitempty"`
	Post   *Operation `json:"post,omitempty"`
	Put    *Operation `json:"put,omitempty"`
	Patch  *Operation `json:"patch,omitempty"`
	Delete *Operation `json:"delete,omitempty"`
}

// Operation describes a single API operation.
type Operation struct {
	Summary     string              `json:"summary"`
	Description string              `json:"description,omitempty"`
	OperationID string              `json:"operationId,omitempty"`
	Tags        []string            `json:"tags,omitempty"`
	Parameters  []Parameter         `json:"parameters,omitempty"`
	RequestBody *RequestBody        `json:"requestBody,omitempty"`
	Responses   map[string]Response `json:"responses"`
	Security    []SecurityReq       `json:"security,omitempty"`
}

// Parameter describes an API parameter.
type Parameter struct {
	Name        string `json:"name"`
	In          string `json:"in"`
	Description string `json:"description,omitempty"`
	Required    bool   `json:"required,omitempty"`
	Schema      Schema `json:"schema"`
}

// RequestBody describes a request body.
type RequestBody struct {
	Description string               `json:"description,omitempty"`
	Required    bool                 `json:"required,omitempty"`
	Content     map[string]MediaType `json:"content"`
}

// Response describes an API response.
type Response struct {
	Description string               `json:"description"`
	Content     map[string]MediaType `json:"content,omitempty"`
}

// MediaType describes a media type response.
type MediaType struct {
	Schema Schema `json:"schema"`
}

// Schema describes a JSON schema.
type Schema struct {
	Type                 string            `json:"type,omitempty"`
	Format               string            `json:"format,omitempty"`
	Items                *Schema           `json:"items,omitempty"`
	Properties           map[string]Schema `json:"properties,omitempty"`
	AdditionalProperties *Schema           `json:"additionalProperties,omitempty"`
	Required             []string          `json:"required,omitempty"`
	Ref                  string            `json:"$ref,omitempty"`
}

// SecurityReq defines a security requirement.
type SecurityReq map[string][]string

// Components holds reusable components.
type Components struct {
	SecuritySchemes map[string]SecurityScheme `json:"securitySchemes,omitempty"`
	Schemas         map[string]Schema         `json:"schemas,omitempty"`
}

// SecurityScheme defines an authentication scheme.
type SecurityScheme struct {
	Type         string `json:"type"`
	Scheme       string `json:"scheme,omitempty"`
	BearerFormat string `json:"bearerFormat,omitempty"`
	Description  string `json:"description,omitempty"`
}

// WriteJSONFromRoutes serves an OpenAPI document built from the server's
// registered route contract.
func WriteJSONFromRoutes(w http.ResponseWriter, baseURL, version, apiBase string, routes []Route) {
	spec, err := RuntimeSpec(baseURL, version, apiBase, routes)
	if err != nil {
		http.Error(w, `{"ok":false,"error":"INTERNAL_ERROR","message":"Failed to generate spec"}`, http.StatusInternalServerError)
		return
	}
	WriteJSONSpec(w, spec, baseURL, version)
}

// WriteJSONSpec serves a startup-filtered spec with the current request's public URL.
func WriteJSONSpec(w http.ResponseWriter, spec OpenAPISpec, baseURL, version string) {
	spec.Info.Version = version
	spec.Servers = []OpenAPIServer{{URL: baseURL, Description: "Current server"}}
	data, err := json.MarshalIndent(spec, "", "  ")
	if err != nil {
		http.Error(w, `{"ok":false,"error":"INTERNAL_ERROR","message":"Failed to generate spec"}`, http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(data)
	_, _ = w.Write([]byte("\n"))
}

// RuntimeSpec filters the embedded API snapshot to operations mounted by this server.
func RuntimeSpec(baseURL, version, apiBase string, routes []Route) (OpenAPISpec, error) {
	var spec OpenAPISpec
	if err := json.Unmarshal(openAPISnapshot, &spec); err != nil {
		return OpenAPISpec{}, fmt.Errorf("decode embedded OpenAPI snapshot: %w", err)
	}
	allowed := make(map[string]Route, len(routes))
	for _, route := range routes {
		if !route.Internal && route.Auth != "service" {
			allowed[route.OperationID] = route
		}
	}
	filteredPaths := make(map[string]PathItem, len(spec.Paths))
	for path, item := range spec.Paths {
		item.Get = mountedOperation(item.Get, allowed)
		item.Post = mountedOperation(item.Post, allowed)
		item.Put = mountedOperation(item.Put, allowed)
		item.Patch = mountedOperation(item.Patch, allowed)
		item.Delete = mountedOperation(item.Delete, allowed)
		if item.Get == nil && item.Post == nil && item.Put == nil && item.Patch == nil && item.Delete == nil {
			continue
		}
		if path == "/api/v1" && apiBase != "/api/v1" {
			path = strings.TrimRight(apiBase, "/")
		} else if strings.HasPrefix(path, "/api/v1/") && apiBase != "/api/v1" {
			path = strings.TrimRight(apiBase, "/") + strings.TrimPrefix(path, "/api/v1")
		}
		filteredPaths[path] = item
	}
	spec.Paths = filteredPaths
	return spec, nil
}

func mountedOperation(operation *Operation, allowed map[string]Route) *Operation {
	if operation == nil {
		return nil
	}
	route, exists := allowed[operation.OperationID]
	if !exists {
		return nil
	}
	operation.Security = nil
	if route.Auth == "owner" || route.Auth == "token" || route.Auth == "operator" {
		operation.Security = []SecurityReq{{"bearerAuth": {}}}
	}
	return operation
}

// WriteUI writes the Swagger UI HTML page.
// Route: /server/docs/swagger (AI.md PART 14).
func WriteUI(w http.ResponseWriter, baseURL string) {
	html := fmt.Sprintf(`<!DOCTYPE html>
<html lang="en" data-theme="dark">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>caswhois API - Swagger UI</title>
  <link rel="stylesheet" href="https://cdn.jsdelivr.net/npm/swagger-ui-dist@5.18.2/swagger-ui.css" integrity="sha384-nF9R21t+/xRDFn2V5S2VvFbX12Xw2PPqNxvBwgKBWHqYcPLp6mGlnWWTJWqJfuXK" crossorigin="anonymous">
  <style>
%s
  </style>
</head>
<body>
  <div id="swagger-ui"></div>
  <script src="https://cdn.jsdelivr.net/npm/swagger-ui-dist@5.18.2/swagger-ui-bundle.js" integrity="sha384-lSvdQYfIpnJDyDnX5F0v4Teb2k5jnMMRZLGkAVsR4WO9RRg0VQCqjsT8D9wpJZ0i" crossorigin="anonymous"></script>
  <script>
    const ui = SwaggerUIBundle({
      url: "%s/api/swagger",
      dom_id: "#swagger-ui",
      deepLinking: true,
      presets: [SwaggerUIBundle.presets.apis, SwaggerUIBundle.SwaggerUIStandalonePreset],
      layout: "StandaloneLayout"
    });
  </script>
</body>
</html>
`, ThemeCSS(ThemeDark), baseURL)

	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = fmt.Fprint(w, html)
}
