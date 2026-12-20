package swagger

import (
	"net/http"
	"testing"
)

func TestBuildSpecFromRoutesUsesConfiguredVersion(t *testing.T) {
	routes := []Route{{Method: http.MethodGet, Path: "/api/v9/whois/{query}", OperationID: "whoisLookup", Summary: "WHOIS lookup", Listed: true, Response: APIResponseModel{}}}
	spec := BuildSpecFromRoutes("https://whois.example.test", "test", "/api/v9", routes)
	if _, ok := spec.Paths["/api/v9/whois/{query}"]; !ok {
		t.Fatal("configured API version is missing from the OpenAPI paths")
	}
	if got := spec.Paths["/api/v9/whois/{query}"].Get.OperationID; got != "whoisLookup" {
		t.Fatalf("generated operation ID = %q", got)
	}
}

func TestBuildSpecFromRoutesDescribesBinaryResponses(t *testing.T) {
	route := Route{Method: http.MethodGet, Path: "/api/v1/cli/binaries/{filename}", OperationID: "downloadCLIBinary", Summary: "Download CLI update", Auth: "none", Binary: "application/octet-stream", Response: APIResponseModel{}}
	spec := BuildSpecFromRoutes("https://whois.example.test", "test", "/api/v1", []Route{route})
	response := spec.Paths[route.Path].Get.Responses["200"]
	binary, exists := response.Content["application/octet-stream"]
	if !exists || binary.Schema.Type != "string" || binary.Schema.Format != "binary" {
		t.Fatalf("binary response = %+v, want application/octet-stream binary schema", response.Content)
	}
	if _, exists := response.Content["application/json"]; exists {
		t.Fatal("binary response is incorrectly described as a JSON envelope")
	}
}

func TestBuildSpecFromRoutesUsesPlainTextResponseType(t *testing.T) {
	route := Route{Method: http.MethodGet, Path: "/api/v1/server/healthz.txt", OperationID: "getHealthText", Summary: "Health check as plain text", Auth: "none", Listed: true, Response: "", ContentType: "text/plain"}
	spec := BuildSpecFromRoutes("https://whois.example.test", "test", "/api/v1", []Route{route})
	response := spec.Paths[route.Path].Get.Responses["200"]
	plainText, exists := response.Content["text/plain"]
	if !exists || plainText.Schema.Type != "string" || plainText.Schema.Format != "" {
		t.Fatalf("plain text response = %+v, want a text/plain string schema", response.Content)
	}
	if _, exists := response.Content["application/json"]; exists {
		t.Fatal("plain text response is incorrectly described as a JSON envelope")
	}
}

func TestRuntimeSpecUsesMountedRouteAuthentication(t *testing.T) {
	for _, test := range []struct {
		name       string
		auth       string
		wantBearer bool
	}{{name: "public", auth: "none"}, {name: "operator", auth: "operator", wantBearer: true}} {
		t.Run(test.name, func(t *testing.T) {
			spec, err := RuntimeSpec("https://whois.example.test", "test", "/api/v1", []Route{{OperationID: "downloadCLIBinary", Auth: test.auth}})
			if err != nil {
				t.Fatal(err)
			}
			operation := spec.Paths["/api/v1/cli/binaries/{filename}"].Get
			if operation == nil {
				t.Fatal("runtime spec omitted the CLI binary route")
			}
			if got := len(operation.Security) > 0; got != test.wantBearer {
				t.Fatalf("runtime security present = %t, want %t", got, test.wantBearer)
			}
		})
	}
}
