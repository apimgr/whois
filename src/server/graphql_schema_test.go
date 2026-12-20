package server

import (
	"os"
	"strings"
	"testing"

	"github.com/apimgr/whois/src/graphql"
	"github.com/apimgr/whois/src/swagger"
)

func TestGraphQLSchemaSnapshot(t *testing.T) {
	if generated := GraphQLSchemaSDL(); generated != graphql.SchemaSnapshot {
		t.Fatal("generated GraphQL schema differs from the embedded snapshot")
	}
}

func TestProjectGraphQLFieldsAreInSchemaSnapshot(t *testing.T) {
	idea, err := os.ReadFile("../../IDEA.md")
	if err != nil {
		t.Fatalf("read IDEA.md: %v", err)
	}
	queryStart := strings.Index(graphql.SchemaSnapshot, "type Query {\n")
	if queryStart < 0 {
		t.Fatal("schema snapshot has no Query type")
	}
	queryEnd := strings.Index(graphql.SchemaSnapshot[queryStart:], "\n}")
	if queryEnd < 0 {
		t.Fatal("schema snapshot Query type is unterminated")
	}
	query := graphql.SchemaSnapshot[queryStart : queryStart+queryEnd]
	fields := projectGraphQLFields(string(idea))
	if len(fields) == 0 {
		t.Fatal("IDEA.md API routes declare no GraphQL fields")
	}
	for _, field := range fields {
		if !strings.Contains(query, "\n  "+field+"(") && !strings.Contains(query, "\n  "+field+":") {
			t.Errorf("IDEA.md GraphQL field %q is missing from the schema snapshot", field)
		}
	}
}

func TestGraphQLMapSchemaUsesSortedKeyValueEntries(t *testing.T) {
	objects := make(map[string]graphql.PublicReadObjectSchema)
	valueSchema := swagger.Schema{Type: "string"}
	result := graphQLOpenAPIType(swagger.Schema{
		Type:                 "object",
		AdditionalProperties: &valueSchema,
	}, "Labels", objects)
	if result.Kind != "LIST" || result.OfType == nil || result.OfType.Kind != "OBJECT" || result.OfType.Name != "LabelsEntry" {
		t.Fatalf("map GraphQL type = %+v, want a list of LabelsEntry objects", result)
	}
	entry, exists := objects["LabelsEntry"]
	if !exists || len(entry.Fields) != 2 || entry.Fields[0].Name != "key" || entry.Fields[1].Name != "value" {
		t.Fatalf("map entry fields = %+v, want key and value", entry.Fields)
	}
	if entry.Fields[0].Type.Kind != "NON_NULL" || entry.Fields[0].Type.OfType == nil || entry.Fields[0].Type.OfType.Name != "String" {
		t.Fatalf("map entry key type = %+v, want String!", entry.Fields[0].Type)
	}
	data := graphQLMapData(map[string]interface{}{"z": "last", "a": "first"}, swagger.Schema{
		Type:                 "object",
		AdditionalProperties: &valueSchema,
	})
	entries, ok := data.([]interface{})
	if !ok || len(entries) != 2 {
		t.Fatalf("map runtime value = %#v, want two entries", data)
	}
	first, ok := entries[0].(map[string]interface{})
	if !ok || first["key"] != "a" || first["value"] != "first" {
		t.Fatalf("first map entry = %#v, want key a and value first", entries[0])
	}
}

func TestGraphQLExcludesStatefulAndDocumentReads(t *testing.T) {
	contact := swagger.Route{Method: "GET", Path: "/api/v1/server/contact", Auth: "none", Listed: true}
	if publicGraphQLRoute(contact) {
		t.Fatal("stateful contact read must not become a GraphQL field")
	}
	openAPI := swagger.Route{Method: "GET", Path: "/api/swagger", Auth: "none", Listed: false}
	if publicGraphQLRoute(openAPI) {
		t.Fatal("OpenAPI document must not become a GraphQL field")
	}
	redirect := swagger.Route{Method: "GET", Path: "/api/v1/server/legacy", Auth: "none", Listed: true, SuccessStatus: 308}
	if publicGraphQLRoute(redirect) {
		t.Fatal("redirect-only read must not become a GraphQL field")
	}
	preferences := swagger.Route{Method: "GET", Path: "/api/v1/server/preferences/sync", Auth: "none", Listed: true}
	if publicGraphQLRoute(preferences) {
		t.Fatal("personalized preference read must not become a GraphQL field")
	}
	preferenceImport := swagger.Route{Method: "GET", Path: "/api/v1/server/preferences/sync/import", Auth: "none", Listed: true}
	if publicGraphQLRoute(preferenceImport) {
		t.Fatal("cookie-writing preference import must not become a GraphQL field")
	}
	health := swagger.Route{Method: "GET", Path: "/api/v1/server/healthz", Auth: "none", Listed: true}
	if publicGraphQLRoute(health) {
		t.Fatal("health aliases must collapse into the single health field")
	}
	healthText := swagger.Route{Method: "GET", Path: "/api/v1/server/healthz.txt", Auth: "none", Listed: true}
	if publicGraphQLRoute(healthText) {
		t.Fatal("plain-text health endpoint must not become a JSON GraphQL field")
	}
	schemaSDL := GraphQLSchemaSDL()
	queryStart := strings.Index(schemaSDL, "type Query {\n")
	if queryStart < 0 {
		t.Fatal("generated GraphQL schema has no Query type")
	}
	queryEnd := strings.Index(schemaSDL[queryStart:], "\n}")
	if queryEnd < 0 {
		t.Fatal("generated GraphQL Query type is not closed")
	}
	querySchema := schemaSDL[queryStart : queryStart+queryEnd]
	if strings.Contains(querySchema, "\n  contact:") {
		t.Fatal("stateful contact read remains in the GraphQL Query type")
	}
	if strings.Contains(querySchema, "\n  getHealth:") {
		t.Fatal("health is duplicated by an operation-derived field")
	}
	if strings.Contains(schemaSDL, "value: JSON") {
		t.Fatal("map-valued public reads must expose typed entry values, not JSON scalars")
	}
}

func projectGraphQLFields(idea string) []string {
	inAPISection := false
	fieldColumn := -1
	var fields []string
	for _, line := range strings.Split(idea, "\n") {
		if strings.HasPrefix(line, "### ") {
			inAPISection = line == "### API routes"
			fieldColumn = -1
			continue
		}
		if !inAPISection || !strings.HasPrefix(line, "|") {
			continue
		}
		cells := strings.Split(line, "|")
		if fieldColumn < 0 {
			for index, cell := range cells {
				if strings.TrimSpace(cell) == "GraphQL field" {
					fieldColumn = index
				}
			}
			continue
		}
		if fieldColumn >= len(cells) || strings.Trim(strings.TrimSpace(cells[fieldColumn]), "-:") == "" {
			continue
		}
		value := strings.Trim(strings.TrimSpace(cells[fieldColumn]), "`")
		if value == "-" || value == "—" || value == "" || strings.HasPrefix(value, "---") {
			continue
		}
		name := strings.SplitN(value, "(", 2)[0]
		if name != "" {
			fields = append(fields, name)
		}
	}
	return fields
}
