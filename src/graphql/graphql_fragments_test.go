package graphql

import (
	"context"
	"strings"
	"testing"
)

func TestIsIntrospectionQueryIgnoresStringsAndComments(t *testing.T) {
	for _, query := range []string{
		`query($label: String = "__schema") { about }`,
		`{ about } # __type`,
		`{ about(value: "__type") }`,
	} {
		if IsIntrospectionQuery(query) {
			t.Errorf("ordinary query was classified as introspection: %s", query)
		}
	}
	if !IsIntrospectionQuery(`{ __schema { types { name } } }`) {
		t.Fatal("__schema query was not classified as introspection")
	}
	if !IsIntrospectionQuery(`{ __type(name: "Health") { name } }`) {
		t.Fatal("__type query was not classified as introspection")
	}
}

func TestGraphQLSchemaFieldResultTypeResolvesNestedSelections(t *testing.T) {
	schema, _ := buildIntrospectionSchema(ProjectResolvers{})["__schema"].(map[string]interface{})
	entries, _ := schema["types"].([]map[string]interface{})
	types := make(map[string]map[string]interface{}, len(entries))
	for _, entry := range entries {
		types[entry["name"].(string)] = entry
	}
	if got := graphQLSchemaFieldResultType("Query", "health", types); got != "Health" {
		t.Fatalf("Query.health result type = %q, want Health", got)
	}
}

func TestExecuteExpandsNamedAndInlineFragments(t *testing.T) {
	tests := []struct {
		name  string
		query string
	}{
		{
			name: "named",
			query: `query HealthQuery { health { ...HealthFields } }
fragment HealthFields on Health { status version }`,
		},
		{
			name:  "inline",
			query: `{ health { ... on Health { status version } } }`,
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			response := Execute(context.Background(), GraphQLRequest{Query: test.query}, HealthInfo{Status: "ok", Version: "1.0.0"}, StatsInfo{}, nil)
			if len(response.Errors) != 0 {
				t.Fatalf("query returned errors: %+v", response.Errors)
			}
			health, ok := response.Data.(map[string]interface{})["health"].(map[string]interface{})
			if !ok || health["status"] != "ok" || health["version"] != "1.0.0" {
				t.Fatalf("health selection = %#v", response.Data)
			}
		})
	}
}

func TestExecuteAppliesDirectivesToFragmentSpreads(t *testing.T) {
	query := `query HealthQuery($includeVersion: Boolean!) {
  health {
    ...HealthFields @include(if: $includeVersion)
  }
}
fragment HealthFields on Health { status version }`
	response := Execute(context.Background(), GraphQLRequest{
		Query:     query,
		Variables: map[string]interface{}{"includeVersion": false},
	}, HealthInfo{Status: "ok", Version: "1.0.0"}, StatsInfo{}, nil)
	if len(response.Errors) != 0 {
		t.Fatalf("query returned errors: %+v", response.Errors)
	}
	data, ok := response.Data.(map[string]interface{})["health"].(map[string]interface{})
	if !ok || len(data) != 0 {
		t.Fatalf("excluded fragment selection = %#v", response.Data)
	}
}

func TestExecuteAppliesSkipAndIncludeToFields(t *testing.T) {
	response := Execute(context.Background(), GraphQLRequest{
		Query: `query HealthQuery($includeVersion: Boolean!) { health {
  status @skip(if: true)
  version @include(if: $includeVersion)
} }`,
		Variables: map[string]interface{}{"includeVersion": true},
	}, HealthInfo{Status: "ok", Version: "1.0.0"}, StatsInfo{}, nil)
	if len(response.Errors) != 0 {
		t.Fatalf("query returned errors: %+v", response.Errors)
	}
	health, ok := response.Data.(map[string]interface{})["health"].(map[string]interface{})
	if !ok || len(health) != 1 || health["version"] != "1.0.0" {
		t.Fatalf("conditional health selection = %#v", response.Data)
	}
}

func TestExecuteSelectsOperationByName(t *testing.T) {
	query := `query StatsOperation { stats { uptime } }
query HealthOperation { health { status } }`
	response := Execute(context.Background(), GraphQLRequest{
		Query:         query,
		OperationName: "HealthOperation",
	}, HealthInfo{Status: "ok"}, StatsInfo{Uptime: "1h"}, nil)
	if len(response.Errors) != 0 {
		t.Fatalf("selected operation returned errors: %+v", response.Errors)
	}
	data, ok := response.Data.(map[string]interface{})["health"].(map[string]interface{})
	if !ok || data["status"] != "ok" {
		t.Fatalf("selected operation data = %#v", response.Data)
	}
}

func TestExecuteRequiresOperationNameForMultipleOperations(t *testing.T) {
	query := `query First { health { status } }
query Second { stats { uptime } }`
	response := Execute(context.Background(), GraphQLRequest{Query: query}, HealthInfo{}, StatsInfo{}, nil)
	if len(response.Errors) != 1 || !strings.Contains(response.Errors[0].Message, "operationName is required") {
		t.Fatalf("multiple-operation response = %+v", response)
	}
}

func TestExecuteRejectsUnknownFragmentTypeConditions(t *testing.T) {
	response := Execute(context.Background(), GraphQLRequest{
		Query: `{ health { ... on MissingType { status } } }`,
	}, HealthInfo{}, StatsInfo{}, nil)
	if len(response.Errors) != 1 || !strings.Contains(response.Errors[0].Message, "MissingType") {
		t.Fatalf("fragment type-condition response = %+v", response)
	}
}

func TestExecuteRejectsIncompatibleFragmentTypeConditions(t *testing.T) {
	queries := []string{
		`{ health { ... on Stats { uptime } } }`,
		`{ health { ...StatsFields } }
fragment StatsFields on Stats { uptime }`,
	}
	for _, query := range queries {
		response := Execute(context.Background(), GraphQLRequest{Query: query}, HealthInfo{}, StatsInfo{}, nil)
		if len(response.Errors) != 1 || !strings.Contains(response.Errors[0].Message, "incompatible with parent type") {
			t.Errorf("incompatible fragment response = %+v", response)
		}
	}
}

func TestExecuteValidatesFieldsArgumentsAndSelections(t *testing.T) {
	tests := []struct {
		name    string
		query   string
		message string
	}{
		{name: "unknown nested field", query: `{ health { missingField } }`, message: `unknown field "missingField"`},
		{name: "missing required argument", query: `{ whoisLookup { query } }`, message: `requires argument "query"`},
		{name: "unknown argument", query: `{ health { status(unused: true) } }`, message: `unknown argument "unused"`},
		{name: "missing object selection", query: `{ health }`, message: `requires a selection set`},
		{name: "scalar selection", query: `{ health { status { value } } }`, message: `does not accept a selection set`},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			response := Execute(context.Background(), GraphQLRequest{Query: test.query}, HealthInfo{}, StatsInfo{}, nil)
			if len(response.Errors) != 1 || !strings.Contains(response.Errors[0].Message, test.message) {
				t.Fatalf("validation response = %+v, want error containing %q", response, test.message)
			}
		})
	}
}

func TestGraphQLVariableLocationCompatibility(t *testing.T) {
	tests := []struct {
		name          string
		query         string
		variables     map[string]interface{}
		wantErrorText string
	}{
		{
			name:      "matching non-null argument",
			query:     `query($value: String!) { whoisLookup(query: $value) { query } }`,
			variables: map[string]interface{}{"value": "example.com"},
		},
		{
			name:          "mismatched named type",
			query:         `query($value: Int!) { whoisLookup(query: $value) { query } }`,
			variables:     map[string]interface{}{"value": 42},
			wantErrorText: `incompatible with location type String!`,
		},
		{
			name:          "nullable variable at non-null directive location",
			query:         `query($value: String) { health { status @include(if: $value) } }`,
			variables:     map[string]interface{}{"value": "yes"},
			wantErrorText: `incompatible with location type Boolean!`,
		},
		{
			name:      "non-null default permits nullable declaration",
			query:     `query($value: String = "example.com") { whoisLookup(query: $value) { query } }`,
			variables: map[string]interface{}{},
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			declarations := graphQLVariableDeclarations(test.query, test.variables)
			if err := validateGraphQLVariables(test.query, test.variables); err != nil {
				t.Fatalf("variable validation failed before location check: %v", err)
			}
			err := validateGraphQLVariableLocations(test.query, test.variables, declarations, ProjectResolvers{})
			if test.wantErrorText == "" {
				if err != nil {
					t.Fatalf("variable location validation failed: %v", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), test.wantErrorText) {
				t.Fatalf("variable location error = %v, want %q", err, test.wantErrorText)
			}
		})
	}
}

func TestGraphQLIntAndIDInputCoercion(t *testing.T) {
	tests := []struct {
		name    string
		value   interface{}
		typeRef interface{}
		wantErr bool
	}{
		{name: "minimum Int", value: int64(-2147483648), typeRef: scalar("Int")},
		{name: "maximum Int", value: float64(2147483647), typeRef: scalar("Int")},
		{name: "Int below range", value: int64(-2147483649), typeRef: scalar("Int"), wantErr: true},
		{name: "Int above range", value: float64(2147483648), typeRef: scalar("Int"), wantErr: true},
		{name: "fractional Int", value: float64(1.5), typeRef: scalar("Int"), wantErr: true},
		{name: "string ID", value: "42", typeRef: scalar("ID")},
		{name: "integer ID", value: int64(42), typeRef: scalar("ID")},
		{name: "large integer ID", value: int64(2147483648), typeRef: scalar("ID")},
		{name: "fractional ID", value: float64(42.5), typeRef: scalar("ID"), wantErr: true},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			err := validateGraphQLInput(test.value, test.typeRef)
			if (err != nil) != test.wantErr {
				t.Fatalf("validateGraphQLInput(%v) error = %v, wantErr %t", test.value, err, test.wantErr)
			}
		})
	}
}

func TestExecuteValidatesIntrospectionSelections(t *testing.T) {
	tests := []struct {
		name    string
		query   string
		message string
	}{
		{name: "unknown field", query: `{ __schema { missing } }`, message: `unknown field "missing"`},
		{name: "object requires selection", query: `{ __schema { types } }`, message: `requires a selection set`},
		{name: "scalar rejects selection", query: `{ __schema { types { name { value } } } }`, message: `does not accept a selection set`},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			response := Execute(context.Background(), GraphQLRequest{Query: test.query}, HealthInfo{}, StatsInfo{}, nil)
			if len(response.Errors) != 1 || !strings.Contains(response.Errors[0].Message, test.message) {
				t.Fatalf("introspection response = %+v, want error containing %q", response, test.message)
			}
		})
	}
}

func TestExecuteProjectsAliasedIntrospectionRoot(t *testing.T) {
	response := Execute(context.Background(), GraphQLRequest{
		Query: `{ introspection: __schema { queryType { name } } }`,
	}, HealthInfo{}, StatsInfo{}, nil)
	if len(response.Errors) != 0 {
		t.Fatalf("introspection returned errors: %+v", response.Errors)
	}
	data, ok := response.Data.(map[string]interface{})["introspection"].(map[string]interface{})
	queryType, queryTypeOK := data["queryType"].(map[string]interface{})
	if !ok || !queryTypeOK || queryType["name"] != "Query" {
		t.Fatalf("aliased introspection data = %#v", response.Data)
	}
}

func TestExecuteLooksUpNamedIntrospectionTypes(t *testing.T) {
	response := Execute(context.Background(), GraphQLRequest{
		Query: `{ __type(name: "Health") { name kind fields { name } } }`,
	}, HealthInfo{}, StatsInfo{}, nil)
	if len(response.Errors) != 0 {
		t.Fatalf("type introspection returned errors: %+v", response.Errors)
	}
	typeInfo, ok := response.Data.(map[string]interface{})["__type"].(map[string]interface{})
	if !ok || typeInfo["name"] != "Health" || typeInfo["kind"] != "OBJECT" {
		t.Fatalf("named type introspection data = %#v", response.Data)
	}
	missing := Execute(context.Background(), GraphQLRequest{
		Query: `{ __type(name: "Missing") { name } }`,
	}, HealthInfo{}, StatsInfo{}, nil)
	if len(missing.Errors) != 0 || missing.Data.(map[string]interface{})["__type"] != nil {
		t.Fatalf("missing type introspection = %+v", missing)
	}
}

func TestExecuteSupportsStandardTypeIntrospectionFields(t *testing.T) {
	response := Execute(context.Background(), GraphQLRequest{
		Query: `{ __schema { queryType { kind name fields { name isDeprecated type { kind name } } } }
		__type(name: "WhoisRecord") {
			name description specifiedByURL isOneOf interfaces { name }
			fields(includeDeprecated: true) {
				name isDeprecated deprecationReason type { kind name ofType { kind name } }
			}
			enumValues(includeDeprecated: true) { name }
			inputFields(includeDeprecated: true) { name }
		} }`,
	}, HealthInfo{}, StatsInfo{}, nil)
	if len(response.Errors) != 0 {
		t.Fatalf("standard type introspection returned errors: %+v", response.Errors)
	}
	typeInfo, ok := response.Data.(map[string]interface{})["__type"].(map[string]interface{})
	if !ok || typeInfo["name"] != "WhoisRecord" || typeInfo["isOneOf"] != nil {
		t.Fatalf("standard type introspection data = %#v", response.Data)
	}
	schema, ok := response.Data.(map[string]interface{})["__schema"].(map[string]interface{})
	queryType, queryTypeOK := schema["queryType"].(map[string]interface{})
	if !ok || !queryTypeOK || queryType["kind"] != "OBJECT" || queryType["name"] != "Query" {
		t.Fatalf("query type introspection data = %#v", schema)
	}
	fields, ok := typeInfo["fields"].([]interface{})
	if !ok || len(fields) == 0 {
		t.Fatalf("type fields introspection = %#v", typeInfo["fields"])
	}
}

func TestExecuteIntrospectsBuiltInDirectivesAndEnums(t *testing.T) {
	response := Execute(context.Background(), GraphQLRequest{
		Query: `{ __schema { directives { name isRepeatable locations args { name defaultValue type { kind name ofType { kind name } } } } }
		__type(name: "__TypeKind") { kind enumValues { name isDeprecated } } }`,
	}, HealthInfo{}, StatsInfo{}, nil)
	if len(response.Errors) != 0 {
		t.Fatalf("directive and enum introspection returned errors: %+v", response.Errors)
	}
	data := response.Data.(map[string]interface{})
	directives, ok := data["__schema"].(map[string]interface{})["directives"].([]interface{})
	if !ok || len(directives) < 5 {
		t.Fatalf("introspected directives = %#v", data["__schema"])
	}
	typeInfo, ok := data["__type"].(map[string]interface{})
	values, valuesOK := typeInfo["enumValues"].([]interface{})
	if !ok || typeInfo["kind"] != "ENUM" || !valuesOK || len(values) != 8 {
		t.Fatalf("introspected enum type = %#v", data["__type"])
	}
}

func TestExecuteRejectsInvalidIntrospectionFieldArguments(t *testing.T) {
	response := Execute(context.Background(), GraphQLRequest{
		Query: `{ __type(name: "WhoisRecord") { fields(unexpected: true) { name } } }`,
	}, HealthInfo{}, StatsInfo{}, nil)
	if len(response.Errors) != 1 || !strings.Contains(response.Errors[0].Message, "does not accept these arguments") {
		t.Fatalf("invalid introspection arguments response = %+v", response)
	}
}

func TestExecuteCombinesIntrospectionAndDataRootFields(t *testing.T) {
	response := Execute(context.Background(), GraphQLRequest{
		Query: `{ health { status } __schema { queryType { name } } }`,
	}, HealthInfo{Status: "ok"}, StatsInfo{}, nil)
	if len(response.Errors) != 0 {
		t.Fatalf("mixed query returned errors: %+v", response.Errors)
	}
	data, ok := response.Data.(map[string]interface{})
	health, healthOK := data["health"].(map[string]interface{})
	if !ok || !healthOK || health["status"] != "ok" || data["__schema"] == nil {
		t.Fatalf("mixed query data = %#v", response.Data)
	}
}
