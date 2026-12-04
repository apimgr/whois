// Package graphql implements the GraphQL query engine for caswhois: request
// and response types, query execution, and resolvers (AI.md PART 3, PART 14).
package graphql

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"strings"

	"github.com/apimgr/whois/src/whois"
)

// GraphQLRequest represents a GraphQL query request.
type GraphQLRequest struct {
	Query         string                 `json:"query"`
	OperationName string                 `json:"operationName,omitempty"`
	Variables     map[string]interface{} `json:"variables,omitempty"`
}

// GraphQLResponse represents a GraphQL response.
type GraphQLResponse struct {
	Data   interface{}    `json:"data,omitempty"`
	Errors []GraphQLError `json:"errors,omitempty"`
}

// GraphQLError represents a GraphQL error.
type GraphQLError struct {
	Message    string                 `json:"message"`
	Locations  []Location             `json:"locations,omitempty"`
	Path       []string               `json:"path,omitempty"`
	Extensions map[string]interface{} `json:"extensions,omitempty"`
}

// Location represents a position in the query.
type Location struct {
	Line   int `json:"line"`
	Column int `json:"column"`
}

// HealthInfo holds the health data exposed to the "health" GraphQL query.
type HealthInfo struct {
	OK      bool
	Status  string
	Version string
	Uptime  string
	Data    map[string]interface{}
}

// StatsInfo mirrors the data object returned by the public stats route.
type StatsInfo struct {
	Cache  CacheStats
	Uptime string
}

type CacheStats struct {
	Hits      int64
	Misses    int64
	Size      int64
	Keys      int64
	Evictions int64
	HitRate   float64
}

// LookupFunc performs a WHOIS lookup for the "whois" GraphQL query. It is
// supplied by the caller so this package stays decoupled from the server.
type LookupFunc func(ctx context.Context, query string) (*whois.UnifiedResult, error)

type OwnerSearchFunc func(ctx context.Context, owner string, page, limit int) (interface{}, error)

type PublicReadResult struct {
	Data   interface{}
	Code   string
	Status int
	Err    error
}

type PublicReadFunc func(ctx context.Context, args map[string]interface{}) PublicReadResult

type PublicReadArgument struct {
	Name     string
	Type     string
	Required bool
	List     bool
}

type GraphQLTypeRef struct {
	Kind   string
	Name   string
	OfType *GraphQLTypeRef
}

type PublicReadFieldSchema struct {
	Name string
	Type GraphQLTypeRef
}

type PublicReadObjectSchema struct {
	Name   string
	Fields []PublicReadFieldSchema
}

type PublicReadSchema struct {
	Type  GraphQLTypeRef
	Types []PublicReadObjectSchema
}

type ProjectResolvers struct {
	OwnerSearch         OwnerSearchFunc
	WhoisServers        []map[string]interface{}
	PublicReads         map[string]PublicReadFunc
	PublicReadArguments map[string][]PublicReadArgument
	PublicReadSchemas   map[string]PublicReadSchema
}

// IsIntrospectionQuery reports whether the query requests schema introspection.
func IsIntrospectionQuery(query string) bool {
	for i := 0; i < len(query); {
		switch query[i] {
		case '#':
			for i < len(query) && query[i] != '\n' {
				i++
			}
		case '"':
			end, err := skipGraphQLString(query, i)
			if err != nil {
				return false
			}
			i = end
		default:
			if isGraphQLNameStart(query[i]) {
				name, next := readName(query, i)
				if name == "__schema" || name == "__type" {
					return true
				}
				i = next
			} else {
				i++
			}
		}
	}
	return false
}

// OperationType returns the selected operation type for a GraphQL document.
func OperationType(document, operationName string) (string, error) {
	_, operationType, err := selectGraphQLOperation(document, operationName)
	return operationType, err
}

// Execute runs the template GraphQL fields without project resolvers.
func Execute(ctx context.Context, req GraphQLRequest, health HealthInfo, stats StatsInfo, lookup LookupFunc) GraphQLResponse {
	return ExecuteWithProject(ctx, req, health, stats, lookup, ProjectResolvers{})
}

func ExecuteWithProject(ctx context.Context, req GraphQLRequest, health HealthInfo, stats StatsInfo, lookup LookupFunc, project ProjectResolvers) (response GraphQLResponse) {
	var selectedRoot *parsedRootField
	defer func() {
		if selectedRoot != nil && selectedRoot.selection != nil {
			response.Data = projectRootSelection(response.Data, *selectedRoot)
		}
	}()
	query := strings.TrimSpace(req.Query)
	operation, operationType, err := selectGraphQLOperation(query, req.OperationName)
	if err != nil {
		return executionError("", "BAD_REQUEST", http.StatusBadRequest, err.Error())
	}
	if operationType != "query" {
		return executionError("", "BAD_REQUEST", http.StatusBadRequest, "Only query operations are supported")
	}
	query = operation
	resolvedVariables := make(map[string]interface{}, len(req.Variables))
	for name, value := range req.Variables {
		resolvedVariables[name] = value
	}
	req.Variables = resolvedVariables
	if err := validateGraphQLVariables(query, req.Variables); err != nil {
		return executionError("", "BAD_REQUEST", http.StatusBadRequest, err.Error())
	}
	variableTypes := graphQLVariableDeclarations(query, req.Variables)
	if err := validateDirectiveVariableLocations(query, variableTypes); err != nil {
		return executionError("", "BAD_REQUEST", http.StatusBadRequest, err.Error())
	}
	query, err = expandFragments(query, req.Variables, project)
	if err != nil {
		return executionError("", "BAD_REQUEST", http.StatusBadRequest, err.Error())
	}
	if err := validateGraphQLVariableLocations(query, req.Variables, variableTypes, project); err != nil {
		return executionError("", "BAD_REQUEST", http.StatusBadRequest, err.Error())
	}
	if IsIntrospectionQuery(query) {
		data := buildIntrospectionSchema(project)
		roots, parseErr := parseRootFields(query, req.Variables)
		if parseErr != nil {
			return executionError("", "BAD_REQUEST", http.StatusBadRequest, parseErr.Error())
		}
		if err := validateIntrospectionSelections(roots); err != nil {
			return executionError("", "BAD_REQUEST", http.StatusBadRequest, err.Error())
		}
		var ordinaryRoots []parsedRootField
		for _, root := range roots {
			if root.name != "__schema" && root.name != "__type" && root.name != "__typename" {
				ordinaryRoots = append(ordinaryRoots, root)
			}
		}
		if err := validateGraphQLRootFields(ordinaryRoots, project); err != nil {
			return executionError("", "BAD_REQUEST", http.StatusBadRequest, err.Error())
		}
		selected := make(map[string]interface{}, len(roots))
		for _, root := range roots {
			switch root.name {
			case "__schema":
				schema := data["__schema"]
				selected[root.responseKey] = projectSelection(schema, root.selection)
			case "__type":
				typeName := root.arguments["name"].(string)
				selected[root.responseKey] = projectSelection(introspectionTypeByName(data, typeName), root.selection)
			case "__typename":
				selected[root.responseKey] = "Query"
			default:
				fieldRequest := req
				fieldRequest.Query = "{" + root.source + "}"
				fieldRequest.OperationName = ""
				response := ExecuteWithProject(ctx, fieldRequest, health, stats, lookup, project)
				if responseValues, ok := response.Data.(map[string]interface{}); ok {
					for key, value := range responseValues {
						selected[key] = value
					}
				}
				if len(response.Errors) > 0 {
					return GraphQLResponse{Data: selected, Errors: response.Errors}
				}
			}
		}
		return GraphQLResponse{Data: selected}
	}
	rootFields, err := parseRootFields(query, req.Variables)
	if err != nil {
		return executionError("", "BAD_REQUEST", http.StatusBadRequest, err.Error())
	}
	if err := validateGraphQLRootFields(rootFields, project); err != nil {
		return executionError("", "BAD_REQUEST", http.StatusBadRequest, err.Error())
	}
	if len(rootFields) == 0 {
		return GraphQLResponse{Data: map[string]interface{}{}}
	}
	if len(rootFields) > 1 {
		data := make(map[string]interface{}, len(rootFields))
		var errors []GraphQLError
		for _, root := range rootFields {
			fieldRequest := req
			fieldRequest.Query = "{" + root.source + "}"
			fieldRequest.OperationName = ""
			response := ExecuteWithProject(ctx, fieldRequest, health, stats, lookup, project)
			if values, ok := response.Data.(map[string]interface{}); ok {
				for key, value := range values {
					data[key] = value
				}
			}
			errors = append(errors, response.Errors...)
		}
		return GraphQLResponse{Data: data, Errors: errors}
	}
	selectedRoot = &rootFields[0]
	field, responseKey, args := selectedRoot.name, selectedRoot.responseKey, selectedRoot.arguments
	switch field {
	case "health":
		return resolveHealthQueryAs(responseKey, health)
	case "stats":
		return resolveStatsQueryAs(responseKey, stats)
	case "whoisLookup", "domainLookup", "ipLookup", "asnLookup":
		argumentName := map[string]string{"whoisLookup": "query", "domainLookup": "domain", "ipLookup": "ip", "asnLookup": "asn"}[field]
		value, _ := args[argumentName].(string)
		if strings.TrimSpace(value) == "" {
			return executionError(responseKey, "BAD_REQUEST", http.StatusBadRequest, "Missing required "+argumentName+" argument")
		}
		if validationErr := whois.ValidateQuery(value); validationErr != nil {
			return executionError(responseKey, "VALIDATION_FAILED", http.StatusBadRequest, validationErr.Error())
		}
		if expected, hasExpected := map[string]whois.WHOISQueryType{"domainLookup": whois.QueryTypeDomain, "ipLookup": whois.QueryTypeIPv4, "asnLookup": whois.QueryTypeASN}[field]; hasExpected {
			actual := whois.DetectQueryType(value)
			if actual != expected && (field != "ipLookup" || actual != whois.QueryTypeIPv6) {
				return executionError(responseKey, "VALIDATION_FAILED", http.StatusBadRequest, "Invalid "+argumentName+" format")
			}
		}
		if lookup == nil {
			return executionError(responseKey, "SERVER_ERROR", http.StatusInternalServerError, "WHOIS lookup service is unavailable")
		}
		result, lookupErr := lookup(ctx, value)
		if lookupErr != nil {
			return executionError(responseKey, "SERVER_ERROR", http.StatusInternalServerError, fmt.Sprintf("Lookup failed: %v", lookupErr))
		}
		return GraphQLResponse{Data: map[string]interface{}{responseKey: whoisRecordData(result)}}
	case "validateQuery":
		value, _ := args["query"].(string)
		if strings.TrimSpace(value) == "" {
			return executionError(responseKey, "BAD_REQUEST", http.StatusBadRequest, "Missing required query argument")
		}
		validation := map[string]interface{}{"query": value, "valid": true, "type": whois.DetectQueryType(value).String()}
		if validationErr := whois.ValidateQuery(value); validationErr != nil {
			validation["valid"] = false
			validation["type"] = "unknown"
			validation["message"] = validationErr.Error()
		}
		return GraphQLResponse{Data: map[string]interface{}{responseKey: validation}}
	case "ownerSearch":
		owner, _ := args["owner"].(string)
		if strings.TrimSpace(owner) == "" {
			return executionError(responseKey, "BAD_REQUEST", http.StatusBadRequest, "Missing required owner argument")
		}
		page := integerArg(args["page"], 1)
		limit := integerArg(args["limit"], 100)
		if page < 1 || limit < 1 || limit > 500 {
			return executionError(responseKey, "BAD_REQUEST", http.StatusBadRequest, "page and limit are outside the supported range")
		}
		if project.OwnerSearch == nil {
			return executionError(responseKey, "SERVER_ERROR", http.StatusInternalServerError, "Owner search is unavailable")
		}
		result, searchErr := project.OwnerSearch(ctx, owner, page, limit)
		if searchErr != nil {
			return executionError(responseKey, "SERVER_ERROR", http.StatusInternalServerError, fmt.Sprintf("Owner search failed: %v", searchErr))
		}
		return GraphQLResponse{Data: map[string]interface{}{responseKey: normalizeGraphQLNames(result)}}
	case "whoisServers":
		return GraphQLResponse{Data: map[string]interface{}{responseKey: map[string]interface{}{"servers": project.WhoisServers, "count": len(project.WhoisServers)}}}
	default:
		if read, ok := project.PublicReads[field]; ok {
			result := read(ctx, args)
			if result.Err != nil {
				code := result.Code
				if code == "" {
					code = "SERVER_ERROR"
				}
				status := result.Status
				if status == 0 {
					status = http.StatusInternalServerError
				}
				return executionError(responseKey, code, status, result.Err.Error())
			}
			return GraphQLResponse{Data: map[string]interface{}{responseKey: normalizeGraphQLNames(result.Data)}}
		}
	}
	return executionError(responseKey, "BAD_REQUEST", http.StatusBadRequest, "Unknown query field: "+field)
}

type parsedRootField struct {
	source       string
	name         string
	responseKey  string
	arguments    map[string]interface{}
	variableArgs map[string]string
	selection    []selectionField
}

type selectionField struct {
	name         string
	responseKey  string
	arguments    map[string]interface{}
	variableArgs map[string]string
	selection    []selectionField
}

type fragmentDefinition struct {
	typeCondition string
	selection     string
}

func validateGraphQLVariables(operation string, variables map[string]interface{}) error {
	type variableDeclaration struct {
		typeName   string
		required   bool
		hasDefault bool
	}
	selectionStart, err := querySelectionStart(operation)
	if err != nil {
		return err
	}
	declarations := make(map[string]variableDeclaration)
	for i := 0; i < selectionStart; {
		switch operation[i] {
		case '#':
			for i < selectionStart && operation[i] != '\n' {
				i++
			}
			continue
		case '"':
			i, err = skipGraphQLString(operation, i)
			if err != nil {
				return err
			}
			continue
		case '$':
		default:
			i++
			continue
		}
		name, next := readName(operation, i+1)
		if name == "" {
			return fmt.Errorf("invalid variable declaration")
		}
		if _, exists := declarations[name]; exists {
			return fmt.Errorf("variable $%s is declared more than once", name)
		}
		next = skipSpaceAndComments(operation, next)
		if next >= selectionStart || operation[next] != ':' {
			return fmt.Errorf("variable $%s requires a type", name)
		}
		next = skipSpaceAndComments(operation, next+1)
		typeStart := next
		for next < selectionStart && (isGraphQLNameStart(operation[next]) || operation[next] == '[' || operation[next] == ']' || operation[next] == '!') {
			next++
		}
		if next == typeStart {
			return fmt.Errorf("variable $%s has an invalid type", name)
		}
		typeName := operation[typeStart:next]
		next = skipSpaceAndComments(operation, next)
		hasDefault := false
		if next < selectionStart && operation[next] == '=' {
			hasDefault = true
			next = skipSpaceAndComments(operation, next+1)
			defaultValue, afterDefault, defaultErr := readValue(operation, next, variables)
			if defaultErr != nil || afterDefault > selectionStart {
				return fmt.Errorf("variable $%s has an invalid default value", name)
			}
			if _, provided := variables[name]; !provided {
				variables[name] = defaultValue
			}
			next = afterDefault
		}
		declarations[name] = variableDeclaration{
			typeName:   typeName,
			required:   strings.HasSuffix(typeName, "!"),
			hasDefault: hasDefault,
		}
		i = next
	}
	used := make(map[string]struct{})
	for i := selectionStart; i < len(operation); {
		switch operation[i] {
		case '#':
			for i < len(operation) && operation[i] != '\n' {
				i++
			}
		case '"':
			i, err = skipGraphQLString(operation, i)
			if err != nil {
				return err
			}
		case '$':
			name, next := readName(operation, i+1)
			if name == "" {
				return fmt.Errorf("invalid variable usage")
			}
			if _, exists := declarations[name]; !exists {
				return fmt.Errorf("variable $%s is not declared", name)
			}
			used[name] = struct{}{}
			i = next
		default:
			i++
		}
	}
	for name, declaration := range declarations {
		if _, exists := used[name]; !exists {
			return fmt.Errorf("variable $%s is never used", name)
		}
		value, provided := variables[name]
		if !provided && declaration.required && !declaration.hasDefault {
			return fmt.Errorf("required variable $%s was not provided", name)
		}
		if !provided {
			variables[name] = nil
			value = nil
			provided = true
		}
		if provided {
			typeRef, typeErr := graphQLVariableTypeRef(declaration.typeName)
			if typeErr != nil {
				return fmt.Errorf("variable $%s: %w", name, typeErr)
			}
			if err := validateGraphQLInput(value, typeRef); err != nil {
				return fmt.Errorf("variable $%s: %w", name, err)
			}
		}
	}
	for name := range variables {
		if _, exists := declarations[name]; !exists {
			return fmt.Errorf("variable $%s was provided but not declared", name)
		}
	}
	return nil
}

func graphQLVariableTypeRef(value string) (interface{}, error) {
	position := 0
	var parseType func() (interface{}, error)
	parseType = func() (interface{}, error) {
		var typeRef interface{}
		if position < len(value) && value[position] == '[' {
			position++
			inner, err := parseType()
			if err != nil || position >= len(value) || value[position] != ']' {
				return nil, fmt.Errorf("invalid input type %q", value)
			}
			position++
			typeRef = map[string]interface{}{"kind": "LIST", "ofType": inner}
		} else {
			start := position
			for position < len(value) && isGraphQLNameStart(value[position]) {
				position++
			}
			name := value[start:position]
			switch name {
			case "String", "Boolean", "Int", "Float", "ID", "JSON":
				typeRef = map[string]string{"kind": "SCALAR", "name": name}
			default:
				return nil, fmt.Errorf("unknown input type %q", name)
			}
		}
		if position < len(value) && value[position] == '!' {
			position++
			typeRef = map[string]interface{}{"kind": "NON_NULL", "ofType": typeRef}
		}
		return typeRef, nil
	}
	typeRef, err := parseType()
	if err != nil {
		return nil, err
	}
	if position != len(value) {
		return nil, fmt.Errorf("invalid input type %q", value)
	}
	return typeRef, nil
}

type graphQLVariableDeclaration struct {
	typeName          string
	hasNonNullDefault bool
}

func graphQLVariableDeclarations(operation string, variables map[string]interface{}) map[string]graphQLVariableDeclaration {
	selectionStart, err := querySelectionStart(operation)
	if err != nil {
		return nil
	}
	declarations := make(map[string]graphQLVariableDeclaration)
	for i := 0; i < selectionStart; {
		switch operation[i] {
		case '#':
			for i < selectionStart && operation[i] != '\n' {
				i++
			}
			continue
		case '"':
			i, err = skipGraphQLString(operation, i)
			if err != nil {
				return declarations
			}
			continue
		case '$':
		default:
			i++
			continue
		}
		name, next := readName(operation, i+1)
		next = skipSpaceAndComments(operation, next)
		if name == "" || next >= selectionStart || operation[next] != ':' {
			i++
			continue
		}
		next = skipSpaceAndComments(operation, next+1)
		typeStart := next
		for next < selectionStart && (isGraphQLNameStart(operation[next]) || operation[next] == '[' || operation[next] == ']' || operation[next] == '!') {
			next++
		}
		if next == typeStart {
			i++
			continue
		}
		declaration := graphQLVariableDeclaration{typeName: operation[typeStart:next]}
		next = skipSpaceAndComments(operation, next)
		if next < selectionStart && operation[next] == '=' {
			defaultValue, end, valueErr := readValue(operation, skipSpaceAndComments(operation, next+1), variables)
			if valueErr == nil && end <= selectionStart {
				declaration.hasNonNullDefault = defaultValue != nil
				next = end
			}
		}
		declarations[name] = declaration
		i = next
	}
	return declarations
}

func validateGraphQLVariableLocations(query string, variables map[string]interface{}, declarations map[string]graphQLVariableDeclaration, project ProjectResolvers) error {
	if err := validateDirectiveVariableLocations(query, declarations); err != nil {
		return err
	}
	fields, err := parseRootFields(query, variables)
	if err != nil {
		return err
	}
	introspection := buildIntrospectionSchema(project)
	schema, _ := introspection["__schema"].(map[string]interface{})
	entries, _ := schema["types"].([]map[string]interface{})
	types := make(map[string]map[string]interface{}, len(entries))
	for _, entry := range entries {
		name, _ := entry["name"].(string)
		if name != "" {
			types[name] = entry
		}
	}
	for _, field := range fields {
		if field.name == "__typename" {
			continue
		}
		if field.name == "__schema" {
			for _, nested := range field.selection {
				if err := validateSelectionVariableLocations(nested, "__Schema", types, declarations, 0); err != nil {
					return err
				}
			}
			continue
		} else if field.name == "__type" {
			if variableName := field.variableArgs["name"]; variableName != "" {
				if err := validateGraphQLVariableLocation(variableName, map[string]interface{}{"kind": "NON_NULL", "ofType": map[string]string{"kind": "SCALAR", "name": "String"}}, declarations); err != nil {
					return fmt.Errorf("argument %q on field %q: %w", "name", field.name, err)
				}
			}
			for _, nested := range field.selection {
				if err := validateSelectionVariableLocations(nested, "__Type", types, declarations, 0); err != nil {
					return err
				}
			}
			continue
		}
		if err := validateSelectionVariableLocations(selectionField{
			name: field.name, responseKey: field.responseKey, arguments: field.arguments,
			variableArgs: field.variableArgs, selection: field.selection,
		}, "Query", types, declarations, 0); err != nil {
			return err
		}
	}
	return nil
}

func validateSelectionVariableLocations(field selectionField, parent string, types map[string]map[string]interface{}, declarations map[string]graphQLVariableDeclaration, depth int) error {
	if depth > 64 {
		return fmt.Errorf("query selection exceeds the maximum depth")
	}
	var schemaField map[string]interface{}
	var resultType string
	if strings.HasPrefix(parent, "__") {
		resultType = introspectionSelectionResultType(parent, field.name)
	} else if parentInfo := types[parent]; parentInfo != nil {
		fields, _ := parentInfo["fields"].([]map[string]interface{})
		for _, candidate := range fields {
			if candidate["name"] == field.name {
				schemaField = candidate
				resultType = graphQLNamedType(candidate["type"])
				break
			}
		}
	}
	if schemaField != nil {
		arguments, _ := schemaField["args"].([]map[string]interface{})
		for _, argument := range arguments {
			argumentName, _ := argument["name"].(string)
			variableName := field.variableArgs[argumentName]
			if variableName == "" {
				continue
			}
			if err := validateGraphQLVariableLocation(variableName, argument["type"], declarations); err != nil {
				return fmt.Errorf("argument %q on field %q: %w", argumentName, field.name, err)
			}
		}
	} else if strings.HasPrefix(parent, "__") {
		for argumentName, variableName := range field.variableArgs {
			locationType := introspectionSelectionArgumentType(parent, field.name, argumentName)
			if locationType == nil {
				continue
			}
			if err := validateGraphQLVariableLocation(variableName, locationType, declarations); err != nil {
				return fmt.Errorf("argument %q on introspection field %q: %w", argumentName, field.name, err)
			}
		}
	}
	if resultType == "" {
		return nil
	}
	for _, nested := range field.selection {
		if err := validateSelectionVariableLocations(nested, resultType, types, declarations, depth+1); err != nil {
			return err
		}
	}
	return nil
}

func introspectionSelectionResultType(parent, field string) string {
	switch parent {
	case "__Schema":
		switch field {
		case "queryType", "mutationType", "subscriptionType", "types":
			return "__Type"
		case "directives":
			return "__Directive"
		}
	case "__Type":
		switch field {
		case "fields":
			return "__Field"
		case "interfaces", "possibleTypes", "ofType":
			return "__Type"
		case "enumValues":
			return "__EnumValue"
		case "inputFields":
			return "__InputValue"
		}
	case "__Field":
		switch field {
		case "args":
			return "__InputValue"
		case "type":
			return "__Type"
		}
	case "__InputValue":
		if field == "type" {
			return "__Type"
		}
	case "__Directive":
		if field == "args" {
			return "__InputValue"
		}
	}
	return ""
}

func introspectionSelectionArgumentType(parent, field, argument string) interface{} {
	if argument != "includeDeprecated" {
		return nil
	}
	if parent == "__Type" && (field == "fields" || field == "enumValues" || field == "inputFields") ||
		(parent == "__Field" || parent == "__Directive") && field == "args" {
		return map[string]string{"kind": "SCALAR", "name": "Boolean"}
	}
	return nil
}

func validateGraphQLVariableLocation(name string, locationType interface{}, declarations map[string]graphQLVariableDeclaration) error {
	declaration, exists := declarations[name]
	if !exists {
		return fmt.Errorf("variable $%s is not declared", name)
	}
	variableType, err := graphQLVariableTypeRef(declaration.typeName)
	if err != nil {
		return err
	}
	if !graphQLVariableTypeCompatible(variableType, locationType, declaration.hasNonNullDefault) {
		return fmt.Errorf("variable $%s of type %s is incompatible with location type %s", name, declaration.typeName, schemaTypeSDL(locationType))
	}
	return nil
}

func graphQLVariableTypeCompatible(variableType, locationType interface{}, hasNonNullDefault bool) bool {
	variableKind, variableName, variableInner := graphQLTypeRefParts(variableType)
	locationKind, locationName, locationInner := graphQLTypeRefParts(locationType)
	if locationKind == "NON_NULL" {
		if variableKind == "NON_NULL" {
			return graphQLVariableTypeCompatible(variableInner, locationInner, false)
		}
		return hasNonNullDefault && graphQLVariableTypeCompatible(variableType, locationInner, false)
	}
	if variableKind == "NON_NULL" {
		return graphQLVariableTypeCompatible(variableInner, locationType, false)
	}
	if variableKind != locationKind {
		return false
	}
	if variableKind == "LIST" {
		return graphQLVariableTypeCompatible(variableInner, locationInner, false)
	}
	return variableName == locationName
}

func graphQLTypeRefParts(value interface{}) (string, string, interface{}) {
	switch typeRef := value.(type) {
	case map[string]interface{}:
		kind, _ := typeRef["kind"].(string)
		name, _ := typeRef["name"].(string)
		return kind, name, typeRef["ofType"]
	case map[string]string:
		return typeRef["kind"], typeRef["name"], nil
	default:
		return "", "", nil
	}
}

func validateDirectiveVariableLocations(query string, declarations map[string]graphQLVariableDeclaration) error {
	for i := 0; i < len(query); {
		if query[i] == '#' {
			for i < len(query) && query[i] != '\n' {
				i++
			}
			continue
		}
		if query[i] == '"' {
			end, err := skipGraphQLString(query, i)
			if err != nil {
				return err
			}
			i = end
			continue
		}
		if query[i] != '@' {
			i++
			continue
		}
		name, next := readName(query, i+1)
		if name != "skip" && name != "include" {
			i = next
			continue
		}
		next = skipSpaceAndComments(query, next)
		if next >= len(query) || query[next] != '(' {
			i = next
			continue
		}
		next = skipSpaceAndComments(query, next+1)
		argument, afterName := readName(query, next)
		if argument != "if" {
			i = afterName
			continue
		}
		afterName = skipSpaceAndComments(query, afterName)
		if afterName >= len(query) || query[afterName] != ':' {
			i = afterName
			continue
		}
		valueStart := skipSpaceAndComments(query, afterName+1)
		if valueStart < len(query) && query[valueStart] == '$' {
			variableName, _ := readName(query, valueStart+1)
			if err := validateGraphQLVariableLocation(variableName, map[string]interface{}{"kind": "NON_NULL", "ofType": map[string]string{"kind": "SCALAR", "name": "Boolean"}}, declarations); err != nil {
				return fmt.Errorf("directive @%s: %w", name, err)
			}
		}
		i = valueStart
	}
	return nil
}

func selectGraphQLOperation(document, operationName string) (string, string, error) {
	type operation struct {
		name, kind, source string
	}
	var operations []operation
	var fragments []string
	for i := skipSpaceAndComments(document, 0); i < len(document); {
		if document[i] == '{' {
			end, err := skipBalanced(document, i, '{', '}')
			if err != nil {
				return "", "", err
			}
			operations = append(operations, operation{kind: "query", source: document[i:end]})
			i = skipSpaceAndComments(document, end)
			continue
		}
		start := i
		kind, next := readName(document, i)
		switch kind {
		case "fragment":
			_, _, _, end, err := parseFragmentDefinition(document, start)
			if err != nil {
				return "", "", err
			}
			fragments = append(fragments, document[start:end])
			i = skipSpaceAndComments(document, end)
		case "query", "mutation", "subscription":
			name := ""
			header := skipSpaceAndComments(document, next)
			if header < len(document) && isGraphQLNameStart(document[header]) {
				name, _ = readName(document, header)
			}
			selectionOffset, err := querySelectionStart(document[start:])
			if err != nil {
				return "", "", err
			}
			selectionStart := start + selectionOffset
			end, err := skipBalanced(document, selectionStart, '{', '}')
			if err != nil {
				return "", "", err
			}
			operations = append(operations, operation{name: name, kind: kind, source: document[start:end]})
			i = skipSpaceAndComments(document, end)
		default:
			return "", "", fmt.Errorf("unexpected document definition %q", kind)
		}
	}
	if len(operations) == 0 {
		return "", "", fmt.Errorf("query operation is required")
	}
	selected := -1
	if operationName == "" {
		if len(operations) != 1 {
			return "", "", fmt.Errorf("operationName is required for a document with multiple operations")
		}
		selected = 0
	} else {
		for index, candidate := range operations {
			if candidate.name == operationName {
				if selected >= 0 {
					return "", "", fmt.Errorf("operationName %q is ambiguous", operationName)
				}
				selected = index
			}
		}
		if selected < 0 {
			return "", "", fmt.Errorf("operationName %q was not found", operationName)
		}
	}
	var executable strings.Builder
	executable.WriteString(operations[selected].source)
	for _, fragment := range fragments {
		executable.WriteByte('\n')
		executable.WriteString(fragment)
	}
	return executable.String(), operations[selected].kind, nil
}

func expandFragments(query string, variables map[string]interface{}, project ProjectResolvers) (string, error) {
	definitions := make(map[string]fragmentDefinition)
	objectTypes := graphqlObjectTypes(project)
	type span struct{ start, end int }
	var removals []span
	depth := 0
	for i := 0; i < len(query); {
		switch query[i] {
		case '#':
			for i < len(query) && query[i] != '\n' {
				i++
			}
		case '"':
			end, err := skipGraphQLString(query, i)
			if err != nil {
				return "", err
			}
			i = end
		case '{':
			depth++
			i++
		case '}':
			depth--
			if depth < 0 {
				return "", fmt.Errorf("unexpected closing selection brace")
			}
			i++
		default:
			if !isGraphQLNameStart(query[i]) {
				i++
				continue
			}
			name, next := readName(query, i)
			if depth != 0 || name != "fragment" {
				i = next
				continue
			}
			fragmentName, typeCondition, selection, end, err := parseFragmentDefinition(query, i)
			if err != nil {
				return "", err
			}
			if !objectTypes[typeCondition] {
				return "", fmt.Errorf("fragment %q has unknown or non-object type condition %q", fragmentName, typeCondition)
			}
			if _, exists := definitions[fragmentName]; exists {
				return "", fmt.Errorf("duplicate fragment %q", fragmentName)
			}
			definitions[fragmentName] = fragmentDefinition{typeCondition: typeCondition, selection: selection}
			removals = append(removals, span{start: i, end: end})
			i = end
		}
	}
	if depth != 0 {
		return "", fmt.Errorf("query selection is not closed")
	}
	var executable strings.Builder
	previous := 0
	for _, removal := range removals {
		executable.WriteString(query[previous:removal.start])
		previous = removal.end
	}
	executable.WriteString(query[previous:])
	if err := validateFragmentTypeCompatibility(executable.String(), definitions, variables, project); err != nil {
		return "", err
	}
	return expandFragmentSpreads(executable.String(), definitions, variables, objectTypes, nil)
}

func validateFragmentTypeCompatibility(operation string, definitions map[string]fragmentDefinition, variables map[string]interface{}, project ProjectResolvers) error {
	selectionStart, err := querySelectionStart(operation)
	if err != nil {
		return err
	}
	selectionEnd, err := skipBalanced(operation, selectionStart, '{', '}')
	if err != nil {
		return err
	}
	schema, _ := buildIntrospectionSchema(project)["__schema"].(map[string]interface{})
	entries, _ := schema["types"].([]map[string]interface{})
	types := make(map[string]map[string]interface{}, len(entries))
	for _, entry := range entries {
		name, _ := entry["name"].(string)
		if name != "" {
			types[name] = entry
		}
	}
	selection := operation[selectionStart+1 : selectionEnd-1]
	if err := validateFragmentSelectionTypes(selection, "Query", definitions, variables, types, nil, 0); err != nil {
		return fmt.Errorf("query selection %q: %w", selection, err)
	}
	return nil
}

func validateFragmentSelectionTypes(selection, parentType string, definitions map[string]fragmentDefinition, variables map[string]interface{}, types map[string]map[string]interface{}, stack map[string]bool, depth int) error {
	if depth > 64 {
		return fmt.Errorf("fragment selection exceeds the maximum depth")
	}
	for i := 0; i < len(selection); {
		i = skipSpaceAndComments(selection, i)
		if i >= len(selection) {
			break
		}
		if selection[i] == '"' {
			end, err := skipGraphQLString(selection, i)
			if err != nil {
				return err
			}
			i = end
			continue
		}
		if strings.HasPrefix(selection[i:], "...") {
			i = skipSpaceAndComments(selection, i+3)
			name, next := readName(selection, i)
			condition := parentType
			var nested string
			switch name {
			case "on":
				i = skipSpaceAndComments(selection, next)
				condition, next = readName(selection, i)
				if condition == "" {
					return fmt.Errorf("inline fragment has an invalid type condition")
				}
				if condition != parentType {
					return fmt.Errorf("inline fragment on %q is incompatible with parent type %q", condition, parentType)
				}
				i = next
			case "":
				i = next
			default:
				definition, exists := definitions[name]
				if !exists {
					return fmt.Errorf("unknown fragment %q", name)
				}
				if definition.typeCondition != parentType {
					return fmt.Errorf("fragment %q on %q is incompatible with parent type %q", name, definition.typeCondition, parentType)
				}
				if stack == nil {
					stack = make(map[string]bool)
				}
				if stack[name] {
					return fmt.Errorf("fragment cycle detected at %q", name)
				}
				stack[name] = true
				if err := validateFragmentSelectionTypes(definition.selection, parentType, definitions, variables, types, stack, depth+1); err != nil {
					delete(stack, name)
					return err
				}
				delete(stack, name)
				i = next
			}
			included, afterDirectives, directiveErr := parseFieldDirectives(selection, i, variables)
			_ = included
			if directiveErr != nil {
				return directiveErr
			}
			i = skipSpaceAndComments(selection, afterDirectives)
			if i < len(selection) && selection[i] == '{' {
				end, balanceErr := skipBalanced(selection, i, '{', '}')
				if balanceErr != nil {
					return balanceErr
				}
				nested = selection[i+1 : end-1]
				i = end
				if name == "on" || name == "" {
					if err := validateFragmentSelectionTypes(nested, condition, definitions, variables, types, stack, depth+1); err != nil {
						return err
					}
				}
			}
			continue
		}
		fieldName, next := readName(selection, i)
		if fieldName == "" {
			i++
			continue
		}
		i = skipSpaceAndComments(selection, next)
		if i < len(selection) && selection[i] == ':' {
			i = skipSpaceAndComments(selection, i+1)
			fieldName, i = readName(selection, i)
			if fieldName == "" {
				return fmt.Errorf("field name is required after alias")
			}
		}
		_, _, nextIndex, err := parseFieldArguments(selection, i, variables)
		if err != nil {
			return err
		}
		i = nextIndex
		_, i, err = parseFieldDirectives(selection, i, variables)
		if err != nil {
			return err
		}
		i = skipSpaceAndComments(selection, i)
		if i >= len(selection) || selection[i] != '{' {
			continue
		}
		end, err := skipBalanced(selection, i, '{', '}')
		if err != nil {
			return err
		}
		resultType := graphQLSchemaFieldResultType(parentType, fieldName, types)
		if resultType != "" {
			if err := validateFragmentSelectionTypes(selection[i+1:end-1], resultType, definitions, variables, types, stack, depth+1); err != nil {
				return fmt.Errorf("field %q on type %q: %w", fieldName, parentType, err)
			}
		}
		i = end
	}
	return nil
}

func graphQLSchemaFieldResultType(parentType, fieldName string, types map[string]map[string]interface{}) string {
	if parentType == "Query" {
		switch fieldName {
		case "__schema":
			return "__Schema"
		case "__type":
			return "__Type"
		case "__typename":
			return "String"
		}
	}
	if strings.HasPrefix(parentType, "__") {
		return introspectionSelectionResultType(parentType, fieldName)
	}
	parent := types[parentType]
	fields, _ := parent["fields"].([]map[string]interface{})
	for _, field := range fields {
		if field["name"] == fieldName {
			return graphQLNamedType(field["type"])
		}
	}
	return ""
}

func graphqlObjectTypes(project ProjectResolvers) map[string]bool {
	result := make(map[string]bool)
	introspection := buildIntrospectionSchema(project)
	schema, _ := introspection["__schema"].(map[string]interface{})
	types, _ := schema["types"].([]map[string]interface{})
	for _, typeInfo := range types {
		name, _ := typeInfo["name"].(string)
		kind, _ := typeInfo["kind"].(string)
		if name != "" && kind == "OBJECT" {
			result[name] = true
		}
	}
	for _, name := range []string{"__Schema", "__Type", "__Field", "__InputValue", "__EnumValue", "__Directive"} {
		result[name] = true
	}
	return result
}

func parseFragmentDefinition(query string, start int) (string, string, string, int, error) {
	i := skipSpaceAndComments(query, start+len("fragment"))
	name, next := readName(query, i)
	if name == "" || name == "on" {
		return "", "", "", i, fmt.Errorf("fragment definition requires a name")
	}
	i = skipSpaceAndComments(query, next)
	keyword, next := readName(query, i)
	if keyword != "on" {
		return "", "", "", next, fmt.Errorf("fragment %q requires a type condition", name)
	}
	i = skipSpaceAndComments(query, next)
	typeCondition, next := readName(query, i)
	if typeCondition == "" {
		return "", "", "", next, fmt.Errorf("fragment %q has an invalid type condition", name)
	}
	i = skipSpaceAndComments(query, next)
	if i < len(query) && query[i] == '@' {
		return "", "", "", i, fmt.Errorf("directives are not supported on fragment definitions")
	}
	if i >= len(query) || query[i] != '{' {
		return "", "", "", i, fmt.Errorf("fragment %q requires a selection set", name)
	}
	end, err := skipBalanced(query, i, '{', '}')
	if err != nil {
		return "", "", "", end, err
	}
	return name, typeCondition, query[i+1 : end-1], end, nil
}

func expandFragmentSpreads(query string, definitions map[string]fragmentDefinition, variables map[string]interface{}, objectTypes map[string]bool, stack map[string]bool) (string, error) {
	var result strings.Builder
	for i := 0; i < len(query); {
		if query[i] == '#' {
			start := i
			for i < len(query) && query[i] != '\n' {
				i++
			}
			result.WriteString(query[start:i])
			continue
		}
		if query[i] == '"' {
			end, err := skipGraphQLString(query, i)
			if err != nil {
				return "", err
			}
			result.WriteString(query[i:end])
			i = end
			continue
		}
		if i+3 > len(query) || query[i:i+3] != "..." {
			result.WriteByte(query[i])
			i++
			continue
		}
		i = skipSpaceAndComments(query, i+3)
		name, next := readName(query, i)
		var selection string
		var included bool
		var end int
		switch name {
		case "on":
			i = skipSpaceAndComments(query, next)
			if i < len(query) && query[i] != '@' && query[i] != '{' {
				typeCondition, conditionEnd := readName(query, i)
				if !objectTypes[typeCondition] {
					return "", fmt.Errorf("inline fragment has unknown or non-object type condition %q", typeCondition)
				}
				i = conditionEnd
			}
			var directiveErr error
			included, end, directiveErr = parseFieldDirectives(query, i, variables)
			if directiveErr != nil {
				return "", directiveErr
			}
			selectionStart := skipSpaceAndComments(query, end)
			if selectionStart >= len(query) || query[selectionStart] != '{' {
				return "", fmt.Errorf("inline fragment requires a selection set")
			}
			selectionEnd, err := skipBalanced(query, selectionStart, '{', '}')
			if err != nil {
				return "", err
			}
			selection = query[selectionStart+1 : selectionEnd-1]
			end = selectionEnd
		case "":
			if i >= len(query) || query[i] != '@' && query[i] != '{' {
				return "", fmt.Errorf("invalid fragment spread")
			}
			var directiveErr error
			included, end, directiveErr = parseFieldDirectives(query, i, variables)
			if directiveErr != nil {
				return "", directiveErr
			}
			selectionStart := skipSpaceAndComments(query, end)
			if selectionStart >= len(query) || query[selectionStart] != '{' {
				return "", fmt.Errorf("inline fragment requires a selection set")
			}
			selectionEnd, err := skipBalanced(query, selectionStart, '{', '}')
			if err != nil {
				return "", err
			}
			selection = query[selectionStart+1 : selectionEnd-1]
			end = selectionEnd
		default:
			definition, exists := definitions[name]
			if !exists {
				return "", fmt.Errorf("unknown fragment %q", name)
			}
			i = next
			var directiveErr error
			included, end, directiveErr = parseFieldDirectives(query, i, variables)
			if directiveErr != nil {
				return "", directiveErr
			}
			if stack == nil {
				stack = make(map[string]bool)
			}
			if stack[name] {
				return "", fmt.Errorf("fragment cycle detected at %q", name)
			}
			stack[name] = true
			expanded, err := expandFragmentSpreads(definition.selection, definitions, variables, objectTypes, stack)
			delete(stack, name)
			if err != nil {
				return "", err
			}
			selection = expanded
		}
		if included {
			result.WriteString(selection)
		}
		i = end
	}
	return result.String(), nil
}

func skipGraphQLString(query string, start int) (int, error) {
	block := strings.HasPrefix(query[start:], `"""`)
	delimiter := `"`
	if block {
		delimiter = `"""`
	}
	i := start + len(delimiter)
	for i < len(query) {
		if query[i] == '\\' {
			i += 2
			continue
		}
		if strings.HasPrefix(query[i:], delimiter) {
			return i + len(delimiter), nil
		}
		i++
	}
	return len(query), fmt.Errorf("unterminated query string")
}

func isGraphQLNameStart(value byte) bool {
	return value == '_' || value >= 'A' && value <= 'Z' || value >= 'a' && value <= 'z'
}

func parseRootFields(query string, variables map[string]interface{}) ([]parsedRootField, error) {
	open, err := querySelectionStart(query)
	if err != nil {
		return nil, err
	}
	fields := []parsedRootField{}
	seenField := false
	i := open + 1
	for {
		i = skipSpaceAndComments(query, i)
		if i >= len(query) {
			return nil, fmt.Errorf("query selection is not closed")
		}
		if query[i] == '}' {
			if !seenField {
				return nil, fmt.Errorf("query field is required")
			}
			return fields, nil
		}
		start := i
		seenField = true
		name, next := readName(query, i)
		if name == "" {
			return nil, fmt.Errorf("invalid query field")
		}
		responseKey := name
		i = skipSpaceAndComments(query, next)
		if i < len(query) && query[i] == ':' {
			i = skipSpaceAndComments(query, i+1)
			name, i = readName(query, i)
			if name == "" {
				return nil, fmt.Errorf("field name is required after alias")
			}
		}
		arguments, variableArgs, next, err := parseFieldArguments(query, i, variables)
		if err != nil {
			return nil, err
		}
		i = next
		included, next, directiveErr := parseFieldDirectives(query, i, variables)
		if directiveErr != nil {
			return nil, directiveErr
		}
		i = next
		i = skipSpaceAndComments(query, i)
		var selection []selectionField
		if i < len(query) && query[i] == '{' {
			selection, i, err = parseSelectionSet(query, i, variables)
			if err != nil {
				return nil, err
			}
		}
		if included {
			fields = append(fields, parsedRootField{name: name, source: query[start:i], responseKey: responseKey, arguments: arguments, variableArgs: variableArgs, selection: selection})
		}
	}
}

func querySelectionStart(query string) (int, error) {
	parentheses := 0
	for i := 0; i < len(query); {
		switch query[i] {
		case '#':
			for i < len(query) && query[i] != '\n' {
				i++
			}
		case '"':
			end, err := skipGraphQLString(query, i)
			if err != nil {
				return -1, err
			}
			i = end
		case '(':
			parentheses++
			i++
		case ')':
			parentheses--
			if parentheses < 0 {
				return -1, fmt.Errorf("unexpected closing parenthesis")
			}
			i++
		case '{':
			if parentheses == 0 {
				return i, nil
			}
			i++
		default:
			i++
		}
	}
	return -1, fmt.Errorf("query selection is required")
}

func parseSelectionSet(query string, start int, variables map[string]interface{}) ([]selectionField, int, error) {
	if start >= len(query) || query[start] != '{' {
		return nil, start, fmt.Errorf("field selection is required")
	}
	fields := []selectionField{}
	i := start + 1
	for {
		i = skipSpaceAndComments(query, i)
		if i >= len(query) {
			return nil, i, fmt.Errorf("field selection is not closed")
		}
		if query[i] == '}' {
			return fields, i + 1, nil
		}
		responseKey, next := readName(query, i)
		if responseKey == "" {
			return nil, i, fmt.Errorf("invalid field selection")
		}
		name := responseKey
		i = skipSpaceAndComments(query, next)
		if i < len(query) && query[i] == ':' {
			i = skipSpaceAndComments(query, i+1)
			name, i = readName(query, i)
			if name == "" {
				return nil, i, fmt.Errorf("field name is required after alias")
			}
		}
		arguments, variableArgs, next, err := parseFieldArguments(query, i, variables)
		if err != nil {
			return nil, i, err
		}
		i = next
		included, next, directiveErr := parseFieldDirectives(query, i, variables)
		if directiveErr != nil {
			return nil, i, directiveErr
		}
		i = next
		var nested []selectionField
		i = skipSpaceAndComments(query, i)
		if i < len(query) && query[i] == '{' {
			nested, i, err = parseSelectionSet(query, i, variables)
			if err != nil {
				return nil, i, err
			}
		}
		if included {
			fields = append(fields, selectionField{name: name, responseKey: responseKey, arguments: arguments, variableArgs: variableArgs, selection: nested})
		}
	}
}

func parseFieldArguments(query string, start int, variables map[string]interface{}) (map[string]interface{}, map[string]string, int, error) {
	arguments := make(map[string]interface{})
	variableArgs := make(map[string]string)
	i := skipSpaceAndComments(query, start)
	if i >= len(query) || query[i] != '(' {
		return arguments, variableArgs, i, nil
	}
	i++
	for i < len(query) {
		i = skipSpaceAndComments(query, i)
		if i >= len(query) {
			return nil, nil, i, fmt.Errorf("unterminated field arguments")
		}
		if query[i] == ')' {
			return arguments, variableArgs, i + 1, nil
		}
		name, next := readName(query, i)
		if name == "" {
			return nil, nil, i, fmt.Errorf("invalid field argument")
		}
		if _, exists := arguments[name]; exists {
			return nil, nil, next, fmt.Errorf("duplicate field argument %q", name)
		}
		i = skipSpaceAndComments(query, next)
		if i >= len(query) || query[i] != ':' {
			return nil, nil, i, fmt.Errorf("field argument %q requires a value", name)
		}
		valueStart := skipSpaceAndComments(query, i+1)
		if valueStart < len(query) && query[valueStart] == '$' {
			variableName, _ := readName(query, valueStart+1)
			if variableName != "" {
				variableArgs[name] = variableName
			}
		}
		value, next, err := readValue(query, valueStart, variables)
		if err != nil {
			return nil, nil, next, err
		}
		arguments[name] = value
		i = next
	}
	return nil, nil, len(query), fmt.Errorf("unterminated field arguments")
}

func validateGraphQLRootFields(fields []parsedRootField, project ProjectResolvers) error {
	introspection := buildIntrospectionSchema(project)
	schema, _ := introspection["__schema"].(map[string]interface{})
	typeEntries, _ := schema["types"].([]map[string]interface{})
	types := make(map[string]map[string]interface{}, len(typeEntries))
	for _, entry := range typeEntries {
		name, _ := entry["name"].(string)
		if name != "" {
			types[name] = entry
		}
	}
	for _, root := range fields {
		field := selectionField{name: root.name, responseKey: root.responseKey, arguments: root.arguments, selection: root.selection}
		if err := validateGraphQLField(field, "Query", types, 0); err != nil {
			return err
		}
	}
	return nil
}

func validateIntrospectionSelections(fields []parsedRootField) error {
	for _, root := range fields {
		if root.name == "__typename" {
			if len(root.arguments) != 0 || root.selection != nil {
				return fmt.Errorf("field __typename does not accept arguments or a selection set")
			}
			continue
		}
		if root.name == "__type" {
			if len(root.arguments) != 1 {
				return fmt.Errorf("field %q requires argument %q", root.name, "name")
			}
			name, exists := root.arguments["name"]
			if !exists {
				return fmt.Errorf("field %q requires argument %q", root.name, "name")
			}
			if _, ok := name.(string); !ok {
				return fmt.Errorf("argument %q on field %q: expected String", "name", root.name)
			}
			if root.selection == nil {
				return fmt.Errorf("field %q requires a selection set", root.name)
			}
			if err := validateIntrospectionObjectSelection(root.selection, "__Type", 0); err != nil {
				return err
			}
			continue
		}
		if root.name != "__schema" {
			continue
		}
		if len(root.arguments) != 0 {
			return fmt.Errorf("field %q does not accept arguments", root.name)
		}
		if root.selection == nil {
			return fmt.Errorf("field %q requires a selection set", root.name)
		}
		if err := validateIntrospectionObjectSelection(root.selection, "__Schema", 0); err != nil {
			return err
		}
	}
	return nil
}

func introspectionTypeByName(data interface{}, name string) interface{} {
	root, ok := data.(map[string]interface{})
	if !ok {
		return nil
	}
	schema, ok := root["__schema"].(map[string]interface{})
	if !ok {
		return nil
	}
	types, ok := schema["types"].([]map[string]interface{})
	if !ok {
		return nil
	}
	for _, typeInfo := range types {
		if typeInfo["name"] == name {
			return typeInfo
		}
	}
	return nil
}

func validateIntrospectionObjectSelection(fields []selectionField, parentType string, depth int) error {
	if depth > 64 {
		return fmt.Errorf("query selection exceeds the maximum depth")
	}
	fieldTypes := map[string]map[string]map[string]string{
		"__Schema": {
			"description": {"kind": "SCALAR"}, "queryType": {"kind": "OBJECT", "name": "__Type"},
			"mutationType": {"kind": "OBJECT", "name": "__Type"}, "subscriptionType": {"kind": "OBJECT", "name": "__Type"},
			"types": {"kind": "LIST", "name": "__Type"}, "directives": {"kind": "LIST", "name": "__Directive"},
		},
		"__Type": {
			"kind": {"kind": "SCALAR"}, "name": {"kind": "SCALAR"}, "description": {"kind": "SCALAR"},
			"specifiedByURL": {"kind": "SCALAR"}, "isOneOf": {"kind": "SCALAR"},
			"fields": {"kind": "LIST", "name": "__Field"}, "interfaces": {"kind": "LIST", "name": "__Type"},
			"possibleTypes": {"kind": "LIST", "name": "__Type"}, "enumValues": {"kind": "LIST", "name": "__EnumValue"},
			"inputFields": {"kind": "LIST", "name": "__InputValue"}, "ofType": {"kind": "OBJECT", "name": "__Type"},
		},
		"__Field": {
			"name": {"kind": "SCALAR"}, "description": {"kind": "SCALAR"},
			"args": {"kind": "LIST", "name": "__InputValue"}, "type": {"kind": "OBJECT", "name": "__Type"},
			"isDeprecated": {"kind": "SCALAR"}, "deprecationReason": {"kind": "SCALAR"},
		},
		"__InputValue": {
			"name": {"kind": "SCALAR"}, "description": {"kind": "SCALAR"},
			"type": {"kind": "OBJECT", "name": "__Type"}, "defaultValue": {"kind": "SCALAR"},
			"isDeprecated": {"kind": "SCALAR"}, "deprecationReason": {"kind": "SCALAR"},
		},
		"__EnumValue": {
			"name": {"kind": "SCALAR"}, "description": {"kind": "SCALAR"},
			"isDeprecated": {"kind": "SCALAR"}, "deprecationReason": {"kind": "SCALAR"},
		},
		"__Directive": {
			"name": {"kind": "SCALAR"}, "description": {"kind": "SCALAR"},
			"isRepeatable": {"kind": "SCALAR"}, "locations": {"kind": "LIST", "name": "__DirectiveLocation"},
			"args": {"kind": "LIST", "name": "__InputValue"},
		},
	}
	knownFields, exists := fieldTypes[parentType]
	if !exists {
		return fmt.Errorf("unknown introspection type %q", parentType)
	}
	for _, selected := range fields {
		if selected.name == "__typename" {
			if len(selected.arguments) != 0 || selected.selection != nil {
				return fmt.Errorf("field __typename does not accept arguments or a selection set")
			}
			continue
		}
		typeInfo, exists := knownFields[selected.name]
		if !exists {
			return fmt.Errorf("unknown field %q on introspection type %q", selected.name, parentType)
		}
		if len(selected.arguments) != 0 {
			allowed := parentType == "__Type" && (selected.name == "fields" || selected.name == "enumValues" || selected.name == "inputFields") ||
				(parentType == "__Field" || parentType == "__Directive") && selected.name == "args"
			if !allowed || len(selected.arguments) > 1 {
				return fmt.Errorf("field %q on introspection type %q does not accept these arguments", selected.name, parentType)
			}
			includeDeprecated, exists := selected.arguments["includeDeprecated"]
			if !exists {
				return fmt.Errorf("field %q on introspection type %q does not accept these arguments", selected.name, parentType)
			}
			if _, ok := includeDeprecated.(bool); !ok {
				return fmt.Errorf("argument %q on introspection field %q must be Boolean", "includeDeprecated", selected.name)
			}
		}
		isObject := typeInfo["kind"] == "OBJECT" || typeInfo["kind"] == "LIST" && typeInfo["name"] != "__DirectiveLocation"
		if isObject && selected.selection == nil {
			return fmt.Errorf("field %q on introspection type %q requires a selection set", selected.name, parentType)
		}
		if !isObject && selected.selection != nil {
			return fmt.Errorf("field %q on introspection type %q does not accept a selection set", selected.name, parentType)
		}
		if isObject {
			if err := validateIntrospectionObjectSelection(selected.selection, typeInfo["name"], depth+1); err != nil {
				return err
			}
		}
	}
	return nil
}

func validateGraphQLField(field selectionField, parentType string, types map[string]map[string]interface{}, depth int) error {
	if depth > 64 {
		return fmt.Errorf("query selection exceeds the maximum depth")
	}
	if field.name == "__typename" {
		if len(field.arguments) != 0 || field.selection != nil {
			return fmt.Errorf("field __typename does not accept arguments or a selection set")
		}
		return nil
	}
	parent, exists := types[parentType]
	if !exists {
		return fmt.Errorf("unknown GraphQL type %q", parentType)
	}
	fields, _ := parent["fields"].([]map[string]interface{})
	var schemaField map[string]interface{}
	for _, candidate := range fields {
		if candidate["name"] == field.name {
			schemaField = candidate
			break
		}
	}
	if schemaField == nil {
		return fmt.Errorf("unknown field %q on type %q", field.name, parentType)
	}
	arguments, _ := schemaField["args"].([]map[string]interface{})
	argumentTypes := make(map[string]interface{}, len(arguments))
	for _, argument := range arguments {
		name, _ := argument["name"].(string)
		argumentTypes[name] = argument["type"]
	}
	for name, value := range field.arguments {
		typeRef, exists := argumentTypes[name]
		if !exists {
			return fmt.Errorf("unknown argument %q on field %q", name, field.name)
		}
		if err := validateGraphQLInput(value, typeRef); err != nil {
			return fmt.Errorf("argument %q on field %q: %w", name, field.name, err)
		}
	}
	for _, argument := range arguments {
		name, _ := argument["name"].(string)
		if !isGraphQLNonNull(argument["type"]) {
			continue
		}
		if _, exists := field.arguments[name]; !exists {
			return fmt.Errorf("field %q requires argument %q", field.name, name)
		}
	}
	resultType := graphQLNamedType(schemaField["type"])
	resultTypeInfo, exists := types[resultType]
	isObject := exists && resultTypeInfo["kind"] == "OBJECT"
	if isObject && field.selection == nil {
		return fmt.Errorf("field %q on type %q requires a selection set", field.name, parentType)
	}
	if !isObject && field.selection != nil {
		return fmt.Errorf("field %q on type %q does not accept a selection set", field.name, parentType)
	}
	if isObject {
		for _, nested := range field.selection {
			if err := validateGraphQLField(nested, resultType, types, depth+1); err != nil {
				return err
			}
		}
	}
	return nil
}

func isGraphQLNonNull(value interface{}) bool {
	typeRef, ok := value.(map[string]interface{})
	if !ok {
		return false
	}
	kind, _ := typeRef["kind"].(string)
	return kind == "NON_NULL"
}

func graphQLNamedType(value interface{}) string {
	switch typeRef := value.(type) {
	case map[string]interface{}:
		kind, _ := typeRef["kind"].(string)
		if kind == "LIST" || kind == "NON_NULL" {
			return graphQLNamedType(typeRef["ofType"])
		}
		name, _ := typeRef["name"].(string)
		return name
	case map[string]string:
		return typeRef["name"]
	default:
		return ""
	}
}

func validateGraphQLInput(value, typeRef interface{}) error {
	if wrapper, ok := typeRef.(map[string]interface{}); ok {
		kind, _ := wrapper["kind"].(string)
		if kind == "NON_NULL" {
			if value == nil {
				return fmt.Errorf("value cannot be null")
			}
			return validateGraphQLInput(value, wrapper["ofType"])
		}
		if value == nil {
			return nil
		}
		if kind == "LIST" {
			values, ok := value.([]interface{})
			if !ok {
				return validateGraphQLInput(value, wrapper["ofType"])
			}
			for _, item := range values {
				if err := validateGraphQLInput(item, wrapper["ofType"]); err != nil {
					return err
				}
			}
			return nil
		}
	}
	if value == nil {
		return nil
	}
	name := graphQLNamedType(typeRef)
	switch name {
	case "String":
		if _, ok := value.(string); !ok {
			return fmt.Errorf("expected String")
		}
	case "Boolean":
		if _, ok := value.(bool); !ok {
			return fmt.Errorf("expected Boolean")
		}
	case "Int":
		if _, ok := graphQLIntValue(value); !ok {
			return fmt.Errorf("expected Int")
		}
	case "Float":
		switch value.(type) {
		case int, int32, int64, float32, float64, json.Number:
		default:
			return fmt.Errorf("expected Float")
		}
	case "ID":
		switch value.(type) {
		case string:
		case int, int32, int64:
		case float64:
			if !graphQLIDInteger(value) {
				return fmt.Errorf("expected ID")
			}
		case json.Number:
			if !graphQLIDInteger(value) {
				return fmt.Errorf("expected ID")
			}
		default:
			return fmt.Errorf("expected ID")
		}
	}
	return nil
}

func graphQLIntValue(value interface{}) (int64, bool) {
	var number int64
	switch typed := value.(type) {
	case int:
		number = int64(typed)
	case int32:
		number = int64(typed)
	case int64:
		number = typed
	case json.Number:
		parsed, err := strconv.ParseInt(typed.String(), 10, 64)
		if err != nil {
			return 0, false
		}
		number = parsed
	case float64:
		if typed < -2147483648 || typed > 2147483647 || typed != float64(int64(typed)) {
			return 0, false
		}
		number = int64(typed)
	default:
		return 0, false
	}
	if number < -2147483648 || number > 2147483647 {
		return 0, false
	}
	return number, true
}

func graphQLIDInteger(value interface{}) bool {
	switch number := value.(type) {
	case int, int32, int64:
		return true
	case json.Number:
		_, err := strconv.ParseInt(number.String(), 10, 64)
		return err == nil
	case float64:
		return number >= -9223372036854775808 && number < 9223372036854775808 && number == float64(int64(number))
	default:
		return false
	}
}

func parseFieldDirectives(query string, start int, variables map[string]interface{}) (bool, int, error) {
	included := true
	i := skipSpaceAndComments(query, start)
	for i < len(query) && query[i] == '@' {
		name, next := readName(query, i+1)
		if name != "skip" && name != "include" {
			return false, next, fmt.Errorf("unsupported directive @%s", name)
		}
		i = skipSpaceAndComments(query, next)
		if i >= len(query) || query[i] != '(' {
			return false, i, fmt.Errorf("directive @%s requires an if argument", name)
		}
		i = skipSpaceAndComments(query, i+1)
		argument, next := readName(query, i)
		if argument != "if" {
			return false, next, fmt.Errorf("directive @%s requires an if argument", name)
		}
		i = skipSpaceAndComments(query, next)
		if i >= len(query) || query[i] != ':' {
			return false, i, fmt.Errorf("directive @%s requires an if value", name)
		}
		value, next, err := readValue(query, skipSpaceAndComments(query, i+1), variables)
		if err != nil {
			return false, next, err
		}
		condition, ok := value.(bool)
		if !ok {
			return false, next, fmt.Errorf("directive @%s if value must be a boolean", name)
		}
		i = skipSpaceAndComments(query, next)
		if i >= len(query) || query[i] != ')' {
			return false, i, fmt.Errorf("directive @%s has unexpected arguments", name)
		}
		i++
		if name == "skip" && condition || name == "include" && !condition {
			included = false
		}
		i = skipSpaceAndComments(query, i)
	}
	return included, i, nil
}

func projectRootSelection(data interface{}, root parsedRootField) interface{} {
	values, ok := data.(map[string]interface{})
	if !ok {
		return data
	}
	value, exists := values[root.responseKey]
	if !exists {
		return data
	}
	values[root.responseKey] = projectSelection(value, root.selection)
	return values
}

func projectSelection(value interface{}, selection []selectionField) interface{} {
	if selection == nil || value == nil {
		return value
	}
	switch item := value.(type) {
	case map[string]interface{}:
		result := make(map[string]interface{}, len(selection))
		for _, selected := range selection {
			child, exists := item[selected.name]
			if !exists {
				continue
			}
			result[selected.responseKey] = projectSelection(child, selected.selection)
		}
		return result
	case []interface{}:
		result := make([]interface{}, len(item))
		for index, child := range item {
			result[index] = projectSelection(child, selection)
		}
		return result
	case []map[string]interface{}:
		result := make([]interface{}, len(item))
		for index, child := range item {
			result[index] = projectSelection(child, selection)
		}
		return result
	default:
		return value
	}
}

func skipBalanced(value string, start int, open, close byte) (int, error) {
	depth := 0
	for i := start; i < len(value); i++ {
		switch value[i] {
		case '#':
			for i < len(value) && value[i] != '\n' {
				i++
			}
		case '"':
			i++
			for i < len(value) {
				if value[i] == '\\' {
					i += 2
					continue
				}
				if value[i] == '"' {
					break
				}
				i++
			}
		case open:
			depth++
		case close:
			depth--
			if depth == 0 {
				return i + 1, nil
			}
		}
	}
	return len(value), fmt.Errorf("unterminated query value")
}

func normalizeGraphQLNames(value interface{}) interface{} {
	switch item := value.(type) {
	case map[string]interface{}:
		result := make(map[string]interface{}, len(item))
		for key, child := range item {
			result[lowerCamel(key)] = normalizeGraphQLNames(child)
		}
		return result
	case []interface{}:
		result := make([]interface{}, len(item))
		for i, child := range item {
			result[i] = normalizeGraphQLNames(child)
		}
		return result
	default:
		return value
	}
}

func lowerCamel(value string) string {
	var result strings.Builder
	upper := false
	for _, char := range value {
		if char == '_' || char == '-' {
			upper = true
			continue
		}
		if upper {
			if char >= 'a' && char <= 'z' {
				char -= 'a' - 'A'
			}
			upper = false
		}
		result.WriteRune(char)
	}
	return result.String()
}

func executionError(field, code string, status int, message string) GraphQLResponse {
	data := interface{}(nil)
	path := []string(nil)
	if field != "" {
		data = map[string]interface{}{field: nil}
		path = []string{field}
	}
	return GraphQLResponse{Data: data, Errors: []GraphQLError{{Message: message, Path: path, Extensions: map[string]interface{}{"code": code, "status": status}}}}
}

func integerArg(value interface{}, fallback int) int {
	switch v := value.(type) {
	case int:
		return v
	case int64:
		return int(v)
	case json.Number:
		n, err := strconv.Atoi(v.String())
		if err == nil {
			return n
		}
	case float64:
		return int(v)
	case string:
		n, err := strconv.Atoi(v)
		if err == nil {
			return n
		}
	}
	return fallback
}

func skipSpaceAndComments(value string, i int) int {
	for i < len(value) {
		if value[i] == '#' {
			for i < len(value) && value[i] != '\n' {
				i++
			}
			continue
		}
		if value[i] == ' ' || value[i] == '\t' || value[i] == '\r' || value[i] == '\n' || value[i] == ',' {
			i++
			continue
		}
		break
	}
	return i
}

func readName(value string, i int) (string, int) {
	start := i
	for i < len(value) && (value[i] == '_' || value[i] >= 'A' && value[i] <= 'Z' || value[i] >= 'a' && value[i] <= 'z' || i > start && value[i] >= '0' && value[i] <= '9') {
		i++
	}
	return value[start:i], i
}

func readValue(query string, i int, variables map[string]interface{}) (interface{}, int, error) {
	if i >= len(query) {
		return nil, i, fmt.Errorf("missing argument value")
	}
	if query[i] == '[' {
		values := []interface{}{}
		for i++; i < len(query); {
			i = skipSpaceAndComments(query, i)
			if i >= len(query) {
				return nil, i, fmt.Errorf("unterminated list argument")
			}
			if query[i] == ']' {
				return values, i + 1, nil
			}
			value, next, err := readValue(query, i, variables)
			if err != nil {
				return nil, next, err
			}
			if next == i {
				return nil, i, fmt.Errorf("invalid list argument")
			}
			values = append(values, value)
			i = next
		}
		return nil, len(query), fmt.Errorf("unterminated list argument")
	}
	if query[i] == '{' {
		values := make(map[string]interface{})
		for i++; i < len(query); {
			i = skipSpaceAndComments(query, i)
			if i >= len(query) {
				return nil, i, fmt.Errorf("unterminated object argument")
			}
			if query[i] == '}' {
				return values, i + 1, nil
			}
			key, next := readName(query, i)
			if key == "" {
				return nil, i, fmt.Errorf("invalid object argument")
			}
			i = skipSpaceAndComments(query, next)
			if i >= len(query) || query[i] != ':' {
				return nil, i, fmt.Errorf("invalid object argument %q", key)
			}
			value, next, err := readValue(query, skipSpaceAndComments(query, i+1), variables)
			if err != nil {
				return nil, next, err
			}
			values[key] = value
			i = next
		}
		return nil, len(query), fmt.Errorf("unterminated object argument")
	}
	if query[i] == '"' {
		start := i
		i++
		for i < len(query) {
			if query[i] == '\\' {
				i += 2
				continue
			}
			if query[i] == '"' {
				i++
				var decoded string
				if err := json.Unmarshal([]byte(query[start:i]), &decoded); err != nil {
					return nil, i, fmt.Errorf("invalid string argument")
				}
				return decoded, i, nil
			}
			i++
		}
		return nil, i, fmt.Errorf("unterminated string argument")
	}
	if query[i] == '$' {
		name, next := readName(query, i+1)
		value, ok := variables[name]
		if !ok {
			return nil, next, fmt.Errorf("missing variable $%s", name)
		}
		return value, next, nil
	}
	start := i
	for i < len(query) && query[i] != ')' && query[i] != ']' && query[i] != '}' && query[i] != ',' && query[i] != ' ' && query[i] != '\n' && query[i] != '\t' {
		i++
	}
	value := query[start:i]
	switch value {
	case "true":
		return true, i, nil
	case "false":
		return false, i, nil
	case "null":
		return nil, i, nil
	}
	if number, err := strconv.ParseInt(value, 10, 64); err == nil {
		return number, i, nil
	}
	if _, err := strconv.ParseFloat(value, 64); err == nil {
		return json.Number(value), i, nil
	}
	if value == "" {
		return nil, i, fmt.Errorf("missing argument value")
	}
	return value, i, nil
}

// WriteResponse writes a GraphQL response as JSON with the given status code.
func WriteResponse(w http.ResponseWriter, status int, resp GraphQLResponse) {
	data, _ := json.MarshalIndent(resp, "", "  ")
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = w.Write(data)
	_, _ = w.Write([]byte("\n"))
}

// WriteError writes a GraphQL error response with the given status code.
func WriteError(w http.ResponseWriter, status int, message string) {
	WriteResponse(w, status, GraphQLResponse{
		Errors: []GraphQLError{{Message: message}},
	})
}
