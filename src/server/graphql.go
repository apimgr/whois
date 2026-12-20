package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sort"
	"strings"
	"time"

	"github.com/apimgr/whois/src/cache"
	"github.com/apimgr/whois/src/common/constants"
	"github.com/apimgr/whois/src/graphql"
	"github.com/apimgr/whois/src/swagger"
	"github.com/apimgr/whois/src/whois"
	"github.com/go-chi/chi/v5"
)

// handleGraphQL handles GraphQL POST requests and query-only GET requests.
// Routes: /api/graphql, /api/{api_version}/server/graphql (AI.md PART 14)
func (s *Server) handleGraphQL(w http.ResponseWriter, r *http.Request) {
	var req graphql.GraphQLRequest
	switch r.Method {
	case http.MethodGet:
		req.Query = r.URL.Query().Get("query")
		req.OperationName = r.URL.Query().Get("operationName")
		if raw := r.URL.Query().Get("variables"); raw != "" {
			decoder := json.NewDecoder(strings.NewReader(raw))
			decoder.UseNumber()
			if err := decoder.Decode(&req.Variables); err != nil || req.Variables == nil {
				s.writeGraphQLError(w, http.StatusBadRequest, "variables must be a JSON object")
				return
			}
		}
		if strings.TrimSpace(req.Query) == "" {
			w.Header().Set("Content-Type", "text/plain; charset=utf-8")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("Usage: GET this endpoint with a query parameter.\n"))
			return
		}
		operationType, err := graphql.OperationType(req.Query, req.OperationName)
		if err != nil {
			s.writeGraphQLError(w, http.StatusBadRequest, err.Error())
			return
		}
		if operationType != "query" {
			s.writeGraphQLError(w, http.StatusBadRequest, "GET requests may contain queries only")
			return
		}
	case http.MethodPost:
		decoder := json.NewDecoder(r.Body)
		decoder.UseNumber()
		if err := decoder.Decode(&req); err != nil {
			s.writeGraphQLError(w, http.StatusBadRequest, "Invalid JSON request body")
			return
		}
	default:
		w.Header().Set("Allow", "GET, POST")
		s.writeGraphQLError(w, http.StatusMethodNotAllowed, "GraphQL endpoint accepts GET and POST requests")
		return
	}

	if strings.TrimSpace(req.Query) == "" {
		s.writeGraphQLError(w, http.StatusBadRequest, "Query is required")
		return
	}

	resp := s.executeGraphQL(r.Context(), req)
	if len(resp.Errors) == 0 {
		w.Header().Set("Cache-Control", "public, max-age=60")
	} else {
		w.Header().Set("Cache-Control", "no-store")
	}
	graphql.WriteResponse(w, http.StatusOK, resp)
}

// executeGraphQL validates and runs a GraphQL request against the graphql
// package's query engine, supplying server-specific health/stats/lookup data.
func (s *Server) executeGraphQL(ctx context.Context, req graphql.GraphQLRequest) graphql.GraphQLResponse {
	if strings.TrimSpace(req.Query) == "" {
		return graphql.GraphQLResponse{
			Errors: []graphql.GraphQLError{{Message: "Query is required"}},
		}
	}

	return graphql.ExecuteWithProject(ctx, req, s.graphqlHealth(), s.graphqlStats(), s.graphqlLookup, s.graphqlProjectResolvers())
}

func (s *Server) graphqlProjectResolvers() graphql.ProjectResolvers {
	serverData, _ := json.Marshal(whoisServerList)
	var servers []map[string]interface{}
	_ = json.Unmarshal(serverData, &servers)
	reads := make(map[string]graphql.PublicReadFunc)
	readArguments := make(map[string][]graphql.PublicReadArgument)
	readSchemas := make(map[string]graphql.PublicReadSchema)
	reserved := map[string]bool{"health": true, "stats": true, "whoisLookup": true, "domainLookup": true, "ipLookup": true, "asnLookup": true, "validateQuery": true, "ownerSearch": true, "whoisServers": true}
	routes := s.apiRoutes()
	fieldCounts := make(map[string]int)
	for _, route := range routes {
		if !publicGraphQLRoute(route) {
			continue
		}
		fieldCounts[graphQLFieldName(route.OperationID)]++
	}
	for _, route := range routes {
		if !publicGraphQLRoute(route) {
			continue
		}
		field := graphQLFieldName(route.OperationID)
		if fieldCounts[field] > 1 || reserved[field] {
			field = graphQLLowerCamel(route.OperationID)
		}
		if reserved[field] {
			continue
		}
		routeCopy := route
		responseSchema := graphQLRouteDataSchema(routeCopy)
		readArguments[field] = graphQLRouteArguments(routeCopy)
		readSchemas[field] = graphQLRouteSchema(field, routeCopy)
		reads[field] = func(ctx context.Context, args map[string]interface{}) graphql.PublicReadResult {
			path := routeCopy.Path
			usedArguments := make(map[string]bool)
			routeContext := chi.NewRouteContext()
			for _, segment := range strings.Split(routeCopy.Path, "/") {
				if !strings.HasPrefix(segment, "{") || !strings.HasSuffix(segment, "}") {
					continue
				}
				parameter := strings.TrimSuffix(strings.TrimPrefix(segment, "{"), "}")
				argumentName := graphQLLowerCamel(parameter)
				value, ok := args[argumentName]
				if !ok {
					return graphql.PublicReadResult{Code: "BAD_REQUEST", Status: http.StatusBadRequest, Err: fmt.Errorf("required route argument is missing")}
				}
				path = strings.ReplaceAll(path, segment, url.PathEscape(fmt.Sprint(value)))
				routeContext.URLParams.Add(parameter, fmt.Sprint(value))
				usedArguments[argumentName] = true
			}
			query := url.Values{}
			queryNames := make(map[string]string)
			for parameter := range swagger.SchemaFor(routeCopy.Request).Properties {
				queryNames[graphQLLowerCamel(parameter)] = parameter
			}
			for name, value := range args {
				if !usedArguments[name] {
					queryName := name
					if original, ok := queryNames[name]; ok {
						queryName = original
					}
					switch values := value.(type) {
					case []interface{}:
						for _, item := range values {
							query.Add(queryName, fmt.Sprint(item))
						}
					case []string:
						for _, item := range values {
							query.Add(queryName, item)
						}
					default:
						query.Set(queryName, fmt.Sprint(value))
					}
				}
			}
			if strings.Contains(path, "{") {
				return graphql.PublicReadResult{Code: "BAD_REQUEST", Status: http.StatusBadRequest, Err: fmt.Errorf("required route argument is missing")}
			}
			if encoded := query.Encode(); encoded != "" {
				path += "?" + encoded
			}
			requestContext := context.WithValue(ctx, chi.RouteCtxKey, routeContext)
			request := httptest.NewRequest(http.MethodGet, path, nil).WithContext(requestContext)
			request.Header.Set("Accept", "application/json")
			response := httptest.NewRecorder()
			routeCopy.Handler.ServeHTTP(response, request)
			var payload map[string]interface{}
			if err := json.Unmarshal(response.Body.Bytes(), &payload); err != nil {
				return graphql.PublicReadResult{Code: "SERVER_ERROR", Status: http.StatusInternalServerError, Err: fmt.Errorf("decode public route response")}
			}
			if response.Code >= http.StatusBadRequest {
				code := "SERVER_ERROR"
				message := fmt.Sprintf("public route returned HTTP %d", response.Code)
				if value, ok := payload["error"].(string); ok && value != "" {
					code = value
				}
				if value, ok := payload["message"].(string); ok && value != "" {
					message = value
				}
				return graphql.PublicReadResult{Code: code, Status: response.Code, Err: fmt.Errorf("%s", message)}
			}
			if data, ok := payload["data"]; ok {
				return graphql.PublicReadResult{Data: graphQLMapData(data, responseSchema)}
			}
			return graphql.PublicReadResult{Data: graphQLMapData(payload, responseSchema)}
		}
	}
	return graphql.ProjectResolvers{
		PublicReads:         reads,
		PublicReadArguments: readArguments,
		PublicReadSchemas:   readSchemas,
		WhoisServers:        servers,
		OwnerSearch: func(ctx context.Context, owner string, page, limit int) (interface{}, error) {
			query := url.Values{"owner": []string{owner}, "page": []string{fmt.Sprint(page)}, "limit": []string{fmt.Sprint(limit)}}
			request := httptest.NewRequest(http.MethodGet, s.config.APIBasePath()+"/whois/search?"+query.Encode(), nil).WithContext(ctx)
			response := httptest.NewRecorder()
			s.handleWHOISOwnerSearch(response, request)
			if response.Code >= http.StatusBadRequest {
				return nil, fmt.Errorf("owner search returned HTTP %d", response.Code)
			}
			var envelope struct {
				Data interface{} `json:"data"`
			}
			if err := json.Unmarshal(response.Body.Bytes(), &envelope); err != nil {
				return nil, fmt.Errorf("decode owner search response: %w", err)
			}
			return envelope.Data, nil
		},
	}
}

func graphQLRouteSchema(field string, route swagger.Route) graphql.PublicReadSchema {
	responseSchema := graphQLRouteDataSchema(route)
	if responseSchema.Type == "" {
		return graphql.PublicReadSchema{Type: graphql.GraphQLTypeRef{Kind: "SCALAR", Name: "JSON"}}
	}
	objects := make(map[string]graphql.PublicReadObjectSchema)
	rootName := graphQLTypeName(field) + "Result"
	result := graphQLOpenAPIType(responseSchema, rootName, objects)
	names := make([]string, 0, len(objects))
	for name := range objects {
		names = append(names, name)
	}
	sort.Strings(names)
	types := make([]graphql.PublicReadObjectSchema, 0, len(names))
	for _, name := range names {
		types = append(types, objects[name])
	}
	return graphql.PublicReadSchema{Type: result, Types: types}
}

func graphQLRouteDataSchema(route swagger.Route) swagger.Schema {
	if route.ResponseData != nil {
		return swagger.SchemaFor(route.ResponseData)
	} else if _, isEnvelope := route.Response.(swagger.APIResponseModel); !isEnvelope {
		return swagger.SchemaFor(route.Response)
	}
	return swagger.Schema{}
}

func graphQLMapData(value interface{}, schema swagger.Schema) interface{} {
	if schema.AdditionalProperties != nil {
		values, ok := value.(map[string]interface{})
		if !ok {
			return value
		}
		keys := make([]string, 0, len(values))
		for key := range values {
			keys = append(keys, key)
		}
		sort.Strings(keys)
		entries := make([]interface{}, 0, len(keys))
		for _, key := range keys {
			entries = append(entries, map[string]interface{}{
				"key": key, "value": graphQLMapData(values[key], *schema.AdditionalProperties),
			})
		}
		return entries
	}
	if schema.Type == "array" && schema.Items != nil {
		values, ok := value.([]interface{})
		if !ok {
			return value
		}
		items := make([]interface{}, len(values))
		for index, item := range values {
			items[index] = graphQLMapData(item, *schema.Items)
		}
		return items
	}
	if schema.Type == "object" && len(schema.Properties) > 0 {
		values, ok := value.(map[string]interface{})
		if !ok {
			return value
		}
		result := make(map[string]interface{}, len(values))
		for key, item := range values {
			propertySchema, exists := schema.Properties[key]
			if exists {
				result[key] = graphQLMapData(item, propertySchema)
			} else {
				result[key] = item
			}
		}
		return result
	}
	return value
}

func graphQLOpenAPIType(schema swagger.Schema, name string, objects map[string]graphql.PublicReadObjectSchema) graphql.GraphQLTypeRef {
	switch schema.Type {
	case "boolean":
		return graphql.GraphQLTypeRef{Kind: "SCALAR", Name: "Boolean"}
	case "integer":
		return graphql.GraphQLTypeRef{Kind: "SCALAR", Name: "Int"}
	case "number":
		return graphql.GraphQLTypeRef{Kind: "SCALAR", Name: "Float"}
	case "string":
		return graphql.GraphQLTypeRef{Kind: "SCALAR", Name: "String"}
	case "array":
		if schema.Items == nil {
			item := graphql.GraphQLTypeRef{Kind: "SCALAR", Name: "JSON"}
			return graphql.GraphQLTypeRef{Kind: "LIST", OfType: &item}
		}
		item := graphQLOpenAPIType(*schema.Items, name+"Item", objects)
		return graphql.GraphQLTypeRef{Kind: "LIST", OfType: &item}
	case "object":
		if schema.AdditionalProperties != nil {
			entryName := name + "Entry"
			if _, exists := objects[entryName]; !exists {
				valueType := graphQLOpenAPIType(*schema.AdditionalProperties, name+"Value", objects)
				keyType := graphql.GraphQLTypeRef{Kind: "SCALAR", Name: "String"}
				objects[entryName] = graphql.PublicReadObjectSchema{Name: entryName, Fields: []graphql.PublicReadFieldSchema{
					{Name: "key", Type: graphql.GraphQLTypeRef{Kind: "NON_NULL", OfType: &keyType}},
					{Name: "value", Type: valueType},
				}}
			}
			entryType := graphql.GraphQLTypeRef{Kind: "OBJECT", Name: entryName}
			return graphql.GraphQLTypeRef{Kind: "LIST", OfType: &entryType}
		}
		if len(schema.Properties) == 0 {
			return graphql.GraphQLTypeRef{Kind: "SCALAR", Name: "JSON"}
		}
		if _, exists := objects[name]; exists {
			return graphql.GraphQLTypeRef{Kind: "OBJECT", Name: name}
		}
		objects[name] = graphql.PublicReadObjectSchema{Name: name}
		required := make(map[string]bool, len(schema.Required))
		for _, property := range schema.Required {
			required[property] = true
		}
		propertyNames := make([]string, 0, len(schema.Properties))
		for property := range schema.Properties {
			propertyNames = append(propertyNames, property)
		}
		sort.Strings(propertyNames)
		fields := make([]graphql.PublicReadFieldSchema, 0, len(propertyNames))
		for _, property := range propertyNames {
			fieldName := graphQLLowerCamel(property)
			fieldType := graphQLOpenAPIType(schema.Properties[property], name+graphQLTypeName(fieldName), objects)
			if required[property] {
				innerType := fieldType
				fieldType = graphql.GraphQLTypeRef{Kind: "NON_NULL", OfType: &innerType}
			}
			fields = append(fields, graphql.PublicReadFieldSchema{Name: fieldName, Type: fieldType})
		}
		objects[name] = graphql.PublicReadObjectSchema{Name: name, Fields: fields}
		return graphql.GraphQLTypeRef{Kind: "OBJECT", Name: name}
	default:
		return graphql.GraphQLTypeRef{Kind: "SCALAR", Name: "JSON"}
	}
}

func graphQLTypeName(value string) string {
	if value == "" {
		return "Result"
	}
	return strings.ToUpper(value[:1]) + value[1:]
}

func graphQLRouteArguments(route swagger.Route) []graphql.PublicReadArgument {
	arguments := make([]graphql.PublicReadArgument, 0)
	seen := make(map[string]bool)
	for _, segment := range strings.Split(route.Path, "/") {
		if strings.HasPrefix(segment, "{") && strings.HasSuffix(segment, "}") {
			name := strings.TrimSuffix(strings.TrimPrefix(segment, "{"), "}")
			arguments = append(arguments, graphql.PublicReadArgument{Name: graphQLLowerCamel(name), Type: "String", Required: true})
			seen[name] = true
		}
	}
	if route.Request == nil {
		return arguments
	}
	requestSchema := swagger.SchemaFor(route.Request)
	required := make(map[string]bool, len(requestSchema.Required))
	for _, name := range requestSchema.Required {
		required[name] = true
	}
	names := make([]string, 0, len(requestSchema.Properties))
	for name := range requestSchema.Properties {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		if seen[name] {
			continue
		}
		argumentType, isList := graphQLInputType(requestSchema.Properties[name])
		arguments = append(arguments, graphql.PublicReadArgument{
			Name: graphQLLowerCamel(name), Type: argumentType,
			Required: required[name], List: isList,
		})
	}
	return arguments
}

func graphQLInputType(schema swagger.Schema) (string, bool) {
	if schema.Type == "array" {
		if schema.Items == nil {
			return "JSON", true
		}
		itemType, _ := graphQLInputType(*schema.Items)
		return itemType, true
	}
	switch schema.Type {
	case "boolean":
		return "Boolean", false
	case "integer":
		return "Int", false
	case "number":
		return "Float", false
	case "string":
		return "String", false
	default:
		return "JSON", false
	}
}

func publicGraphQLRoute(route swagger.Route) bool {
	return route.Method == http.MethodGet && route.Auth == "none" && route.Listed && !route.Internal && route.Binary == "" && (route.SuccessStatus < http.StatusMultipleChoices || route.SuccessStatus >= http.StatusBadRequest) && !strings.Contains(route.Path, "/preferences") && !strings.HasSuffix(route.Path, "/server/contact") && !strings.HasSuffix(route.Path, "/healthz") && !strings.HasSuffix(route.Path, "/server/healthz.txt")
}

func graphQLFieldName(operationID string) string {
	for _, verb := range []string{"get", "list", "read", "fetch"} {
		if strings.HasPrefix(operationID, verb) && len(operationID) > len(verb) && operationID[len(verb)] >= 'A' && operationID[len(verb)] <= 'Z' {
			operationID = operationID[len(verb):]
			break
		}
	}
	return graphQLLowerCamel(operationID)
}

func graphQLLowerCamel(operationID string) string {
	if operationID == "" {
		return ""
	}
	if strings.ContainsAny(operationID, "_-") {
		parts := strings.FieldsFunc(operationID, func(char rune) bool { return char == '_' || char == '-' })
		if len(parts) == 0 {
			return ""
		}
		result := graphQLLowerInitial(parts[0])
		for _, part := range parts[1:] {
			lower := graphQLLowerInitial(part)
			if lower != "" {
				result += strings.ToUpper(lower[:1]) + lower[1:]
			}
		}
		return result
	}
	return graphQLLowerInitial(operationID)
}

func graphQLLowerInitial(operationID string) string {
	upper := 0
	for upper < len(operationID) && operationID[upper] >= 'A' && operationID[upper] <= 'Z' {
		upper++
	}
	if upper == 0 {
		return operationID
	}
	lower := upper
	if upper < len(operationID) {
		lower--
		if lower == 0 {
			lower = 1
		}
	}
	return strings.ToLower(operationID[:lower]) + operationID[lower:]
}

// graphqlHealth builds the health data exposed to the "health" GraphQL query.
func (s *Server) graphqlHealth() graphql.HealthInfo {
	healthResponse := s.buildHealthResponse()
	encoded, _ := json.Marshal(healthResponse)
	var data map[string]interface{}
	_ = json.Unmarshal(encoded, &data)
	checks := []map[string]interface{}{}
	checkValues := map[string]string{
		"database": healthResponse.Checks.Database, "cache": healthResponse.Checks.Cache,
		"disk": healthResponse.Checks.Disk, "scheduler": healthResponse.Checks.Scheduler,
		"tor": healthResponse.Checks.Tor, "i2p": healthResponse.Checks.I2P,
	}
	for name, status := range checkValues {
		if status != "" {
			checks = append(checks, map[string]interface{}{"name": name, "status": status, "message": ""})
		}
	}
	for _, result := range healthResponse.Checks.Datasets {
		checks = append(checks, map[string]interface{}{"name": result.Key, "status": result.Status, "message": ""})
	}
	stats := []map[string]interface{}{}
	statValues := map[string]interface{}{
		"requests_total": healthResponse.Stats.RequestsTotal, "requests_24h": healthResponse.Stats.Requests24h,
		"active_connections": healthResponse.Stats.ActiveConns, "cache_hits": healthResponse.Stats.CacheHits,
		"cache_misses": healthResponse.Stats.CacheMisses, "whois_queries": healthResponse.Stats.WhoisQueries,
		"domain_queries": healthResponse.Stats.DomainQueries, "ip_queries": healthResponse.Stats.IPQueries,
		"asn_queries": healthResponse.Stats.ASNQueries,
	}
	for name, value := range statValues {
		stats = append(stats, map[string]interface{}{"name": name, "value": fmt.Sprint(value)})
	}
	data["checks"] = checks
	data["stats"] = stats
	return graphql.HealthInfo{
		OK:      healthResponse.Status == "healthy",
		Status:  healthResponse.Status,
		Version: healthResponse.Version,
		Uptime:  healthResponse.Uptime,
		Data:    data,
	}
}

// graphqlStats builds the stats data exposed to the "stats" GraphQL query.
func (s *Server) graphqlStats() graphql.StatsInfo {
	var cacheStats *cache.Stats
	if s.cache != nil {
		cacheStats, _ = s.cache.Stats(context.Background())
	}
	if cacheStats == nil {
		cacheStats = &cache.Stats{}
	}
	return graphql.StatsInfo{
		Cache: graphql.CacheStats{
			Hits: cacheStats.Hits, Misses: cacheStats.Misses, Size: cacheStats.Size,
			Keys: cacheStats.Keys, Evictions: cacheStats.Evictions, HitRate: cacheStats.HitRate,
		},
		Uptime: formatUptime(time.Since(s.startTime)),
	}
}

// graphqlLookup performs a WHOIS lookup for the "whois" GraphQL query.
func (s *Server) graphqlLookup(ctx context.Context, query string) (*whois.UnifiedResult, error) {
	return s.lookupWHOIS(ctx, query)
}

// graphqlTmpl is the server-side template for the GraphQL explorer UI (AI.md PART 16).
// No external CDN or JavaScript framework - progressive enhancement only.
var graphqlTmpl = mustParseTemplate("graphql", "page/graphql.tmpl")

// graphqlPageData is the view model for the GraphQL explorer template.
type graphqlPageData struct {
	translatablePageData
	// Name is the operator-configured brand name (falls back to constants.InternalName).
	Name string
	// EndpointURL is the absolute URL of the GraphQL API endpoint.
	EndpointURL string
	// Query is the GraphQL query pre-filled in the editor (from ?query= param or server-side POST echo).
	Query string
	// Variables is the JSON variables string echoed back after a POST submission.
	Variables string
	// OperationName is the operation name echoed back after a POST submission.
	OperationName string
	// Response is the raw JSON response string shown in the response pane after a no-JS POST.
	Response string
	// ErrorMsg is a user-visible error message (e.g. invalid JSON variables).
	ErrorMsg string
}

// writeGraphQLError writes a GraphQL error response.
func (s *Server) writeGraphQLError(w http.ResponseWriter, status int, message string) {
	graphql.WriteError(w, status, message)
}

// handleGraphiQL serves the GraphQL explorer page (server-side Go template, no external CDN).
// Route: /server/docs/graphql (AI.md PART 14)
// Supports both GET (display form) and POST (no-JS query submission).
func (s *Server) handleGraphiQL(w http.ResponseWriter, r *http.Request) {
	endpointURL := s.BuildURL(r, "/api/graphql")

	brandName := s.config.Branding.Title
	if brandName == "" {
		brandName = constants.InternalName
	}

	pd := graphqlPageData{
		translatablePageData: s.newPageData(w, r),
		Name:                 brandName,
		EndpointURL:          endpointURL,
	}

	// No-JS POST: forward the form submission to the GraphQL endpoint and echo the response.
	if r.Method == http.MethodPost {
		if err := r.ParseForm(); err != nil {
			pd.ErrorMsg = "Bad request: " + err.Error()
		} else {
			pd.Query = r.FormValue("query")
			pd.Variables = r.FormValue("variables")
			pd.OperationName = r.FormValue("operationName")

			gqlReq := graphql.GraphQLRequest{
				Query:         pd.Query,
				OperationName: pd.OperationName,
			}
			if pd.Variables != "" {
				if err := json.Unmarshal([]byte(pd.Variables), &gqlReq.Variables); err != nil {
					pd.ErrorMsg = "Variables must be valid JSON: " + err.Error()
				}
			}

			if pd.ErrorMsg == "" {
				ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
				defer cancel()
				gqlResp := s.executeGraphQL(ctx, gqlReq)
				out, _ := json.MarshalIndent(gqlResp, "", "  ")
				pd.Response = string(out)
			}
		}
	} else {
		pd.Query = r.URL.Query().Get("query")
		pd.Variables = r.URL.Query().Get("variables")
		pd.OperationName = r.URL.Query().Get("operationName")
	}

	if err := s.renderTemplate(graphqlTmpl, w, r, pd); err != nil {
		writeRequestError(w, r, http.StatusInternalServerError)
	}
}
