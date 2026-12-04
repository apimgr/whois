package graphql

import (
	"fmt"
	"sort"
	"strings"
)

func scalar(name string) map[string]string {
	return map[string]string{"kind": "SCALAR", "name": name}
}

func object(name string) map[string]string {
	return map[string]string{"kind": "OBJECT", "name": name}
}

func enumType(name string) map[string]string {
	return map[string]string{"kind": "ENUM", "name": name}
}

func nonNull(name string) map[string]interface{} {
	return map[string]interface{}{"kind": "NON_NULL", "ofType": scalar(name)}
}

func list(name string) map[string]interface{} {
	return map[string]interface{}{"kind": "LIST", "ofType": object(name)}
}

func field(name string, result interface{}, args ...map[string]interface{}) map[string]interface{} {
	if args == nil {
		args = []map[string]interface{}{}
	}
	result = completeTypeRef(result)
	return map[string]interface{}{
		"name": name, "args": args, "type": result, "description": nil,
		"isDeprecated": false, "deprecationReason": nil,
	}
}

func argument(name string, result interface{}) map[string]interface{} {
	result = completeTypeRef(result)
	return map[string]interface{}{
		"name": name, "type": result, "description": nil, "defaultValue": nil,
		"isDeprecated": false, "deprecationReason": nil,
	}
}

func completeTypeRef(value interface{}) interface{} {
	var result map[string]interface{}
	switch typeRef := value.(type) {
	case map[string]string:
		result = make(map[string]interface{}, len(typeRef)+10)
		for key, item := range typeRef {
			result[key] = item
		}
	case map[string]interface{}:
		result = make(map[string]interface{}, len(typeRef)+10)
		for key, item := range typeRef {
			result[key] = item
		}
	default:
		return value
	}
	for key, item := range map[string]interface{}{
		"name": nil, "description": nil, "fields": nil, "interfaces": nil,
		"possibleTypes": nil, "enumValues": nil, "inputFields": nil, "ofType": nil,
		"specifiedByURL": nil, "isOneOf": nil,
	} {
		if _, exists := result[key]; !exists {
			result[key] = item
		}
	}
	if inner, exists := result["ofType"]; exists && inner != nil {
		result["ofType"] = completeTypeRef(inner)
	}
	return result
}

func nonNullType(ofType interface{}) map[string]interface{} {
	return map[string]interface{}{"kind": "NON_NULL", "ofType": ofType}
}

func listType(ofType interface{}) map[string]interface{} {
	return map[string]interface{}{"kind": "LIST", "ofType": ofType}
}

func enumValue(name string) map[string]interface{} {
	return map[string]interface{}{"name": name, "description": nil, "isDeprecated": false, "deprecationReason": nil}
}

func introspectionTypeRef(ref GraphQLTypeRef) map[string]interface{} {
	var name interface{}
	if ref.Name != "" {
		name = ref.Name
	}
	result := map[string]interface{}{
		"kind": ref.Kind, "name": name, "description": nil, "fields": nil, "interfaces": nil,
		"possibleTypes": nil, "enumValues": nil, "inputFields": nil, "ofType": nil,
		"specifiedByURL": nil, "isOneOf": nil,
	}
	if ref.OfType != nil {
		result["ofType"] = introspectionTypeRef(*ref.OfType)
	}
	return result
}

func buildIntrospectionSchema(project ProjectResolvers) map[string]interface{} {
	queryFields := []map[string]interface{}{
		field("health", object("Health")),
		field("stats", object("Stats")),
		field("whoisLookup", object("WhoisRecord"), argument("query", nonNull("String"))),
		field("domainLookup", object("WhoisRecord"), argument("domain", nonNull("String"))),
		field("ipLookup", object("WhoisRecord"), argument("ip", nonNull("String"))),
		field("asnLookup", object("WhoisRecord"), argument("asn", nonNull("String"))),
		field("validateQuery", object("ValidationResult"), argument("query", nonNull("String"))),
		field("ownerSearch", object("OwnerSearchResult"), argument("owner", nonNull("String")), argument("page", scalar("Int")), argument("limit", scalar("Int"))),
		field("whoisServers", object("WhoisServersResult")),
		field("about", scalar("JSON")),
		field("privacy", scalar("JSON")),
		field("help", scalar("JSON")),
		field("mcpHelp", scalar("JSON")),
		field("terms", scalar("JSON")),
		field("dpo", scalar("JSON")),
		field("security", scalar("JSON")),
		field("securityPolicy", scalar("JSON")),
		field("securityThanks", scalar("JSON")),
		field("autodiscover", scalar("JSON")),
	}
	knownFields := make(map[string]int, len(queryFields))
	for i, queryField := range queryFields {
		knownFields[queryField["name"].(string)] = i + 1
	}
	publicFields := make([]string, 0, len(project.PublicReads))
	for name := range project.PublicReads {
		publicFields = append(publicFields, name)
	}
	sort.Strings(publicFields)
	for _, name := range publicFields {
		resultType := interface{}(scalar("JSON"))
		if schema, ok := project.PublicReadSchemas[name]; ok {
			resultType = introspectionTypeRef(schema.Type)
		}
		arguments := make([]map[string]interface{}, 0, len(project.PublicReadArguments[name]))
		for _, argumentSpec := range project.PublicReadArguments[name] {
			argumentType := interface{}(scalar(argumentSpec.Type))
			if argumentSpec.List {
				argumentType = map[string]interface{}{"kind": "LIST", "ofType": argumentType}
			}
			if argumentSpec.Required {
				argumentType = map[string]interface{}{"kind": "NON_NULL", "ofType": argumentType}
			}
			arguments = append(arguments, argument(argumentSpec.Name, argumentType))
		}
		queryField := field(name, resultType, arguments...)
		if index, exists := knownFields[name]; exists {
			queryFields[index-1]["type"] = queryField["type"]
			if len(arguments) > 0 {
				queryFields[index-1]["args"] = arguments
			}
			continue
		}
		queryFields = append(queryFields, queryField)
		knownFields[name] = len(queryFields)
	}
	whoisFields := []map[string]interface{}{}
	for _, name := range []string{"query", "type", "source", "server", "rdapServer", "timestamp", "raw", "rawWhois", "registrantName", "registrantOrg", "registrantEmail", "registrantCountry", "registrar", "registrarId", "createdDate", "updatedDate", "expiryDate", "dnssec", "networkName", "networkRange", "networkType", "asnName", "rir"} {
		whoisFields = append(whoisFields, field(name, scalar("String")))
	}
	whoisFields = append(whoisFields,
		field("rawRdap", scalar("String")),
		field("nameservers", map[string]interface{}{"kind": "LIST", "ofType": scalar("String")}),
		field("status", map[string]interface{}{"kind": "LIST", "ofType": scalar("String")}),
		field("asnNumber", scalar("Int")),
	)
	types := []map[string]interface{}{
		{"kind": "SCALAR", "name": "Boolean"},
		{"kind": "SCALAR", "name": "Float"},
		{"kind": "SCALAR", "name": "ID"},
		{"kind": "SCALAR", "name": "Int"},
		{"kind": "SCALAR", "name": "JSON"},
		{"kind": "SCALAR", "name": "String"},
		{"kind": "OBJECT", "name": "Query", "fields": queryFields},
		{"kind": "OBJECT", "name": "WhoisRecord", "fields": whoisFields},
		{"kind": "OBJECT", "name": "Health", "fields": []map[string]interface{}{
			field("project", object("ProjectInfo")), field("status", scalar("String")), field("pendingRestart", scalar("Boolean")),
			field("restartReason", map[string]interface{}{"kind": "LIST", "ofType": scalar("String")}),
			field("version", scalar("String")), field("goVersion", scalar("String")), field("build", object("BuildInfo")),
			field("uptime", scalar("String")), field("mode", scalar("String")), field("timestamp", scalar("String")),
			field("features", object("Features")), field("checks", list("HealthCheck")), field("stats", list("HealthStat")),
		}},
		{"kind": "OBJECT", "name": "Stats", "fields": []map[string]interface{}{
			field("cache", object("CacheStats")), field("uptime", scalar("String")),
		}},
		{"kind": "OBJECT", "name": "CacheStats", "fields": []map[string]interface{}{
			field("hits", scalar("Int")), field("misses", scalar("Int")), field("size", scalar("Int")), field("keys", scalar("Int")),
			field("evictions", scalar("Int")), field("hitRate", scalar("Float")),
		}},
		{"kind": "OBJECT", "name": "ProjectInfo", "fields": []map[string]interface{}{
			field("name", scalar("String")), field("tagline", scalar("String")), field("description", scalar("String")),
		}},
		{"kind": "OBJECT", "name": "BuildInfo", "fields": []map[string]interface{}{
			field("commit", scalar("String")), field("date", scalar("String")),
		}},
		{"kind": "OBJECT", "name": "Features", "fields": []map[string]interface{}{
			field("tor", object("TorInfo")), field("i2p", object("I2PInfo")), field("geoip", scalar("Boolean")),
			field("rateLimiting", scalar("Boolean")), field("caching", scalar("Boolean")), field("email", scalar("Boolean")),
		}},
		{"kind": "OBJECT", "name": "TorInfo", "fields": []map[string]interface{}{
			field("enabled", scalar("Boolean")), field("running", scalar("Boolean")), field("status", scalar("String")), field("hostname", scalar("String")),
		}},
		{"kind": "OBJECT", "name": "I2PInfo", "fields": []map[string]interface{}{
			field("enabled", scalar("Boolean")), field("running", scalar("Boolean")), field("state", scalar("String")), field("status", scalar("String")),
			field("hostname", scalar("String")), field("provider", scalar("String")),
		}},
		{"kind": "OBJECT", "name": "HealthCheck", "fields": []map[string]interface{}{
			field("name", scalar("String")), field("status", scalar("String")), field("message", scalar("String")),
		}},
		{"kind": "OBJECT", "name": "HealthStat", "fields": []map[string]interface{}{
			field("name", scalar("String")), field("value", scalar("String")),
		}},
		{"kind": "OBJECT", "name": "ValidationResult", "fields": []map[string]interface{}{
			field("query", scalar("String")), field("valid", scalar("Boolean")), field("type", scalar("String")), field("message", scalar("String")),
		}},
		{"kind": "OBJECT", "name": "OwnerSearchResult", "fields": []map[string]interface{}{
			field("owner", scalar("String")), field("data", list("OwnerRecord")), field("pagination", object("Pagination")),
		}},
		{"kind": "OBJECT", "name": "OwnerRecord", "fields": []map[string]interface{}{
			field("domain", scalar("String")), field("source", scalar("String")), field("registrantName", scalar("String")),
			field("registrantOrg", scalar("String")), field("registrantEmail", scalar("String")), field("registrar", scalar("String")),
			field("expiryDate", scalar("String")), field("firstSeen", scalar("String")), field("lastSeen", scalar("String")),
		}},
		{"kind": "OBJECT", "name": "Pagination", "fields": []map[string]interface{}{
			field("page", scalar("Int")), field("limit", scalar("Int")), field("total", scalar("Int")), field("pages", scalar("Int")),
		}},
		{"kind": "OBJECT", "name": "WhoisServersResult", "fields": []map[string]interface{}{
			field("servers", list("WhoisServer")), field("count", scalar("Int")),
		}},
		{"kind": "OBJECT", "name": "WhoisServer", "fields": []map[string]interface{}{
			field("name", scalar("String")), field("host", scalar("String")), field("port", scalar("String")),
			field("description", scalar("String")), field("type", scalar("String")),
		}},
	}
	dynamicTypes := make(map[string][]map[string]interface{})
	for _, schema := range project.PublicReadSchemas {
		for _, objectType := range schema.Types {
			if _, exists := dynamicTypes[objectType.Name]; exists {
				continue
			}
			fields := make([]map[string]interface{}, 0, len(objectType.Fields))
			for _, objectField := range objectType.Fields {
				fields = append(fields, field(objectField.Name, introspectionTypeRef(objectField.Type)))
			}
			dynamicTypes[objectType.Name] = fields
		}
	}
	dynamicNames := make([]string, 0, len(dynamicTypes))
	for name := range dynamicTypes {
		dynamicNames = append(dynamicNames, name)
	}
	sort.Strings(dynamicNames)
	for _, name := range dynamicNames {
		types = append(types, map[string]interface{}{"kind": "OBJECT", "name": name, "fields": dynamicTypes[name]})
	}
	includeDeprecated := argument("includeDeprecated", scalar("Boolean"))
	includeDeprecated["defaultValue"] = "false"
	deprecatedReason := argument("reason", scalar("String"))
	deprecatedReason["defaultValue"] = `"No longer supported"`
	directiveArgs := func(args ...map[string]interface{}) []map[string]interface{} { return args }
	definitions := []map[string]interface{}{
		{"kind": "OBJECT", "name": "__Schema", "fields": []map[string]interface{}{
			field("description", scalar("String")), field("types", nonNullType(listType(nonNullType(object("__Type"))))),
			field("queryType", nonNull("__Type")), field("mutationType", object("__Type")),
			field("subscriptionType", object("__Type")), field("directives", nonNullType(listType(nonNullType(object("__Directive"))))),
		}},
		{"kind": "OBJECT", "name": "__Type", "fields": []map[string]interface{}{
			field("kind", nonNullType(enumType("__TypeKind"))), field("name", scalar("String")), field("description", scalar("String")),
			field("specifiedByURL", scalar("String")), field("fields", listType(nonNullType(object("__Field"))), includeDeprecated),
			field("interfaces", listType(nonNullType(object("__Type")))), field("possibleTypes", listType(nonNullType(object("__Type")))),
			field("enumValues", listType(nonNullType(object("__EnumValue"))), includeDeprecated),
			field("inputFields", listType(nonNullType(object("__InputValue"))), includeDeprecated),
			field("ofType", object("__Type")), field("isOneOf", scalar("Boolean")),
		}},
		{"kind": "OBJECT", "name": "__Field", "fields": []map[string]interface{}{
			field("name", nonNull("String")), field("description", scalar("String")),
			field("args", nonNullType(listType(nonNullType(object("__InputValue")))), includeDeprecated),
			field("type", nonNull("__Type")), field("isDeprecated", nonNull("Boolean")), field("deprecationReason", scalar("String")),
		}},
		{"kind": "OBJECT", "name": "__InputValue", "fields": []map[string]interface{}{
			field("name", nonNull("String")), field("description", scalar("String")), field("type", nonNull("__Type")),
			field("defaultValue", scalar("String")), field("isDeprecated", nonNull("Boolean")), field("deprecationReason", scalar("String")),
		}},
		{"kind": "OBJECT", "name": "__EnumValue", "fields": []map[string]interface{}{
			field("name", nonNull("String")), field("description", scalar("String")),
			field("isDeprecated", nonNull("Boolean")), field("deprecationReason", scalar("String")),
		}},
		{"kind": "OBJECT", "name": "__Directive", "fields": []map[string]interface{}{
			field("name", nonNull("String")), field("description", scalar("String")),
			field("isRepeatable", nonNull("Boolean")), field("locations", nonNullType(listType(nonNullType(enumType("__DirectiveLocation"))))),
			field("args", nonNullType(listType(nonNullType(object("__InputValue")))), includeDeprecated),
		}},
		{"kind": "ENUM", "name": "__TypeKind", "enumValues": []map[string]interface{}{
			enumValue("SCALAR"), enumValue("OBJECT"), enumValue("INTERFACE"), enumValue("UNION"),
			enumValue("ENUM"), enumValue("INPUT_OBJECT"), enumValue("LIST"), enumValue("NON_NULL"),
		}},
		{"kind": "ENUM", "name": "__DirectiveLocation", "enumValues": []map[string]interface{}{
			enumValue("QUERY"), enumValue("MUTATION"), enumValue("SUBSCRIPTION"), enumValue("FIELD"),
			enumValue("FRAGMENT_DEFINITION"), enumValue("FRAGMENT_SPREAD"), enumValue("INLINE_FRAGMENT"),
			enumValue("VARIABLE_DEFINITION"), enumValue("SCHEMA"), enumValue("SCALAR"), enumValue("OBJECT"),
			enumValue("FIELD_DEFINITION"), enumValue("ARGUMENT_DEFINITION"), enumValue("INTERFACE"),
			enumValue("UNION"), enumValue("ENUM"), enumValue("ENUM_VALUE"), enumValue("INPUT_OBJECT"), enumValue("INPUT_FIELD_DEFINITION"),
		}},
	}
	types = append(types, definitions...)
	directive := func(name string, args []map[string]interface{}, locations ...string) map[string]interface{} {
		return map[string]interface{}{
			"name": name, "description": nil, "isRepeatable": false, "locations": locations, "args": args,
		}
	}
	directives := []map[string]interface{}{
		directive("skip", directiveArgs(argument("if", nonNull("Boolean"))), "FIELD", "FRAGMENT_SPREAD", "INLINE_FRAGMENT"),
		directive("include", directiveArgs(argument("if", nonNull("Boolean"))), "FIELD", "FRAGMENT_SPREAD", "INLINE_FRAGMENT"),
		directive("deprecated", directiveArgs(deprecatedReason), "FIELD_DEFINITION", "ARGUMENT_DEFINITION", "INPUT_FIELD_DEFINITION", "ENUM_VALUE"),
		directive("specifiedBy", directiveArgs(argument("url", nonNull("String"))), "SCALAR"),
		directive("oneOf", []map[string]interface{}{}, "INPUT_OBJECT"),
	}
	for _, typeInfo := range types {
		for key, value := range map[string]interface{}{
			"description": nil, "fields": nil, "interfaces": nil, "possibleTypes": nil,
			"enumValues": nil, "inputFields": nil, "ofType": nil, "specifiedByURL": nil, "isOneOf": nil,
		} {
			if _, exists := typeInfo[key]; !exists {
				typeInfo[key] = value
			}
		}
		if typeInfo["kind"] == "OBJECT" && typeInfo["interfaces"] == nil {
			typeInfo["interfaces"] = []map[string]interface{}{}
		}
	}
	var queryType map[string]interface{}
	for _, typeInfo := range types {
		if typeInfo["name"] == "Query" {
			queryType = typeInfo
			break
		}
	}
	return map[string]interface{}{"__schema": map[string]interface{}{
		"description": nil, "queryType": queryType,
		"mutationType": nil, "subscriptionType": nil, "types": types, "directives": directives,
	}}
}

// SchemaSDL renders the runtime introspection contract as deterministic SDL.
func SchemaSDL(project ProjectResolvers) string {
	schema := buildIntrospectionSchema(project)
	introspection, ok := schema["__schema"].(map[string]interface{})
	if !ok {
		return ""
	}
	types, ok := introspection["types"].([]map[string]interface{})
	if !ok {
		return ""
	}
	sort.Slice(types, func(i, j int) bool {
		return fmt.Sprint(types[i]["name"]) < fmt.Sprint(types[j]["name"])
	})
	var output strings.Builder
	for _, typeInfo := range types {
		name, _ := typeInfo["name"].(string)
		kind, _ := typeInfo["kind"].(string)
		if name == "" || strings.HasPrefix(name, "__") || name == "String" || name == "Int" || name == "Float" || name == "Boolean" || name == "ID" {
			continue
		}
		switch kind {
		case "SCALAR":
			fmt.Fprintf(&output, "scalar %s\n\n", name)
		case "OBJECT":
			fields, _ := typeInfo["fields"].([]map[string]interface{})
			if len(fields) == 0 {
				continue
			}
			sort.Slice(fields, func(i, j int) bool {
				return fmt.Sprint(fields[i]["name"]) < fmt.Sprint(fields[j]["name"])
			})
			fmt.Fprintf(&output, "type %s {\n", name)
			for _, fieldInfo := range fields {
				fieldName, _ := fieldInfo["name"].(string)
				resultType := schemaTypeSDL(fieldInfo["type"])
				args, _ := fieldInfo["args"].([]map[string]interface{})
				if len(args) > 0 {
					sort.Slice(args, func(i, j int) bool {
						return fmt.Sprint(args[i]["name"]) < fmt.Sprint(args[j]["name"])
					})
					parts := make([]string, 0, len(args))
					for _, arg := range args {
						argName, _ := arg["name"].(string)
						parts = append(parts, argName+": "+schemaTypeSDL(arg["type"]))
					}
					fmt.Fprintf(&output, "  %s(%s): %s\n", fieldName, strings.Join(parts, ", "), resultType)
				} else {
					fmt.Fprintf(&output, "  %s: %s\n", fieldName, resultType)
				}
			}
			output.WriteString("}\n\n")
		case "ENUM":
			values, _ := typeInfo["enumValues"].([]map[string]interface{})
			fmt.Fprintf(&output, "enum %s {\n", name)
			for _, value := range values {
				valueName, _ := value["name"].(string)
				fmt.Fprintf(&output, "  %s\n", valueName)
			}
			output.WriteString("}\n\n")
		}
	}
	return strings.TrimSpace(output.String()) + "\n"
}

func schemaTypeSDL(value interface{}) string {
	typeInfo, ok := value.(map[string]interface{})
	if !ok {
		if stringMap, isStringMap := value.(map[string]string); isStringMap {
			return stringMap["name"]
		}
		return "JSON"
	}
	kind, _ := typeInfo["kind"].(string)
	switch kind {
	case "NON_NULL":
		return schemaTypeSDL(typeInfo["ofType"]) + "!"
	case "LIST":
		return "[" + schemaTypeSDL(typeInfo["ofType"]) + "]"
	default:
		name, _ := typeInfo["name"].(string)
		return name
	}
}
