package server

import (
	"encoding/json"

	"github.com/apimgr/whois/src/config"
	"github.com/apimgr/whois/src/graphql"
	"github.com/apimgr/whois/src/swagger"
)

// GraphQLSchemaSDL builds the project schema from the registered route contract.
func GraphQLSchemaSDL() string {
	instance := &Server{config: config.Default()}
	instance.setupRoutes()
	return graphql.SchemaSDL(instance.graphqlProjectResolvers())
}

// OpenAPISpecJSON builds the deterministic OpenAPI snapshot from the default route contract.
func OpenAPISpecJSON() ([]byte, error) {
	instance := &Server{config: config.Default()}
	instance.setupRoutes()
	spec := swagger.BuildSpecFromRoutes("/", Version, instance.config.APIBasePath(), instance.routeRegistry.Routes())
	data, err := json.MarshalIndent(spec, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(data, '\n'), nil
}
