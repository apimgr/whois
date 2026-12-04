package graphql

import (
	"time"

	"github.com/apimgr/whois/src/whois"
)

// resolveHealthQuery returns health data for the "health" GraphQL query.
func resolveHealthQuery(health HealthInfo) GraphQLResponse {
	if health.Data != nil {
		return GraphQLResponse{Data: map[string]interface{}{"health": normalizeGraphQLNames(health.Data)}}
	}
	return GraphQLResponse{
		Data: map[string]interface{}{
			"health": map[string]interface{}{
				"ok":      health.OK,
				"status":  health.Status,
				"version": health.Version,
				"uptime":  health.Uptime,
			},
		},
	}
}

// resolveStatsQuery returns stats data for the "stats" GraphQL query.
func resolveStatsQuery(stats StatsInfo) GraphQLResponse {
	return GraphQLResponse{
		Data: map[string]interface{}{
			"stats": map[string]interface{}{
				"cache": map[string]interface{}{
					"hits": stats.Cache.Hits, "misses": stats.Cache.Misses, "size": stats.Cache.Size,
					"keys": stats.Cache.Keys, "evictions": stats.Cache.Evictions, "hitRate": stats.Cache.HitRate,
				},
				"uptime": stats.Uptime,
			},
		},
	}
}

func resolveHealthQueryAs(field string, health HealthInfo) GraphQLResponse {
	response := resolveHealthQuery(health)
	if field != "health" {
		response.Data = map[string]interface{}{field: response.Data.(map[string]interface{})["health"]}
	}
	return response
}

func resolveStatsQueryAs(field string, stats StatsInfo) GraphQLResponse {
	response := resolveStatsQuery(stats)
	if field != "stats" {
		response.Data = map[string]interface{}{field: response.Data.(map[string]interface{})["stats"]}
	}
	return response
}

func whoisRecordData(result *whois.UnifiedResult) map[string]interface{} {
	formatTime := func(value time.Time) interface{} {
		if value.IsZero() {
			return nil
		}
		return value.UTC().Format(time.RFC3339)
	}
	server := result.RDAPServer
	if server == "" {
		server = result.WHOISServer
	}
	raw := result.RawWHOIS
	if raw == "" {
		raw = string(result.RawRDAP)
	}
	return map[string]interface{}{
		"query": result.Query, "type": result.QueryType.String(), "source": string(result.Source),
		"server": server, "rdapServer": result.RDAPServer, "timestamp": formatTime(result.Timestamp),
		"raw": raw, "rawWhois": result.RawWHOIS, "rawRdap": string(result.RawRDAP),
		"registrantName": result.RegistrantName, "registrantOrg": result.RegistrantOrg,
		"registrantEmail": result.RegistrantEmail, "registrantCountry": result.RegistrantCountry,
		"registrar": result.Registrar, "registrarId": result.RegistrarID,
		"createdDate": formatTime(result.CreatedDate), "updatedDate": formatTime(result.UpdatedDate),
		"expiryDate": formatTime(result.ExpiryDate), "nameservers": result.Nameservers,
		"status": result.Status, "dnssec": result.DNSSEC, "networkName": result.NetworkName,
		"networkRange": result.NetworkRange, "networkType": result.NetworkType,
		"asnNumber": result.ASNNumber, "asnName": result.ASNName, "rir": result.RIR,
	}
}
