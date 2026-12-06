package db

import (
	"context"
)

var requiredSchema = map[string][]string{
	"form_submissions":   {"session_key", "submit_id", "state", "status", "location", "content_type", "response_headers", "response_body", "updated_at"},
	"server_state":       {"key", "value", "updated_at"},
	"config":             {"key", "value", "type", "updated_at"},
	"config_meta":        {"id", "version", "updated_at"},
	"rate_limits":        {"key", "count", "window_start", "updated_at"},
	"rate_limit_events":  {"id", "event_key", "occurred_at"},
	"audit_log":          {"id", "timestamp", "level", "category", "actor_ip", "target_type", "target_id", "details", "success"},
	"app_secrets":        {"name", "value", "updated_at"},
	"scheduler_tasks":    {"id", "name", "enabled", "schedule", "last_run", "next_run", "last_status", "last_error", "run_count", "fail_count", "locked_by", "locked_at"},
	"scheduler_history":  {"id", "task_id", "started_at", "finished_at", "status", "error", "duration_ms"},
	"update_check_state": {"id", "channel", "current_version", "latest_version", "available", "checked_at"},
	"backups":            {"id", "filename", "filepath", "size_bytes", "type", "created_at", "checksum", "notes"},
	"owners":             {"id", "created_at", "last_seen_at"},
	"api_tokens":         {"id", "owner_id", "kind", "scope", "name", "token_hash", "token_prefix", "token_last4", "token_enc", "created_at", "rotated_at", "expires_at", "last_used_at", "revoked_at", "revoked_reason"},
	"security_reports":   {"tracking_id", "id_window", "severity", "component", "status", "body_enc", "body_alg", "contact_enc", "credit_pref", "credit_name", "researcher_comment", "disclosure_date", "cve_requested", "token_hash", "token_last_used", "created_at", "updated_at", "closed_at"},
	"security_thanks":    {"tracking_id", "credit", "severity", "disclosed_on"},
	"captcha_challenges": {"id", "answer_hash", "expires_at"},
	"whois_records":      {"id", "query", "query_type", "source", "registrant_name", "registrant_org", "registrant_email", "registrant_country", "registrar", "created_date", "updated_date", "expiry_date", "nameservers", "status", "whois_server", "rdap_server", "raw_whois", "raw_rdap", "network_name", "network_range", "network_type", "asn_number", "asn_name", "rir", "first_seen", "last_seen", "last_updated"},
}

func (db *DB) validateSchemaContract(ctx context.Context) error {
	for table, required := range requiredSchema {
		name := DatabaseObjectName(db.Driver, table)
		columns, err := db.schemaColumns(ctx, name)
		if err != nil {
			return db.enterMaintenance("database_schema", "Database schema check failed")
		}
		missing := make([]string, 0)
		for _, column := range required {
			if !columns[column] {
				missing = append(missing, column)
			}
		}
		if len(missing) > 0 {
			return db.enterMaintenance("database_schema", "Database schema check failed")
		}
	}
	return nil
}
