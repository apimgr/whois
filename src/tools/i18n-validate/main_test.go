package main

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/apimgr/whois/src/common/i18n"
)

func TestValidateRepositoryLocales(t *testing.T) {
	dir := filepath.Join("..", "..", "common", "i18n", "locales")
	if err := validate(dir); err != nil {
		t.Fatalf("validate repository locales: %v", err)
	}
}

func TestLocaleValidationRejectsMalformedMessageTrees(t *testing.T) {
	path := filepath.Join(t.TempDir(), "locale.json")
	if err := os.WriteFile(path, []byte(`{"nested":{"count":1}}`), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := loadMessages(path); err == nil {
		t.Fatal("numeric message value was accepted")
	}
	if err := flattenMessages("plurals.items", map[string]interface{}{"one": "{count} item", "other": 1}, &localeMessages{}); err == nil {
		t.Fatal("non-string plural category was accepted")
	}
	if err := validateMetadata("en", i18n.Locale{Code: "en", Name: "English", NativeName: "English", Direction: "ltr"}, map[string]string{"language": "fr"}); err == nil {
		t.Fatal("metadata language mismatch was accepted")
	}
	if err := validateStrings("en", map[string]string{"empty": "  "}); err == nil {
		t.Fatal("empty message was accepted")
	}
	if err := validateStrings("en", map[string]string{"printf": "%s"}); err == nil {
		t.Fatal("positional formatting verb was accepted")
	}
}
