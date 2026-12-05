package server

import (
	"strings"
	"testing"
)

func TestRenderFooterKeepsCustomContentInsideSingleSiteFooter(t *testing.T) {
	got := string(renderFooter(FooterData{Lang: "en", ProjectVersion: "1.2.3", CustomHTML: "<p>Operator notice</p>"}))
	if strings.Count(got, "<footer") != 1 || !strings.Contains(got, `<footer class="site-footer">`) {
		t.Fatalf("footer wrapper does not match the shared page chrome contract: %s", got)
	}
	brand := `<div class="footer-brand">`
	builtIn := `<p><a href="/server/about">`
	if !strings.Contains(got, brand) || !strings.Contains(got, builtIn) {
		t.Fatalf("custom branding or built-in footer rows are missing: %s", got)
	}
	if strings.Index(got, brand) > strings.Index(got, builtIn) {
		t.Fatalf("custom branding is not the first child before the built-in footer rows: %s", got)
	}
}
