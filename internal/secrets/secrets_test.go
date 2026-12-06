package secrets

import (
	"strings"
	"testing"
)

func TestScanKnownFormats(t *testing.T) {
	cases := map[string]string{
		"ghp_" + strings.Repeat("a1B2", 9):                 "github-token",
		"github_pat_" + strings.Repeat("A1b2C3", 8):        "github-fine-grained-pat",
		"AKIA" + "ABCDEFGHIJKLMNOP":                        "aws-access-key-id",
		"sk-ant-api03-" + strings.Repeat("x9Y8", 10):       "anthropic-api-key",
		"lin_api_" + strings.Repeat("Q7w8", 10):            "linear-api-key",
		"postgresql://admin:hunter22@db.internal:5432/app": "url-with-password",
		"xoxb-123456789012-" + strings.Repeat("Ab1", 8):    "slack-token",
	}
	for v, want := range cases {
		m, ok := Scan(v)
		if !ok || m.Kind != want {
			t.Errorf("Scan(%.12s…) = %v,%v want %s", v, m.Kind, ok, want)
			continue
		}
		if strings.Contains(m.Redacted, v[len(v)-8:]) {
			t.Errorf("redacted output leaks secret tail: %s", m.Redacted)
		}
	}
}

func TestPlaceholdersAreNotSecrets(t *testing.T) {
	for _, v := range []string{"${GITHUB_TOKEN}", "$GITHUB_TOKEN", "${env:TOKEN}", "<your-token>", "your_api_key_here", "op://vault/item/field", ""} {
		if _, ok := ScanNamed("GITHUB_TOKEN", v); ok {
			t.Errorf("placeholder %q flagged as secret", v)
		}
	}
}

func TestScanNamedGeneric(t *testing.T) {
	if _, ok := ScanNamed("API_KEY", "q8w7e6r5t4y3u2i1"); !ok {
		t.Error("expected generic secret under sensitive name")
	}
	if _, ok := ScanNamed("LOG_LEVEL", "debugverbose"); ok {
		t.Error("non-sensitive name flagged")
	}
	if _, ok := ScanNamed("GOOGLE_APPLICATION_CREDENTIALS", "/Users/me/key.json"); ok {
		t.Error("credential file path flagged as secret")
	}
}

func TestRedactString(t *testing.T) {
	tok := "ghp_" + strings.Repeat("Zz9", 12)
	out := RedactString("--token=" + tok)
	if strings.Contains(out, tok) {
		t.Fatalf("RedactString leaked token: %s", out)
	}
}
