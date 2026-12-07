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

func TestAuthSchemePlaceholderIsNotSecret(t *testing.T) {
	for _, v := range []string{"Bearer ${GITHUB_TOKEN}", "bearer $TOKEN", "Basic ${env:BASIC}", "token <your-token>"} {
		if m, ok := ScanNamed("Authorization", v); ok {
			t.Errorf("ScanNamed(Authorization, %q) = %v, want no match", v, m)
		}
	}
	if _, ok := ScanNamed("Authorization", "Bearer q8w7e6r5t4y3u2i1"); !ok {
		t.Error("literal bearer token not flagged")
	}
}

func TestSecretNextToPlaceholderText(t *testing.T) {
	cases := map[string]string{
		"postgresql://admin:S3cretPass@db.example.com:5432/app":                  "url-with-password",
		"https://your-company.atlassian.net/?t=ghp_" + strings.Repeat("a1B2", 9): "github-token",
	}
	for v, want := range cases {
		if m, ok := Scan(v); !ok || m.Kind != want {
			t.Errorf("Scan(%.20s…) = %v,%v want %s", v, m.Kind, ok, want)
		}
	}
	for _, v := range []string{
		"postgresql://admin:${DB_PASSWORD}@db.internal:5432/app",
		"sk-your-api-key-goes-here-1234567890",
		"ghp_" + strings.Repeat("x", 36),
	} {
		if m, ok := Scan(v); ok {
			t.Errorf("Scan(%q) = %v, want placeholder ignored", v, m)
		}
	}
}

func TestScanArgsRedactsNamedSecrets(t *testing.T) {
	const secret = "abcdef1234567890"
	args := []string{
		"-y", "some-server",
		"--api-key=" + secret,
		"--token", secret,
		"API_KEY=" + secret,
		"Authorization: Bearer " + secret,
		"https://h.io/mcp?api_key=" + secret + "&page=2",
		"--header", "Authorization: Bearer ${TOKEN}",
		"--token-file", "/etc/token",
	}
	red, hits := ScanArgs(args)
	if len(red) != len(args) {
		t.Fatalf("redacted has %d args, want %d", len(red), len(args))
	}
	if joined := strings.Join(red, " "); strings.Contains(joined, secret) {
		t.Fatalf("redacted args leak the secret: %s", joined)
	}
	if len(hits) != 5 {
		t.Errorf("got %d hits, want 5: %+v", len(hits), hits)
	}
	for _, keep := range []string{"-y", "some-server", "page=2", "Authorization: Bearer ${TOKEN}", "/etc/token"} {
		if !strings.Contains(strings.Join(red, " "), keep) {
			t.Errorf("non-secret %q was lost from %v", keep, red)
		}
	}
}

func TestScanURL(t *testing.T) {
	const secret = "abcdef1234567890"
	red, hits := ScanURL("https://user:hunter22pw@h.io/mcp?access_token=" + secret + "&v=1#frag")
	if strings.Contains(red, secret) || strings.Contains(red, "hunter22pw") {
		t.Fatalf("redacted URL leaks: %s", red)
	}
	if len(hits) != 2 {
		t.Errorf("got %d hits, want 2: %+v", len(hits), hits)
	}
	if red, hits := ScanURL("https://mcp.linear.app/mcp?v=1"); red != "https://mcp.linear.app/mcp?v=1" || len(hits) != 0 {
		t.Errorf("clean URL changed: %q %+v", red, hits)
	}
}
