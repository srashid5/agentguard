// Package secrets detects credentials in config values without ever
// returning the raw value.
package secrets

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"regexp"
	"strings"
)

type pattern struct {
	kind   string
	re     *regexp.Regexp
	prefix string // safe, non-secret prefix to display
}

// Order matters: more specific patterns first.
var patterns = []pattern{
	{"private-key", regexp.MustCompile(`-----BEGIN [A-Z ]*PRIVATE KEY-----`), "-----BEGIN"},
	{"github-token", regexp.MustCompile(`\b(ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{30,}`), ""},
	{"github-fine-grained-pat", regexp.MustCompile(`\bgithub_pat_[A-Za-z0-9_]{30,}`), "github_pat_"},
	{"gitlab-token", regexp.MustCompile(`\bglpat-[A-Za-z0-9_\-]{20,}`), "glpat-"},
	{"aws-access-key-id", regexp.MustCompile(`\b(AKIA|ASIA)[0-9A-Z]{16}\b`), ""},
	{"slack-token", regexp.MustCompile(`\bxox[abposr]-[A-Za-z0-9-]{10,}`), ""},
	{"anthropic-api-key", regexp.MustCompile(`\bsk-ant-[A-Za-z0-9_\-]{20,}`), "sk-ant-"},
	{"openai-api-key", regexp.MustCompile(`\bsk-(proj-|svcacct-)?[A-Za-z0-9_\-]{20,}`), "sk-"},
	{"linear-api-key", regexp.MustCompile(`\blin_(api|oauth)_[A-Za-z0-9]{20,}`), "lin_"},
	{"google-api-key", regexp.MustCompile(`\bAIza[0-9A-Za-z_\-]{35}`), "AIza"},
	{"stripe-key", regexp.MustCompile(`\b(sk|rk)_(live|test)_[A-Za-z0-9]{16,}`), ""},
	{"npm-token", regexp.MustCompile(`\bnpm_[A-Za-z0-9]{30,}`), "npm_"},
	{"jwt", regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}`), "eyJ"},
	{"url-with-password", regexp.MustCompile(`\b[a-zA-Z][a-zA-Z0-9+.-]*://[^\s:/@]+:[^\s@/]+@`), ""},
}

var sensitiveName = regexp.MustCompile(`(?i)(token|secret|passw(or)?d|passwd|api[_-]?key|apikey|access[_-]?key|private[_-]?key|credential|client[_-]?secret|bearer|authorization|cookie)`)

// Match describes a detected secret. It never contains the secret itself.
type Match struct {
	Kind        string `json:"kind"`
	Redacted    string `json:"redacted"`
	Fingerprint string `json:"fingerprint"`
}

func (m Match) String() string { return fmt.Sprintf("%s (%s)", m.Kind, m.Redacted) }

// Scan checks a value against known credential formats.
func Scan(value string) (Match, bool) {
	if IsPlaceholder(value) {
		return Match{}, false
	}
	for _, p := range patterns {
		if loc := p.re.FindStringIndex(value); loc != nil {
			hit := value[loc[0]:loc[1]]
			return Match{Kind: p.kind, Redacted: redact(p, hit), Fingerprint: Fingerprint(hit)}, true
		}
	}
	return Match{}, false
}

// ScanNamed checks known formats, then falls back to a sensitive key name
// carrying a non-placeholder literal value.
func ScanNamed(name, value string) (Match, bool) {
	if m, ok := Scan(value); ok {
		return m, true
	}
	if !SensitiveName(name) || IsPlaceholder(value) || len(value) < 8 {
		return Match{}, false
	}
	v := strings.TrimSpace(value)
	if strings.HasPrefix(v, "/") || strings.HasPrefix(v, "~") || strings.HasPrefix(v, "./") {
		return Match{}, false // a path to a credential file, not the credential
	}
	if (strings.HasPrefix(v, "http://") || strings.HasPrefix(v, "https://")) && !strings.Contains(v, "@") {
		return Match{}, false
	}
	return Match{Kind: "generic-secret", Redacted: fmt.Sprintf("**** (%d chars)", len(v)), Fingerprint: Fingerprint(v)}, true
}

// SensitiveName reports whether a key name suggests it holds a credential.
func SensitiveName(name string) bool { return sensitiveName.MatchString(name) }

var placeholderRe = regexp.MustCompile(`(?i)^(\$\{[^}]*\}|\$[A-Z_][A-Z0-9_]*|<[^>]*>|\{\{[^}]*\}\}|env:[A-Za-z_]+|op://.*|true|false|null|none|x+|\*+)$`)

// IsPlaceholder reports values that reference a secret rather than contain one.
func IsPlaceholder(v string) bool {
	v = strings.TrimSpace(v)
	if v == "" || placeholderRe.MatchString(v) {
		return true
	}
	l := strings.ToLower(v)
	for _, s := range []string{"your_", "your-", "<your", "changeme", "placeholder", "replace_me", "replace-me", "example", "xxxxxxxx", "redacted"} {
		if strings.Contains(l, s) {
			return true
		}
	}
	return false
}

// Fingerprint is a short, one-way identifier for correlating the same secret.
func Fingerprint(v string) string {
	h := sha256.Sum256([]byte(v))
	return hex.EncodeToString(h[:])[:12]
}

func redact(p pattern, hit string) string {
	prefix := p.prefix
	switch p.kind {
	case "github-token", "aws-access-key-id", "slack-token":
		prefix = hit[:4]
	case "stripe-key":
		if i := strings.LastIndex(hit, "_"); i > 0 {
			prefix = hit[:i+1]
		}
	case "url-with-password":
		if i := strings.Index(hit, "://"); i > 0 {
			prefix = hit[:i+3]
		}
	}
	return fmt.Sprintf("%s**** (%d chars)", prefix, len(hit))
}

// RedactString replaces every known-format secret inside s.
func RedactString(s string) string {
	for _, p := range patterns {
		s = p.re.ReplaceAllStringFunc(s, func(hit string) string { return redact(p, hit) })
	}
	return s
}
