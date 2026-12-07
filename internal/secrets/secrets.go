// Package secrets detects credentials in config values without ever
// returning the raw value.
package secrets

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/url"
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

// Scan checks a value against known credential formats. Placeholder
// heuristics apply to the matched text only, so a real credential is still
// found when the surrounding value merely looks like an example.
func Scan(value string) (Match, bool) {
	for _, p := range patterns {
		for _, loc := range p.re.FindAllStringIndex(value, -1) {
			hit := value[loc[0]:loc[1]]
			if placeholderHit(p, hit) {
				continue
			}
			return Match{Kind: p.kind, Redacted: redact(p, hit), Fingerprint: Fingerprint(hit)}, true
		}
	}
	return Match{}, false
}

// placeholderHit reports whether a pattern match is a stand-in, not a secret.
func placeholderHit(p pattern, hit string) bool {
	if p.kind == "url-with-password" {
		// Judge only the password: scheme://user:PASSWORD@
		body := strings.TrimSuffix(hit[strings.Index(hit, "://")+3:], "@")
		if i := strings.Index(body, ":"); i >= 0 {
			return IsPlaceholder(body[i+1:])
		}
		return false
	}
	return IsPlaceholder(hit)
}

var authSchemeRe = regexp.MustCompile(`(?i)^(bearer|basic|token)\s+`)

// ScanNamed checks known formats, then falls back to a sensitive key name
// carrying a non-placeholder literal value.
func ScanNamed(name, value string) (Match, bool) {
	if m, ok := Scan(value); ok {
		return m, true
	}
	if !SensitiveName(name) {
		return Match{}, false
	}
	// "Bearer ${TOKEN}" references a secret; judge what follows the scheme.
	v := authSchemeRe.ReplaceAllString(strings.TrimSpace(value), "")
	if IsPlaceholder(v) || len(v) < 8 {
		return Match{}, false
	}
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

// Hit is a secret found inside an argument list or URL. Where names the
// location without containing the secret.
type Hit struct {
	Where string
	Match Match
}

var (
	argKeyRe    = regexp.MustCompile(`^-{0,2}[A-Za-z_][A-Za-z0-9_.-]*$`)
	headerArgRe = regexp.MustCompile(`^([A-Za-z][A-Za-z0-9-]*):\s*(.+)$`)
)

// ScanArgs finds secrets in command arguments and returns a copy that is safe
// to print. Beyond known token formats it covers values identified only by
// their name: --api-key=VALUE, --token VALUE, API_KEY=VALUE,
// "Authorization: Bearer VALUE" and sensitive query parameters of URL arguments.
func ScanArgs(args []string) (redacted []string, hits []Hit) {
	if len(args) == 0 {
		return nil, nil
	}
	redacted = make([]string, len(args))
	done := make([]bool, len(args))
	for i, a := range args {
		if done[i] {
			continue
		}
		redacted[i] = RedactString(a)
		if strings.Contains(a, "://") {
			r, uh := ScanURL(a)
			redacted[i] = r
			for _, h := range uh {
				h.Where = fmt.Sprintf("arg[%d] %s", i, h.Where)
				hits = append(hits, h)
			}
			continue
		}
		if m, ok := Scan(a); ok {
			hits = append(hits, Hit{fmt.Sprintf("arg[%d]", i), m})
			continue
		}
		if k, v, ok := strings.Cut(a, "="); ok && argKeyRe.MatchString(k) {
			if m, ok := ScanNamed(strings.TrimLeft(k, "-"), v); ok {
				redacted[i] = k + "=" + m.Redacted
				hits = append(hits, Hit{"arg " + k, m})
			}
			continue
		}
		if h := headerArgRe.FindStringSubmatch(a); h != nil {
			if m, ok := ScanNamed(h[1], h[2]); ok {
				redacted[i] = h[1] + ": " + m.Redacted
				hits = append(hits, Hit{"arg header " + h[1], m})
			}
			continue
		}
		if strings.HasPrefix(a, "-") && SensitiveName(a) && i+1 < len(args) {
			if m, ok := ScanNamed(a, args[i+1]); ok {
				redacted[i+1] = m.Redacted
				done[i+1] = true
				hits = append(hits, Hit{"arg " + a, m})
			}
		}
	}
	return redacted, hits
}

// ScanURL finds secrets in a URL (known formats, user:password@ and sensitive
// query parameters) and returns a copy that is safe to print.
func ScanURL(raw string) (redacted string, hits []Hit) {
	if raw == "" {
		return "", nil
	}
	base, frag, hasFrag := strings.Cut(raw, "#")
	path, query, hasQuery := strings.Cut(base, "?")
	if m, ok := Scan(path); ok {
		hits = append(hits, Hit{"url", m})
	}
	redacted = RedactString(path)
	if hasQuery {
		pairs := strings.Split(query, "&")
		for i, pair := range pairs {
			k, v, ok := strings.Cut(pair, "=")
			if !ok {
				pairs[i] = RedactString(pair)
				continue
			}
			name, val := unescape(k), unescape(v)
			if m, ok := ScanNamed(name, val); ok {
				pairs[i] = k + "=" + m.Redacted
				hits = append(hits, Hit{"url query " + name, m})
			} else {
				pairs[i] = k + "=" + RedactString(v)
			}
		}
		redacted += "?" + strings.Join(pairs, "&")
	}
	if hasFrag {
		redacted += "#" + RedactString(frag)
	}
	return redacted, hits
}

func unescape(s string) string {
	if u, err := url.QueryUnescape(s); err == nil {
		return u
	}
	return s
}
