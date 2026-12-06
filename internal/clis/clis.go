// Package clis inspects locally authenticated CLIs (aws, gh, kubectl, ...)
// that an AI coding agent can drive through its shell tool. It reads config
// files to learn *what kind* of credential exists; secret values are never
// returned.
package clis

import (
	"bufio"
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"agentguard/internal/model"
	"agentguard/internal/secrets"
)

// Env abstracts environment access for tests.
type Env struct {
	Home    string
	Getenv  func(string) string
	Environ []string
	// RunGH runs `gh auth status`; nil means use the real gh binary if present.
	RunGH func() (string, bool)
}

// DefaultEnv uses the real process environment.
func DefaultEnv(home string) Env {
	return Env{Home: home, Getenv: os.Getenv, Environ: os.Environ()}
}

// Collect gathers CLI auth state and the names of secret-bearing env vars.
func Collect(e Env) ([]model.CLIAuth, []string) {
	out := []model.CLIAuth{
		aws(e),
		github(e),
		kube(e),
		gcloud(e),
		azure(e),
		terraform(e),
		linear(e),
	}
	return out, secretEnv(e)
}

func (e Env) p(parts ...string) string {
	return filepath.Join(append([]string{e.Home}, parts...)...)
}

func exists(p string) bool { _, err := os.Stat(p); return err == nil }

func envSet(e Env, names ...string) []string {
	var set []string
	for _, n := range names {
		if e.Getenv(n) != "" {
			set = append(set, n)
		}
	}
	return set
}

// ---------------------------------------------------------------- aws

func aws(e Env) model.CLIAuth {
	a := model.CLIAuth{Name: "aws"}
	credFile := e.Getenv("AWS_SHARED_CREDENTIALS_FILE")
	if credFile == "" {
		credFile = e.p(".aws", "credentials")
	}
	for profile, kv := range parseINI(credFile) {
		id := kv["aws_access_key_id"]
		switch {
		case strings.HasPrefix(id, "AKIA"):
			a.LongLivedProfiles = append(a.LongLivedProfiles, profile)
		case id != "":
			a.Details = append(a.Details, "profile "+profile+": temporary keys in credentials file")
		}
	}
	sort.Strings(a.LongLivedProfiles)

	cfgFile := e.Getenv("AWS_CONFIG_FILE")
	if cfgFile == "" {
		cfgFile = e.p(".aws", "config")
	}
	var sso, roles int
	cfg := parseINI(cfgFile)
	for _, kv := range cfg {
		if kv["sso_start_url"] != "" || kv["sso_session"] != "" {
			sso++
		}
		if kv["role_arn"] != "" {
			roles++
		}
	}
	if len(cfg) > 0 {
		a.Details = append(a.Details, plural(len(cfg), "profile")+" in config ("+plural(sso, "SSO profile")+", "+plural(roles, "role profile")+")")
	}
	if entries, err := os.ReadDir(e.p(".aws", "sso", "cache")); err == nil && len(entries) > 0 {
		a.Details = append(a.Details, "cached SSO session tokens present")
		a.Authenticated = true
	}
	a.EnvVars = envSet(e, "AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_SESSION_TOKEN")
	if p := e.Getenv("AWS_PROFILE"); p != "" {
		a.Context = p
	} else if _, ok := cfg["default"]; ok {
		a.Context = "default"
	} else if _, ok := parseINI(credFile)["default"]; ok {
		a.Context = "default"
	}
	if len(a.LongLivedProfiles) > 0 || len(a.EnvVars) > 0 || len(parseINI(credFile)) > 0 {
		a.Authenticated = true
	}
	return a
}

func plural(n int, word string) string {
	if n == 1 {
		return "1 " + word
	}
	return strconv.Itoa(n) + " " + word + "s"
}

// parseINI reads an AWS-style INI file into section -> key -> value.
// "[profile x]" sections are normalized to "x".
func parseINI(path string) map[string]map[string]string {
	out := map[string]map[string]string{}
	f, err := os.Open(path)
	if err != nil {
		return out
	}
	defer f.Close()
	var cur string
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || line[0] == '#' || line[0] == ';' {
			continue
		}
		if line[0] == '[' && strings.HasSuffix(line, "]") {
			cur = strings.TrimSpace(line[1 : len(line)-1])
			cur = strings.TrimSpace(strings.TrimPrefix(cur, "profile "))
			if out[cur] == nil {
				out[cur] = map[string]string{}
			}
			continue
		}
		if cur == "" {
			continue
		}
		if k, v, ok := strings.Cut(line, "="); ok {
			out[cur][strings.TrimSpace(strings.ToLower(k))] = strings.TrimSpace(v)
		}
	}
	return out
}

// ---------------------------------------------------------------- github

var scopesRe = regexp.MustCompile(`Token scopes:\s*(.*)`)

func github(e Env) model.CLIAuth {
	a := model.CLIAuth{Name: "gh"}
	a.EnvVars = envSet(e, "GH_TOKEN", "GITHUB_TOKEN", "GH_ENTERPRISE_TOKEN")
	if exists(e.p(".config", "gh", "hosts.yml")) {
		a.Authenticated = true
		a.Details = append(a.Details, "gh hosts.yml present")
	}
	run := e.RunGH
	if run == nil {
		run = realGH
	}
	if out, ok := run(); ok {
		if strings.Contains(out, "Logged in to") {
			a.Authenticated = true
		}
		if m := scopesRe.FindStringSubmatch(out); m != nil {
			for _, s := range strings.Split(m[1], ",") {
				s = strings.Trim(strings.TrimSpace(s), "'\"")
				if s != "" {
					a.Scopes = append(a.Scopes, s)
				}
			}
		}
	}
	if len(a.EnvVars) > 0 {
		a.Authenticated = true
	}
	return a
}

func realGH() (string, bool) {
	if _, err := exec.LookPath("gh"); err != nil {
		return "", false
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	// `gh auth status` masks tokens in its output. Exit code is non-zero when
	// logged out; we still parse whatever it printed.
	out, _ := exec.CommandContext(ctx, "gh", "auth", "status").CombinedOutput()
	return string(out), true
}

// ---------------------------------------------------------------- kubernetes

var (
	currentCtxRe = regexp.MustCompile(`(?m)^current-context:\s*"?([^"\n]*)"?\s*$`)
	contextRe    = regexp.MustCompile(`(?m)^\s*-\s*context:`)
	staticCredRe = regexp.MustCompile(`(?m)^\s*(token|client-key-data|password):`)
)

func kube(e Env) model.CLIAuth {
	a := model.CLIAuth{Name: "kubectl"}
	paths := filepath.SplitList(e.Getenv("KUBECONFIG"))
	if len(paths) == 0 {
		paths = []string{e.p(".kube", "config")}
	}
	contexts := 0
	for _, p := range paths {
		b, err := os.ReadFile(p)
		if err != nil {
			continue
		}
		if m := currentCtxRe.FindSubmatch(b); m != nil && a.Context == "" {
			a.Context = strings.TrimSpace(string(m[1]))
		}
		contexts += len(contextRe.FindAll(b, -1))
		if staticCredRe.Match(b) {
			a.Details = append(a.Details, "static credentials (token/client key) embedded in "+p)
		}
	}
	if contexts > 0 {
		a.Details = append(a.Details, plural(contexts, "context"))
	}
	a.Authenticated = a.Context != ""
	return a
}

// ---------------------------------------------------------------- gcloud / azure / terraform / linear

func gcloud(e Env) model.CLIAuth {
	a := model.CLIAuth{Name: "gcloud"}
	dir := e.Getenv("CLOUDSDK_CONFIG")
	if dir == "" {
		dir = e.p(".config", "gcloud")
	}
	if exists(filepath.Join(dir, "application_default_credentials.json")) {
		a.Authenticated = true
		a.Details = append(a.Details, "application default credentials (user refresh token) present")
		a.Scopes = append(a.Scopes, "adc")
	}
	if exists(filepath.Join(dir, "credentials.db")) || exists(filepath.Join(dir, "access_tokens.db")) {
		a.Authenticated = true
		a.Details = append(a.Details, "gcloud user credentials present")
	}
	a.EnvVars = envSet(e, "GOOGLE_APPLICATION_CREDENTIALS")
	return a
}

func azure(e Env) model.CLIAuth {
	a := model.CLIAuth{Name: "az"}
	for _, f := range []string{"msal_token_cache.json", "msal_token_cache.bin", "accessTokens.json"} {
		if exists(e.p(".azure", f)) {
			a.Authenticated = true
			a.Details = append(a.Details, "Azure CLI token cache present")
			break
		}
	}
	a.EnvVars = envSet(e, "AZURE_CLIENT_SECRET", "ARM_CLIENT_SECRET")
	return a
}

func terraform(e Env) model.CLIAuth {
	a := model.CLIAuth{Name: "terraform"}
	if exists(e.p(".terraform.d", "credentials.tfrc.json")) {
		a.Authenticated = true
		a.Details = append(a.Details, "Terraform Cloud/Enterprise API token stored in credentials.tfrc.json")
	}
	for _, kv := range e.Environ {
		if strings.HasPrefix(kv, "TF_TOKEN_") {
			name, _, _ := strings.Cut(kv, "=")
			a.EnvVars = append(a.EnvVars, name)
			a.Authenticated = true
		}
	}
	return a
}

func linear(e Env) model.CLIAuth {
	a := model.CLIAuth{Name: "linear"}
	a.EnvVars = envSet(e, "LINEAR_API_KEY")
	a.Authenticated = len(a.EnvVars) > 0
	return a
}

// ---------------------------------------------------------------- env

var benignEnv = regexp.MustCompile(`(?i)(_SOCK|_FILE|_PATH|_DIR|_HOME|_CONFIG)$|^(TERM_SESSION_ID|SECURITYSESSIONID|GPG_AGENT_INFO|XPC_.*|__CF.*)$`)

func secretEnv(e Env) []string {
	var names []string
	for _, kv := range e.Environ {
		name, val, ok := strings.Cut(kv, "=")
		if !ok || benignEnv.MatchString(name) {
			continue
		}
		if _, hit := secrets.ScanNamed(name, val); hit {
			names = append(names, name)
		}
	}
	sort.Strings(names)
	return names
}
