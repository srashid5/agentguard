package discovery

import (
	"path/filepath"
	"regexp"
	"strings"

	"agentguard/internal/model"
)

// Flags (per launcher) that consume the following argument.
var (
	npxValueFlags    = set("-c", "--call", "--registry", "--cache", "--userconfig", "-w", "--workspace")
	uvxValueFlags    = set("--python", "-p", "--with", "--index-url", "--extra-index-url", "--index", "--constraint", "-c")
	dockerValueFlags = set("-e", "--env", "-v", "--volume", "--name", "-p", "--publish", "--network", "--net",
		"--mount", "-w", "--workdir", "--env-file", "-u", "--user", "--entrypoint", "-l", "--label",
		"--platform", "--add-host", "--cap-add", "--cap-drop", "--memory", "-m", "--cpus", "--pull")
)

func set(xs ...string) map[string]bool {
	m := map[string]bool{}
	for _, x := range xs {
		m[x] = true
	}
	return m
}

// firstPositional returns the first non-flag argument, skipping values of
// flags listed in valueFlags.
func firstPositional(args []string, valueFlags map[string]bool) string {
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			if i+1 < len(args) {
				return args[i+1]
			}
			return ""
		}
		if strings.HasPrefix(a, "-") {
			if !strings.Contains(a, "=") && valueFlags[a] {
				i++
			}
			continue
		}
		return a
	}
	return ""
}

func flagValue(args []string, names ...string) string {
	for i, a := range args {
		for _, n := range names {
			if a == n && i+1 < len(args) {
				return args[i+1]
			}
			if strings.HasPrefix(a, n+"=") {
				return strings.TrimPrefix(a, n+"=")
			}
		}
	}
	return ""
}

func parsePackage(s *model.MCPServer) {
	if s.Command == "" {
		return
	}
	base := strings.TrimSuffix(strings.TrimSuffix(filepath.Base(s.Command), ".cmd"), ".exe")
	args := s.Args
	var pkg string
	kind := "" // npm | python | docker
	switch base {
	case "npx", "bunx":
		kind = "npm"
		if p := flagValue(args, "-p", "--package"); p != "" {
			pkg = p
		} else {
			pkg = firstPositional(args, npxValueFlags)
		}
	case "pnpm", "yarn":
		if len(args) > 0 && args[0] == "dlx" {
			kind = "npm"
			pkg = firstPositional(args[1:], npxValueFlags)
		}
	case "npm":
		if len(args) > 0 && (args[0] == "exec" || args[0] == "x") {
			kind = "npm"
			if p := flagValue(args, "-p", "--package"); p != "" {
				pkg = p
			} else {
				pkg = firstPositional(args[1:], npxValueFlags)
			}
		}
	case "uvx":
		kind = "python"
		if p := flagValue(args, "--from"); p != "" {
			pkg = p
		} else {
			pkg = firstPositional(args, uvxValueFlags)
		}
	case "uv":
		if len(args) > 1 && args[0] == "tool" && args[1] == "run" {
			kind = "python"
			if p := flagValue(args, "--from"); p != "" {
				pkg = p
			} else {
				pkg = firstPositional(args[2:], uvxValueFlags)
			}
		}
	case "pipx":
		if len(args) > 0 && args[0] == "run" {
			kind = "python"
			if p := flagValue(args, "--spec"); p != "" {
				pkg = p
			} else {
				pkg = firstPositional(args[1:], uvxValueFlags)
			}
		}
	case "docker", "podman":
		for i, a := range args {
			if a == "run" {
				kind = "docker"
				pkg = firstPositional(args[i+1:], dockerValueFlags)
				break
			}
		}
	}
	if kind == "" {
		s.Launcher = "local"
		s.Pinned = true // not fetched from a registry at launch
		return
	}
	s.Launcher = base
	if pkg == "" {
		return
	}
	switch kind {
	case "npm":
		s.Package, s.PackageVersion = splitNpm(pkg)
		s.Pinned = isFullVersion(s.PackageVersion)
	case "python":
		s.Package, s.PackageVersion = splitPython(pkg)
		s.Pinned = isExactVersion(s.PackageVersion)
	case "docker":
		s.Package, s.PackageVersion = splitDocker(pkg)
		// Tags are mutable; a digest is the real pin. A full version tag is
		// accepted, a floating one (latest, main, stable, 1, 1.2) is not.
		s.Pinned = strings.HasPrefix(s.PackageVersion, "sha256:") || isFullVersion(s.PackageVersion)
	}
}

func splitNpm(p string) (string, string) {
	if i := strings.LastIndex(p, "@"); i > 0 {
		return p[:i], p[i+1:]
	}
	return p, ""
}

func splitPython(p string) (string, string) {
	for _, sep := range []string{"==", "@"} {
		if i := strings.Index(p, sep); i > 0 {
			return p[:i], p[i+len(sep):]
		}
	}
	return p, ""
}

func splitDocker(img string) (string, string) {
	if i := strings.Index(img, "@"); i > 0 {
		return img[:i], img[i+1:]
	}
	slash := strings.LastIndex(img, "/")
	if i := strings.LastIndex(img, ":"); i > slash {
		return img[:i], img[i+1:]
	}
	return img, ""
}

var fullVersionRe = regexp.MustCompile(`^v?\d+\.\d+\.\d+([-+.][0-9A-Za-z.+-]*)?$`)

// isFullVersion requires major.minor.patch. npm resolves a partial version
// such as pkg@1 or pkg@1.2 to the newest matching release, so it floats.
func isFullVersion(v string) bool { return fullVersionRe.MatchString(v) }

// isExactVersion accepts any literal version without range syntax. It suits
// Python, where pkg==1.2 names exactly one release.
func isExactVersion(v string) bool {
	if v == "" || v == "latest" || v == "next" || v == "*" {
		return false
	}
	if strings.ContainsAny(v, "^~><=*| ") || strings.Contains(v, ".x") {
		return false
	}
	return v[0] >= '0' && v[0] <= '9' || v[0] == 'v' && len(v) > 1 && v[1] >= '0' && v[1] <= '9'
}
