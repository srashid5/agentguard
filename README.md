# agentguard

Finds risky AI-agent and MCP configurations on a developer machine: what Claude Code,
Cursor, VS Code, Windsurf, Gemini CLI, Zed and Claude Desktop can reach, which
credentials they inherit, and where one prompt injection could leak data.

- **Read-only by default.** Reads config files. It never modifies anything.
- **Never outputs secrets.** Reports only the type, a short prefix and a one-way fingerprint.
- **No third-party dependencies.** Go standard library only.

## Usage

```sh
go build -o bin/agentguard ./cmd/agentguard

agentguard scan                         # human-readable report
agentguard scan --path ~/code/app       # also check repo-level configs (repeatable)
agentguard scan --format json --output report.json
agentguard scan --format sarif > agentguard.sarif   # GitHub code scanning
agentguard scan --min-severity medium --fail-on high  # CI: exit 2 on high+
agentguard scan --introspect            # START local MCP servers to list tools
```

`--introspect` runs each configured stdio MCP server, as your AI client would, to
check tool descriptions for poisoning. It also records tool hashes in
`~/.agentguard/state.json`, so later scans can detect changed tool definitions.

## What it checks

| Rule | Severity | Check |
|---|---|---|
| FLOW-001 | Med–Crit | Toxic flow: private data + untrusted input + outbound channel reachable by one agent |
| MCP-TP-001/002 | High–Crit | Tool poisoning: hidden instructions or invisible Unicode in tool definitions (`--introspect`) |
| DRIFT-001 | High | Tool definitions changed since the last scan ("rug pull") |
| CRED-001 | High | Plaintext credentials in MCP env, headers, args or URLs |
| AUTH-001 | High | Remote MCP server over plain HTTP |
| PERM-001/002 | Med–High | Filesystem server with home/root access; shell-exec MCP servers |
| PIN-001 | Low | Unpinned `npx`/`uvx`/`docker` server packages |
| REPO-001 | Low | Repo-supplied MCP servers (`.mcp.json`, `.vscode/mcp.json`, …) |
| CC-001…010 | Info–High | Claude Code policy: no managed settings, bypass mode, blanket Bash allows, wildcard CLI allows, no secret deny rules, auto-approved project servers, hooks |
| AWS/GH/K8S/GCP/AZ/TF/LIN | Low–High | Credentials an agent inherits via shell: long-lived AWS keys, admin-scoped gh tokens, prod kube context, … |
| ENV-001 | Medium | Secrets exported in the shell environment |

## How a scan works

`agentguard scan` runs one pass through these stages:

```
discovery ──┐
            ├─► inventory ──► [introspect] ──► rules ──► filter ──► report
clis ───────┘                      │             ▲
                                   └── state ────┘
```

1. **Discover.** `discovery` reads the config files of each supported AI client at
   user, project and managed scope, and builds an inventory of clients, MCP servers
   and Claude Code settings. Projects come from `--path` (default: the current
   directory) plus those listed in `~/.claude.json`, unless `--no-known-projects` is set.
2. **Collect credentials.** `clis` adds what an agent would inherit through the
   shell: aws, kubectl, gcloud, az, terraform and Linear credential files, and the
   names of secret-looking environment variables. This stage reads files, with one
   exception: it runs `gh auth status` if `gh` is installed.
3. **Introspect (only with `--introspect`).** `introspect` starts each enabled stdio
   MCP server, up to four at a time with a per-server `--timeout`, and records its
   tool definitions. A server that fails is noted and the scan continues.
4. **Evaluate.** `rules` runs every rule group over the inventory, drops duplicate
   findings and sorts them by severity. Drift detection compares the introspected
   tools against the hashes saved by the previous scan.
5. **Save state.** After an introspecting scan, `state` writes the current tool
   hashes to `~/.agentguard/state.json` for the next run (skipped with `--no-state`).
6. **Report.** Findings below `--min-severity` are hidden, and `report` writes
   text, JSON or SARIF. `--fail-on` is checked against all findings, including
   hidden ones, and sets exit code 2.

Secret values never reach the report: `secrets` reduces each one to its type, a
short prefix and a fingerprint.

## Layout

```
cmd/agentguard        CLI entrypoint: flags and the scan pipeline
internal/discovery    AI clients, MCP configs, Claude Code settings (read-only)
internal/clis         aws / gh / kubectl / gcloud / az / terraform credential posture
internal/introspect   stdio MCP client (opt-in)
internal/rules        findings engine
internal/report       text, JSON, SARIF output
internal/secrets      credential detection and redaction
internal/state        tool-definition hashes kept between scans
internal/model        shared types: inventory, servers, findings
internal/jsonc        parser for JSON with comments
```

## Not yet supported
- Introspecting remote (HTTP/SSE) MCP servers
- Codex CLI (TOML config), JetBrains, Copilot org policies
- Windows paths
- Registry lookups for package age and maintainers (typosquat detection)

## License
Apache-2.0. See [LICENSE](LICENSE).
