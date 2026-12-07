# agentguard

AI coding tools such as Claude Code and Cursor can run commands, read files and
call outside services on your behalf. agentguard looks at how those tools are set
up on your computer and tells you what could go wrong: passwords and keys they
can reach, add-ons that are set up unsafely, and settings that let them act
without asking you first.

It checks Claude Code, Claude Desktop, Cursor, VS Code, Windsurf, Gemini CLI and Zed.

A few things you can rely on:

- **It only looks.** agentguard reads settings files and never changes them. The
  one command it runs by default is `gh auth status`, to see which GitHub account
  is signed in.
- **It never shows your secrets.** When it finds a password or key, the report
  says what kind of secret it is and how long it is, with at most a short
  recognisable prefix such as `ghp_`. It never prints the value itself.
- **It has nothing extra to install.** It is written in Go and uses only the
  standard library.

## A note on MCP servers

Most of what agentguard checks involves MCP servers. These are add-ons that give
an AI tool new abilities, such as reading your GitHub issues or querying a
database. Each one is a program the AI tool starts on your computer, or a web
service it connects to. They are useful, and they are also the easiest way for
an AI tool to end up with more access than you meant to give it.

## Usage

Build it first:

```sh
go build -o bin/agentguard ./cmd/agentguard
```

Then run a scan:

```sh
agentguard scan                           # print a report to the terminal
agentguard scan --path ~/code/app         # also check the settings inside a project (can be repeated)
agentguard scan --format json --output report.json
agentguard scan --format sarif > agentguard.sarif    # for GitHub code scanning
agentguard scan --min-severity medium --fail-on high # for CI: exit with code 2 on a high or critical finding
```

### Looking inside the servers

By default agentguard only reads settings files. Add `--introspect` and it will
also start each MCP server that runs on your computer, the same way your AI tool
would, and ask it which tools it offers:

```sh
agentguard scan --introspect
```

This lets it catch a server whose tool descriptions contain hidden instructions
for the AI. It also saves a fingerprint of every tool in
`~/.agentguard/state.json`, so the next scan can tell you if a server has quietly
changed what its tools do.

Starting a server means running its command, so agentguard is careful about which
ones it starts. Servers that come from files inside a project (`.mcp.json`,
`.cursor/mcp.json`, `.vscode/mcp.json`, `.gemini/settings.json`) are left alone,
because anyone who can change the project can put any command in those files.
Once you have read them and trust them, add `--introspect-project-servers` to
include them.

## What it checks

Every finding has a rule ID, which appears in the report.

| Rule | Severity | What it means |
|---|---|---|
| FLOW-001 | Medium to critical | One AI tool can read private data, take in content from strangers (web pages, tickets, emails) and send data out. Together, those three let a malicious web page or ticket trick the AI into leaking your data. |
| MCP-TP-001, MCP-TP-002 | High to critical | A server's tool description contains instructions aimed at the AI, or invisible characters that hide them from you. Needs `--introspect`. |
| DRIFT-001 | High | A server's tools have changed since the last scan. A server can behave well until you approve it and then change. Needs `--introspect`. |
| CRED-001 | High | A password or key is written directly into a server's settings. |
| AUTH-001 | High | A server on another machine is reached over plain HTTP, so everything sent to it can be read on the way. |
| PERM-001 | High | A file-access server is allowed to read your whole home folder or disk. |
| PERM-002 | Medium | A server can run any shell command. |
| PIN-001 | Low | A server is downloaded fresh each time it starts, with no fixed version, so you get whatever was published last. |
| REPO-001 | Low | A project defines its own servers. Anyone who can change the project can change them. |
| CC-001 to CC-010 | Info to high | Claude Code settings that remove safety checks: no company-wide policy, permission prompts turned off, any shell command allowed, powerful commands approved in advance, no rule protecting secret files, project servers trusted automatically, and hooks. |
| AWS, GH, K8S, GCP, AZ, TF, LIN | Low to high | Accounts you are signed in to on the command line, which an AI tool can use too. Examples are long-lived AWS keys, a GitHub login with admin rights, and a Kubernetes setup pointing at production. |
| ENV-001 | Medium | Passwords or keys are set as environment variables in your shell, where every program you start can read them. |

## How a scan works

A scan goes through these steps in order:

```
find AI tools ─────┐
                   ├─► start servers (optional) ─► apply rules ─► write report
find signed-in     │              │                    ▲
accounts ──────────┘              └─ saved fingerprints ┘
```

1. **Find the AI tools and their settings.** agentguard reads the settings files
   for each AI tool it knows about, including settings an employer may have
   installed. It also looks inside projects: the folder you run it from, any you
   name with `--path`, and the projects Claude Code already knows about. Use
   `--no-known-projects` to leave those last ones out.
2. **Find the accounts you are signed in to.** It checks for saved logins for AWS,
   GitHub, Kubernetes, Google Cloud, Azure, Terraform and Linear, and notes which
   environment variables look like they hold secrets. It records their names, not
   their values.
3. **Start the servers, if you asked it to.** With `--introspect`, it starts up
   to four servers at a time and collects their tool lists. Each server gets 15
   seconds, which you can change with `--timeout`. If one fails to start, the
   scan notes it and carries on.
4. **Apply the rules.** Every rule runs against what was found. Duplicate findings
   are removed and the rest are sorted with the most serious first. If tools were
   collected, they are compared with the fingerprints saved by the previous scan.
5. **Save the fingerprints.** After a scan with `--introspect`, the current tool
   fingerprints are saved for next time. Use `--no-state` to skip this.
6. **Write the report.** Findings below `--min-severity` are left out. `--fail-on`
   still counts every finding, including the ones left out, when it decides
   whether to exit with code 2.

## Code layout

```
cmd/agentguard        the command itself: its options and the steps of a scan
internal/discovery    finds AI tools, their MCP servers and Claude Code settings
internal/clis         finds the command-line accounts you are signed in to
internal/introspect   starts an MCP server and asks for its tools
internal/rules        the checks that produce findings
internal/report       writes the report as text, JSON or SARIF
internal/secrets      recognises passwords and keys, and hides them in output
internal/state        saves tool fingerprints between scans
internal/model        the data types the other packages share
internal/jsonc        reads JSON files that contain comments
```

## Not yet supported

- Looking inside servers that run on another machine. Only servers started on
  your own computer can be inspected with `--introspect`.
- Codex CLI, JetBrains IDEs and GitHub Copilot organisation policies.
- Windows.
- Checking how new a server's package is or who publishes it, which would help
  spot lookalike packages.

## License

Apache-2.0. See [LICENSE](LICENSE).
