# mcp-doctor

**Your MCP servers are running with more access than you think. This finds the ones that are broken, unpinned, or holding a live API key in plain text.**

[![CI](https://github.com/RGCAMER/mcp-doctor/actions/workflows/ci.yml/badge.svg)](https://github.com/RGCAMER/mcp-doctor/actions/workflows/ci.yml)
[![Python 3.8+](https://img.shields.io/badge/python-3.8%2B-blue.svg)](https://www.python.org/downloads/)
[![Zero dependencies](https://img.shields.io/badge/dependencies-0-brightgreen.svg)](#why-zero-dependencies)
[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)

Every MCP client keeps its own JSON file: Claude Desktop, Claude Code, Cursor, VS Code, Windsurf. Nothing validates them. A wrong path fails silently at startup, `npx some-server` with no version means the next `npm` release runs new code with your tokens, and `claude_desktop_config.json` is where a lot of people paste a real `GITHUB_TOKEN` that then ends up in a dotfiles repo or a screenshot.

`mcp-doctor` reads every config it can find, checks all of it, and prints what to fix. One command, no account, no network calls, no dependencies.

## Quick start

```bash
pipx install git+https://github.com/RGCAMER/mcp-doctor.git
mcp-doctor
```

Or run it straight from a clone:

```bash
git clone https://github.com/RGCAMER/mcp-doctor.git
cd mcp-doctor
python3 -m mcp_doctor
```

Sample run against [`examples/claude_desktop_config.json`](examples/claude_desktop_config.json):

```text
mcp-doctor 0.1.0: 1 config file(s), 6 server(s)

claude_desktop_config.json  (examples/claude_desktop_config.json)
  error   MCP002 [empty] server entry has no 'command' and no 'url'
          hint: Add a command for a local server, or a url for a remote one.
  error   MCP005 [github] env 'GITHUB_PERSONAL_ACCESS_TOKEN' holds a GitHub token
          evidence: GITHUB_PERSONAL_ACCESS_TOKEN=ghp_...Q7r8
          hint: Move it to your OS keychain or a secrets manager and pass a reference instead.
  warning MCP004 [filesystem] '@modelcontextprotocol/server-filesystem' is installed without a version
          evidence: @modelcontextprotocol/server-filesystem
          hint: Pin it, for example @modelcontextprotocol/server-filesystem@1.4.2, so an update cannot silently change what runs.
  warning MCP004 [postgres] 'mcp-server-postgres' is installed without a version
          evidence: mcp-server-postgres
          hint: Pin it, for example mcp-server-postgres@1.4.2, so an update cannot silently change what runs.
  warning MCP006 [legacy] server pipes a download into a shell and wraps a shell command
          evidence: bash -c, | sh
          hint: Review the server source before giving it this level of access.
  warning MCP008 [remote-search] remote endpoint uses plain HTTP (mcp.search.example.com)
          evidence: http://mcp.search.example.com/sse
          hint: Switch to https:// so tool calls and tokens are not sent in clear text.
  warning MCP011 [postgres] references $DB_PASSWORD, which is not set
          evidence: DB_PASSWORD
          hint: Set it in your shell profile or in the server's env block.
  info    MCP010 [filesystem] server is given access to '/'
          evidence: /
          hint: Point it at the project directory it actually needs.

2 error(s), 5 warning(s), 1 info in 6 server(s)
```

Exit code is `1` when anything at or above `--fail-on` (default: `error`) is found, so it drops into CI and pre-commit hooks unchanged.

## What it checks

| Rule | Severity | What it catches |
| --- | --- | --- |
| `MCP001` | error | Config is not valid JSON (accepts `//` comments and trailing commas) |
| `MCP002` | error | Server has neither `command` nor `url`, so it can never start |
| `MCP003` | error | `command` is not on `PATH`, or the absolute path does not exist |
| `MCP004` | warning | `npx` / `uvx` / `docker` package with no pinned version, or on `@latest` |
| `MCP005` | error | Live-looking secret in `env`, `args` or the remote `url` (GitHub, OpenAI, AWS, Slack, Stripe, Google, JWTs, private keys, high-entropy strings) |
| `MCP006` | warning | Shell-wrapped servers: `bash -c`, `curl \| sh`, `sudo`, `--privileged`, `rm -rf` |
| `MCP007` | warning | The same server name defined differently in two clients, so one of them is running something you did not expect |
| `MCP008` | warning | Remote endpoint over plain `http://` (localhost is allowed) |
| `MCP009` | warning | Transport value no client understands |
| `MCP010` | info | Server handed `/`, `~` or `$HOME` instead of a project directory |
| `MCP011` | warning | Config references an environment variable that is not set |

Run `mcp-doctor --list-rules` for the same table from the terminal.

## Usage

```bash
mcp-doctor                            # every known config + the current directory
mcp-doctor path/to/config.json        # one file
mcp-doctor ./my-project               # project configs (.mcp.json, .cursor/mcp.json, .vscode/mcp.json)
mcp-doctor --config ~/.claude.json    # add an extra file
mcp-doctor --json                     # machine readable
mcp-doctor --sarif > results.sarif    # GitHub code scanning / any SARIF viewer
mcp-doctor --fail-on warning          # strict mode for CI
mcp-doctor --fail-on never            # report only
```

Secrets are never printed in full: evidence is masked to the first and last four characters. mcp-doctor does not start your servers, does not resolve DNS, and never sends a request anywhere.

## Where it looks

| Client | Path |
| --- | --- |
| Claude Desktop | `~/Library/Application Support/Claude/claude_desktop_config.json` (macOS), `~/.config/Claude/claude_desktop_config.json` (Linux), `%APPDATA%/Claude/claude_desktop_config.json` (Windows) |
| Claude Code | `~/.claude.json` (including per-project `mcpServers`) and `.mcp.json` |
| Cursor | `~/.cursor/mcp.json` and `.cursor/mcp.json` |
| VS Code | `.vscode/mcp.json` and the user-level `mcp.json` |
| Windsurf | `~/.codeium/windsurf/mcp_config.json` |
| Cline | `~/.cline/mcp.json` |

Anything else: pass the path on the command line.

## In CI

```yaml
- name: MCP config check
  run: |
    pip install git+https://github.com/RGCAMER/mcp-doctor.git
    mcp-doctor --fail-on warning
```

If your repo commits an example MCP config, this keeps a real token from ever landing in it.

## Why zero dependencies

A security tool that pulls in half of PyPI to check a JSON file is asking for trust it has not earned. mcp-doctor is pure standard library: one `python3 -m mcp_doctor` works on any machine, in any container, offline.

## Tests

```bash
python3 -m unittest discover -s tests -t . -v
```

58 tests cover the JSONC reader, config discovery, every rule, and the CLI contract (exit codes, JSON and SARIF shapes). CI runs them on Linux, macOS and Windows across Python 3.8, 3.10 and 3.12.

## Contributing

A new rule is a small function in `mcp_doctor/checks.py` plus a row in `RULES` and a test. Keep the false-positive rate near zero: a rule that cries wolf gets the whole tool uninstalled. Bug reports with a config snippet that reproduces the miss are the most useful thing you can send.

## License

MIT. See [LICENSE](LICENSE).
