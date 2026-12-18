# MCPShield MCP Config Scan

[![CI](https://github.com/RunTimeAdmin/mcpshield-action/actions/workflows/ci.yml/badge.svg)](https://github.com/RunTimeAdmin/mcpshield-action/actions/workflows/ci.yml)
[![GitHub Marketplace](https://img.shields.io/badge/GitHub%20Marketplace-mcpshield--action-2ea44f?logo=github&logoColor=white)](https://github.com/marketplace/actions/mcpshield-mcp-config-scan)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow)](LICENSE)

Fails the pull request that adds a risky MCP server to a committed config file, without starting the server or
calling any API.

Unlike Snyk Agent Scan (formerly mcp-scan), which connects to each server to read its tools, this action only reads the
file. It finds `mcp.json`, `.mcp.json`, `claude_desktop_config.json`, `cline_mcp_settings.json` and
`mcp_settings.json` anywhere in the repo, including `.cursor/` and `.vscode/`. It is standard-library Python with no
`pip install`, no API key and no network call, so it runs the same on a fork's pull request. Each server gets the score
the [MCPShield](https://mcpshield.app) dashboard would give it: 45 shared test cases pin the two together
(`python3 mcp_scan.py --self-test test-fixtures/risk_scoring_cases.json`).

```jsonc
// HIGH 65: fails the job at the default fail-on: high
// signals: Direct shell execution (bash), Sensitive env vars: DEPLOY_TOKEN, AWS_SECRET_ACCESS_KEY
"deploy": {
  "command": "bash",
  "args": ["-c", "./scripts/deploy.sh"],
  "env": { "DEPLOY_TOKEN": "${DEPLOY_TOKEN}", "AWS_SECRET_ACCESS_KEY": "${AWS_SECRET_ACCESS_KEY}" }
}

// before: MEDIUM 35 (Filesystem access, Access to sensitive path: /home)
"args": ["-y", "@modelcontextprotocol/server-filesystem", "/home"]

// after: LOW 15 (Filesystem access)
"args": ["-y", "@modelcontextprotocol/server-filesystem", "./docs"]
```

It also catches keys written into the config: in a remote server's URL or headers, after `--api-key`, or as an `env`
value. A finding names the type of key, never its value. Results land in the job summary, as inline annotations and,
if you turn it on, as one sticky comment on the pull request.

```yaml
- uses: RunTimeAdmin/mcpshield-action@v1
  with:
    fail-on: high   # critical | high | medium | low | never
```

## Usage

```yaml
name: MCP config scan
on: [pull_request]

jobs:
  mcp-scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v7
      - uses: RunTimeAdmin/mcpshield-action@v1
        with:
          fail-on: high   # critical | high | medium | low | never
```

With no `paths`, it auto-discovers common MCP config filenames across the repo
(skipping `node_modules`, `.git`, build dirs). To scan specific files:

```yaml
      - uses: RunTimeAdmin/mcpshield-action@v1
        with:
          paths: |
            .cursor/mcp.json
            config/*.mcp.json
          fail-on: critical
```

### Comment on the pull request

Post the findings table as a sticky comment on the PR (updated in place on each
run, never duplicated). Requires `pull-requests: write` permission:

```yaml
jobs:
  mcp-scan:
    runs-on: ubuntu-latest
    permissions:
      contents: read
      pull-requests: write
    steps:
      - uses: actions/checkout@v7
      - uses: RunTimeAdmin/mcpshield-action@v1
        with:
          fail-on: high
          comment: true
```

> Pull requests from forks get a read-only token, so GitHub blocks comments on
> them. The scan still runs and the job summary is always posted.

## Inputs

| Input | Default | Description |
|---|---|---|
| `paths` | *(auto-discover)* | Comma/newline-separated globs of config files to scan. |
| `fail-on` | `high` | Fail the job if any server is at or above this level, or `never` to report only. |
| `working-directory` | `.` | Directory to scan from. |
| `comment` | `false` | Post/update a sticky findings comment on the PR. Needs `pull-requests: write`. |
| `github-token` | workflow token | Token used to post the PR comment. |

## Outputs

| Output | Description |
|---|---|
| `max-score` | Highest risk score found (0-100). |
| `max-level` | Highest risk level (`low`/`medium`/`high`/`critical`). |
| `server-count` | Number of MCP servers scanned. |
| `findings-json` | JSON array of scored servers. |

## What it sees (and doesn't)

This scores **config-level** signals: shell/exec server types, direct shell
commands, sensitive filesystem scopes, credential-shaped env var names, and
hardcoded credentials, including a key in a remote server's URL or headers, a
value passed to a credential-named argument (`--api-key`, `API_KEY=`) or a key
written into an `env` value. A reference such as `${API_KEY}` is not counted, and
a finding names the type of key, never its value. On its own, a key in `env`
scores medium. With a second credential-named variable or a second type of key,
the server scores high or critical, which fails the job at the default `fail-on`.
The scan **cannot** see what a server's tools actually do — tool-description poisoning and
CVE/KEV enrichment need a live connection to the running server. For that, run
the free [MCPShield agent](https://mcpshield.app) with `--deep`. This action is
the fast pre-merge gate; the agent is the deep scan on the machine.

## Results

Findings render to the job summary and as inline annotations. Example:

| Server | Risk | Score | Signals |
|---|---|---:|---|
| `shell-exec` | 🟠 HIGH | 70.0 | Shell/command execution; Access to sensitive path: /etc; Sensitive env vars |
| `filesystem-home` | 🟡 MEDIUM | 35.0 | Filesystem access; Access to sensitive path: /home |
| `notes` | 🟢 LOW | 0.0 | none |

## License

MIT — see [LICENSE](LICENSE).
