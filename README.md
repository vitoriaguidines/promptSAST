# PromptSAST

**Static security analysis for LLM apps.** PromptSAST finds leaked secrets in prompts, risky MCP servers, unsafe handling of model output and prompt injection paths in your code, and reports them to GitHub code scanning in your pull requests.

[![CI](https://github.com/vitoriaguidines/promptSAST/actions/workflows/ci.yml/badge.svg)](https://github.com/vitoriaguidines/promptSAST/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
![Python 3.12+](https://img.shields.io/badge/python-3.12%2B-blue)
![Status: pre-release](https://img.shields.io/badge/status-pre--release-orange)

> **Status:** under active development toward **v0.1** (target: end of January 2027).
> The CLI, the five v0.1 rules, SARIF output and the GitHub Action work today; the first
> tagged release is next. See the [roadmap](#roadmap).

## Why

Teams are shipping chatbots, RAG pipelines and agents with the same old risks (hardcoded secrets,
unpinned dependencies, untrusted input turned into code) plus new ones: prompt injection, tools
with too much power, and model output trusted as if it were safe.

Traditional SAST tools don't look at prompts or MCP server configs. PromptSAST covers that gap in
the place where SAST already runs: the CI pipeline. Every rule maps to the
[OWASP Top 10 for LLM Applications](https://genai.owasp.org/llm-top-10/).

PromptSAST is a static check, not a runtime firewall. It catches common, avoidable mistakes early,
before they are merged; it does not promise to detect every attack.

## Rules (v0.1)

| ID | Detects | Example | OWASP LLM | Status |
| --- | --- | --- | --- | --- |
| PSAST001 | Secret inside a prompt or prompt template | `"Use the key sk-... to..."` | LLM02, LLM07 | implemented |
| PSAST002 | MCP server without a pinned version | `npx some-mcp-server@latest`, Docker `:latest` | LLM03 | implemented |
| PSAST003 | Over-privileged MCP server | filesystem root `/`, shell execution, broad tokens | LLM06 | implemented |
| PSAST004 | Model output used without validation | LLM response reaching `eval`, `exec`, `subprocess`, SQL or HTML | LLM05 | implemented |
| PSAST005 | User input interpolated into the system prompt | f-string with user input in the `system` message | LLM01 | implemented |

Each rule ships with a severity, an OWASP reference, a suggested fix, and tests with at least one
vulnerable and one safe example.
[docs/rules.md](docs/rules.md) explains each rule: why it matters, what it detects, how to fix it
and what it does not see. Code scanning alerts link to the matching section.

## Quick start

### GitHub Action

Add a workflow such as `.github/workflows/promptsast.yml`:

```yaml
name: PromptSAST
on:
  push:
    branches: [main]
  pull_request:

permissions:
  contents: read
  security-events: write  # to upload findings to code scanning

jobs:
  promptsast:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v7
      - uses: vitoriaguidines/promptSAST@main  # pin a release tag or commit SHA once v0.1.0 is out
```

The action scans the repository, uploads the findings as SARIF so they appear in the
**Security** tab and in pull requests, and then fails the job if any finding is at or above
`fail-on`. The upload happens first, so a failed check still shows what it found.
[This repository's demo workflow](.github/workflows/promptsast-demo.yml) runs it on a
[deliberately vulnerable example](examples/vulnerable-agent/).

| Input | Default | Description |
| --- | --- | --- |
| `path` | `.` | File or directory to scan, relative to the repository root |
| `fail-on` | `high` | `low`, `medium`, `high` or `never` |
| `sarif-file` | `promptsast.sarif` | Where to write the SARIF report; empty to skip it |
| `upload-sarif` | `true` | Upload to code scanning (private repositories need GitHub Advanced Security) |
| `category` | `promptsast` | Code scanning category, to keep these results apart from other tools |

Outputs: `exit-code` (`0` passed, `1` findings at or above `fail-on`) and `sarif-file`.

### Command line

Run from source (requires [uv](https://docs.astral.sh/uv/)):

```bash
uvx --from git+https://github.com/vitoriaguidines/promptSAST promptsast scan path/to/your/project
```

```text
promptsast scan [PATH] [--fail-on high|medium|low|never] [--sarif FILE]
```

`--fail-on` (default `high`) sets the exit code: PromptSAST exits with `1` when any finding is at
or above that severity, so it can block a pull request in CI.

`--sarif FILE` also writes the findings as [SARIF 2.1.0](https://docs.oasis-open.org/sarif/sarif/v2.1.0/sarif-v2.1.0.html),
the format GitHub code scanning reads. Run it from the repository root so file paths match.

## How it works

```text
files ──► readers ──► rules ──► findings ──► terminal
          (Python AST,                   └──► SARIF ──► GitHub code scanning
           MCP config)
```

- **Readers** parse Python source and MCP client configs (`.mcp.json`, `mcp.json`,
  `claude_desktop_config.json`).
- **Rules** are independent: one file and one test module per rule.
- **Reporters** turn findings into terminal output or SARIF.

## Roadmap

**v0.1: first public release**
- [x] Core model, file discovery, CLI and terminal reporter
- [x] Python AST and MCP config readers
- [x] Rules PSAST001 to PSAST005 with vulnerable and safe test fixtures
- [x] SARIF reporter (`--sarif`), checked against the official SARIF 2.1.0 schema
- [x] SARIF upload validated in GitHub code scanning
- [x] Composite GitHub Action
- [x] CI with ruff, mypy and pytest, plus PromptSAST scanning itself

**v0.2: adoption**
- [ ] PyPI package (`pip install promptsast`) and GitHub Marketplace listing
- [ ] Config file to enable/disable rules and ignore paths
- [ ] One documentation page per rule

**Later**
- [ ] JavaScript/TypeScript support
- [ ] New rules: system prompt leakage, unbounded consumption, agent tools without confirmation
- [ ] Pull request summary comment

## Development

```bash
uv sync
uv run pytest
uv run ruff check . && uv run ruff format --check .
uv run mypy src tests
```

I use AI coding assistants during development; every change is reviewed, tested and committed by me.

## License

[MIT](LICENSE)
