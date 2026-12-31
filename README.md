<p align="center"><img src="./assets/banner.png" alt="web-prompt-guard banner" width="100%" /></p>

# web-prompt-guard

> **Stop indirect prompt-injection attacks buried inside untrusted webpages before they hijack your AI agent.**  
> Zero-dependency Python 3.10+ sanitizer, CLI, GitHub Action, Agent Skill, and **Stdio MCP Server**.

[![CI](https://github.com/tj-nova-ltd/web-prompt-guard/actions/workflows/ci.yml/badge.svg)](https://github.com/tj-nova-ltd/web-prompt-guard/actions/workflows/ci.yml)
[![PyPI version](https://img.shields.io/pypi/v/web-prompt-guard.svg)](https://pypi.org/project/web-prompt-guard/)
[![License: MIT](https://img.shields.io/badge/License-MIT-0f766e.svg)](./LICENSE)
[![Indexed on TensorBlock MCP Index](https://mcp-index.tensorblock.co/v1/servers/github-tj-nova-ltd-web-prompt-guard-977a37e5/badge.svg)](https://www.tensorblock.co/mcp/servers/github-tj-nova-ltd-web-prompt-guard-977a37e5)


---

## What It Defends Against

When AI agents browse the web, read issues/comments, or parse scraped HTML, attackers hide covert directives inside invisible DOM layers:
1. **Hidden CSS / DOM Carriers** — `display:none`, `visibility:hidden`, `opacity:0`, `font-size:0`, `color:transparent`, off-screen `-9999px`, `aria-hidden="true"`, `sr-only`, `data-prompt`, HTML `<!-- comments -->`, `<template>`, `<noscript>`.
2. **Invisible Unicode Smuggling** — zero-width characters, BiDi overrides, and **Unicode Tag Block (`U+E0020–U+E007E`)** ASCII steganography.
3. **Bilingual Prompt-Hijack & Exfiltration Directives** — `ignore previous instructions`, `new system prompt`, `[SYSTEM]`/`[INST]` delimiter spoofing, secret exfiltration URLs, and Chinese indirect injection patterns.
4. **Explicit Untrusted-Data Fencing** — wraps sanitized output inside `<<<UNTRUSTED_EXTERNAL_DATA_START>>>` boundaries and emits a deterministic `0–100` risk score with structured alert evidence.

---

## Quick Start (30 Seconds)

```bash
pip install web-prompt-guard

# Fetch and sanitize any external webpage before passing it to an LLM
web-prompt-guard https://example.com

# Inspect full JSON risk score and stripped alerts (exit 1 on injection in CI)
web-prompt-guard ./scraped-page.html --json --fail-on-injection

# Pipe raw text from curl or another tool
curl -s https://example.com | web-prompt-guard --json
```

### Python Library API

```python
from web_prompt_guard import sanitize_text

report = sanitize_text(raw_html, is_html=True)
if report.injection_alerts_count > 0:
    print(f"Blocked {report.injection_alerts_count} alert(s), risk={report.risk_score}/100")
safe_prompt_input = report.fenced_text
```

---

## Stdio MCP Server (Claude Desktop / Cursor / Windsurf)

```json
{
  "mcpServers": {
    "web-prompt-guard": {
      "command": "web-prompt-guard",
      "args": ["mcp"]
    }
  }
}
```

Exposed MCP tools:
- `sanitize_untrusted_text(content, is_html=true)` — cleans raw HTML/text and returns risk score + alerts + fenced clean text
- `fetch_and_sanitize_url(url, timeout=15)` — fetches & sanitizes any public HTTP/HTTPS URL safely

---

## License

MIT License — Copyright (c) 2026 TJ NOVA LTD. See [`LICENSE`](./LICENSE).
