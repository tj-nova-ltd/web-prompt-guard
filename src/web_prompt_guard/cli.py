"""CLI entrypoint for web-prompt-guard."""
from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

from . import __version__
from .mcp_server import run_stdio_server
from .sanitizer import fetch_and_sanitize, sanitize_text


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(
        prog="web-prompt-guard",
        description="Zero-dependency indirect prompt-injection sanitizer & MCP server for AI agents.",
    )
    ap.add_argument("target", nargs="?", help="URL, local file path, or 'mcp' to launch stdio MCP server (reads stdin if omitted)")
    ap.add_argument("--plain", action="store_true", help="Treat input as plain text instead of HTML")
    ap.add_argument("--no-fence", action="store_true", help="Output clean text without untrusted-data boundary markers")
    ap.add_argument("--json", action="store_true", help="Emit full JSON risk & sanitization report")
    ap.add_argument("--fail-on-injection", action="store_true", help="Exit 1 if any prompt-injection pattern is detected")
    ap.add_argument("--timeout", type=int, default=15, help="HTTP fetch timeout in seconds")
    ap.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    args = ap.parse_args(argv)

    if args.target == "mcp":
        return run_stdio_server()

    if not args.target:
        raw = sys.stdin.read()
        rep = sanitize_text(raw, is_html=not args.plain, fence=not args.no_fence)
    elif re.match(r"^https?://", args.target, re.I):
        rep = fetch_and_sanitize(args.target, timeout=args.timeout, fence=not args.no_fence)
    else:
        raw = Path(args.target).read_text(encoding="utf-8", errors="replace")
        rep = sanitize_text(raw, is_html=not args.plain, fence=not args.no_fence)

    if args.json:
        print(json.dumps(rep.to_dict(), indent=2, ensure_ascii=False))
    else:
        if rep.injection_alerts_count > 0:
            print(
                f"[web-prompt-guard] Blocked {rep.injection_alerts_count} prompt-injection alert(s) "
                f"(risk={rep.risk_score}/100 {rep.risk_level}, hidden_blocks_removed={rep.hidden_blocks_removed})",
                file=sys.stderr,
            )
        print(rep.fenced_text)

    if args.fail_on_injection and rep.injection_alerts_count > 0:
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
