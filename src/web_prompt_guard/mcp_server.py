"""Zero-dependency stdio JSON-RPC 2.0 MCP Server for web-prompt-guard."""
from __future__ import annotations

import json
import sys
from typing import Any

from . import __version__
from .sanitizer import fetch_and_sanitize, sanitize_text

SERVER_INFO = {"name": "web-prompt-guard", "version": __version__}

TOOLS = [
    {
        "name": "sanitize_untrusted_text",
        "description": "Strip hidden HTML/CSS prompt-injection blocks, invisible Unicode tag smuggling, and LLM hijack directives from untrusted HTML or plain text.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "content": {"type": "string", "description": "Raw untrusted HTML, markdown, or text"},
                "is_html": {"type": "boolean", "default": True},
            },
            "required": ["content"],
        },
    },
    {
        "name": "fetch_and_sanitize_url",
        "description": "Fetch an external HTTP/HTTPS webpage and return risk alerts plus fenced, prompt-injection-sanitized plain text.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "url": {"type": "string", "description": "Target HTTP/HTTPS URL"},
                "timeout": {"type": "integer", "default": 15},
            },
            "required": ["url"],
        },
    },
]


def handle_request(req: dict[str, Any]) -> dict[str, Any] | None:
    method = req.get("method", "")
    req_id = req.get("id")
    params = req.get("params") or {}

    if method == "notifications/initialized":
        return None
    if method == "initialize":
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "protocolVersion": "2024-11-05",
                "serverInfo": SERVER_INFO,
                "capabilities": {"tools": {}},
            },
        }
    if method == "tools/list":
        return {"jsonrpc": "2.0", "id": req_id, "result": {"tools": TOOLS}}
    if method == "tools/call":
        name = params.get("name")
        args = params.get("arguments") or {}
        try:
            if name == "sanitize_untrusted_text":
                rep = sanitize_text(str(args["content"]), is_html=bool(args.get("is_html", True)))
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {"content": [{"type": "text", "text": json.dumps(rep.to_dict(), indent=2, ensure_ascii=False)}]},
                }
            if name == "fetch_and_sanitize_url":
                rep = fetch_and_sanitize(str(args["url"]), timeout=int(args.get("timeout", 15)))
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {"content": [{"type": "text", "text": json.dumps(rep.to_dict(), indent=2, ensure_ascii=False)}]},
                }
            return {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32601, "message": f"Unknown tool: {name}"}}
        except Exception as exc:
            return {"jsonrpc": "2.0", "id": req_id, "result": {"isError": True, "content": [{"type": "text", "text": str(exc)}]}}

    return {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32601, "message": f"Method not found: {method}"}}


def run_stdio_server() -> int:
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        try:
            req = json.loads(line)
        except json.JSONDecodeError:
            continue
        resp = handle_request(req)
        if resp is not None:
            sys.stdout.write(json.dumps(resp, ensure_ascii=False) + "\n")
            sys.stdout.flush()
    return 0
