#!/usr/bin/env python3
"""Stdio-to-HTTP MCP bridge for Snatch (127.0.0.1:47717/mcp).

Reads newline-delimited JSON-RPC 2.0 messages from stdin, forwards them to
Snatch's localhost Streamable HTTP MCP server with `Authorization: Bearer`,
and writes responses to stdout.

Token resolution order:
  1. SNATCH_TOKEN environment variable (recommended via Pine secrets)
  2. ~/.config/snatch/token
"""

import os
import sys
import urllib.error
import urllib.request

MCP_URL = os.environ.get("SNATCH_MCP_URL", "http://127.0.0.1:47717/mcp")


def load_token() -> str:
    env_tok = os.environ.get("SNATCH_TOKEN", "").strip()
    if env_tok:
        return env_tok
    token_path = os.path.expanduser("~/.config/snatch/token")
    try:
        with open(token_path, "r", encoding="utf-8") as fh:
            return fh.read().strip()
    except OSError:
        return ""


def main() -> int:
    token = load_token()
    if not token:
        sys.stderr.write("snatch-mcp-stdio: missing SNATCH_TOKEN and ~/.config/snatch/token\n")
        return 1

    for raw_line in sys.stdin:
        line = raw_line.strip()
        if not line:
            continue
        req = urllib.request.Request(
            MCP_URL,
            data=line.encode("utf-8"),
            method="POST",
            headers={
                "Content-Type": "application/json",
                "Accept": "application/json",
                "Authorization": f"Bearer {token}",
            },
        )
        try:
            with urllib.request.urlopen(req, timeout=30) as resp:
                body = resp.read().decode("utf-8").strip()
                if body:
                    sys.stdout.write(body + "\n")
                    sys.stdout.flush()
        except urllib.error.HTTPError as exc:
            err_body = exc.read().decode("utf-8", errors="replace").strip()
            sys.stderr.write(f"snatch-mcp-stdio HTTP {exc.code}: {err_body}\n")
            sys.stderr.flush()
        except Exception as exc:
            sys.stderr.write(f"snatch-mcp-stdio error: {exc}\n")
            sys.stderr.flush()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
