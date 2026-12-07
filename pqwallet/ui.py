"""A small read-only page on localhost. Spending stays on the command line."""

from __future__ import annotations

import html
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import unquote, urlparse

from .levels import DISPLAY_NETWORK
from .ops import status_report
from .store import Home


def serve(home: Home, port: int, bitcoind: Path | None) -> None:
    if port < 1 or port > 65535:
        raise SystemExit("port must be between 1 and 65535")

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            path = urlparse(self.path).path
            if path == "/":
                body = _page("PQ wallet", _index(home))
            elif path.startswith("/locks/"):
                name = unquote(path.removeprefix("/locks/").strip("/"))
                body = _page(name, _lock_page(home, name, bitcoind))
            else:
                self.send_error(404)
                return
            data = body.encode()
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(data)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(data)

        def log_message(self, fmt: str, *args) -> None:
            return

    class Server(ThreadingHTTPServer):
        allow_reuse_address = True

    server = Server(("127.0.0.1", port), Handler)
    print(f"pqwallet status on http://127.0.0.1:{port}/")
    print("Read only. Create, fund, and spend from the command line so the passphrase never enters the browser.")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nstopped")
    finally:
        server.server_close()


def _page(title: str, inner: str) -> str:
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{html.escape(title)}</title>
<style>
  :root {{ color-scheme: light dark; }}
  body {{ font: 16px/1.45 ui-sans-serif, system-ui, sans-serif; margin: 2rem auto; max-width: 46rem; padding: 0 1rem; }}
  h1 {{ font-size: 1.4rem; }}
  .warn {{ padding: 0.75rem 1rem; border: 1px solid #b45309; background: #fff7ed; color: #7c2d12; }}
  @media (prefers-color-scheme: dark) {{
    .warn {{ background: #431407; color: #fed7aa; border-color: #c2410c; }}
  }}
  table {{ border-collapse: collapse; width: 100%; }}
  th, td {{ text-align: left; padding: 0.35rem 0.5rem; border-bottom: 1px solid #9994; vertical-align: top; }}
  pre {{ white-space: pre-wrap; }}
  a {{ color: inherit; }}
</style>
</head>
<body>
<p class="warn">Experimental and unaudited. This page only reads lock records. It cannot spend, and it does not ask for your passphrase.</p>
{inner}
</body>
</html>
"""


def _index(home: Home) -> str:
    rows = []
    for lock in home.iter_locks():
        meta = lock.read_meta()
        name = html.escape(meta["name"])
        rows.append(
            "<tr>"
            f"<td><a href=\"/locks/{name}\">{name}</a></td>"
            f"<td>{html.escape(meta['kind'])}</td>"
            f"<td>{meta['level']}</td>"
            f"<td>{html.escape(DISPLAY_NETWORK[meta['network']])}</td>"
            f"<td>{html.escape(str(meta.get('status', '')))}</td>"
            f"<td>{html.escape(meta.get('address') or 'bare script')}</td>"
            "</tr>"
        )
    body = "".join(rows) or "<tr><td colspan=\"6\">No locks yet.</td></tr>"
    return f"""
<h1>Locks</h1>
<table>
<thead><tr><th>Name</th><th>Kind</th><th>Level</th><th>Network</th><th>Status</th><th>Address</th></tr></thead>
<tbody>{body}</tbody>
</table>
"""


def _lock_page(home: Home, name: str, bitcoind) -> str:
    try:
        report = status_report(home, name, bitcoind)
    except Exception as exc:
        report = f"Could not read this lock: {exc}"
    return f"<p><a href=\"/\">All locks</a></p><h1>{html.escape(name)}</h1><pre>{html.escape(report)}</pre>"
