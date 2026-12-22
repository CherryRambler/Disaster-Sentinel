"""A small website for the demonstration sandbox. Run by the agent, never as root.

    python -m sentinel.agent.sandbox_web --dir <folder> --port 8090 --name sandbox-web

It serves files from one folder on 127.0.0.1 only, and answers 404 instead of listing
a folder, so a deleted index.html really makes the site fail its health check.
"""
from __future__ import annotations

import argparse
import functools
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer


class Handler(SimpleHTTPRequestHandler):
    server_version = "SentinelSandbox/1.0"

    def list_directory(self, path):  # noqa: D401 - matches the parent signature
        self.send_error(404, "Not found")
        return None

    def log_message(self, format, *args):  # Quiet: the agent watches health, not access logs.
        pass


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--dir", required=True)
    parser.add_argument("--port", type=int, required=True)
    parser.add_argument("--name", required=True)
    args = parser.parse_args()
    handler = functools.partial(Handler, directory=args.dir)
    with ThreadingHTTPServer(("127.0.0.1", args.port), handler) as httpd:
        httpd.serve_forever()


if __name__ == "__main__":
    main()
