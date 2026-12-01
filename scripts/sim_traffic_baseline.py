"""Safe localhost benign traffic generator for ML baseline collection and FPR testing."""

from __future__ import annotations

import argparse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import threading
import time
import urllib.request


class _QuietHandler(BaseHTTPRequestHandler):
    def do_GET(self) -> None:  # noqa: N802
        body = b"SentinelIDS benign test endpoint\n"
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, format: str, *args: object) -> None:
        return


def generate_benign_http_traffic(duration_seconds: int = 30, interval_seconds: float = 0.5) -> int:
    """Spin up an ephemeral local HTTP server and perform normal benign GETs."""
    server = ThreadingHTTPServer(("127.0.0.1", 0), _QuietHandler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()

    requests_sent = 0
    deadline = time.monotonic() + duration_seconds
    url = f"http://127.0.0.1:{port}/health"
    try:
        while time.monotonic() < deadline:
            with urllib.request.urlopen(url, timeout=2.0) as resp:
                resp.read()
            requests_sent += 1
            time.sleep(interval_seconds)
    finally:
        server.shutdown()
        server.server_close()
    return requests_sent


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Generate benign localhost traffic for ML baseline"
    )
    parser.add_argument("--duration", type=int, default=30, help="Seconds to run benign requests")
    parser.add_argument("--interval", type=float, default=0.5, help="Delay between requests")
    args = parser.parse_args()

    count = generate_benign_http_traffic(args.duration, args.interval)
    print(f"Sent {count} benign localhost HTTP requests.")


if __name__ == "__main__":
    main()
