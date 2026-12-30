"""Local web server for the Defensive Security Log Analyzer Dashboard.

Binds strictly to 127.0.0.1 (loopback only) and serves the offline web UI plus
JSON analysis and CSV export endpoints using only the Python standard library.
"""

from __future__ import annotations

import argparse
import csv
import io
import json
import mimetypes
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Dict
from urllib.parse import urlparse

from analyzer import DetectionConfig, RULE_CATALOG, analyze_logs

BASE_DIR = Path(__file__).resolve().parent
STATIC_DIR = (BASE_DIR / "static").resolve()
SAMPLES_DIR = (BASE_DIR / "samples").resolve()
MAX_REQUEST_BYTES = 10 * 1024 * 1024  # 10 MB

SAMPLE_METADATA = {
    "mixed_incident": {
        "label": "Mixed Incident Scenario",
        "format": "auto",
        "description": "Combined synthetic web access, SSH auth, and JSONL app logs with simulated anomalies.",
    },
    "web_access": {
        "label": "Web Access Log (Nginx/Apache)",
        "format": "access",
        "description": "Synthetic HTTP access log featuring normal traffic alongside probing, errors, and bursts.",
    },
    "ssh_auth": {
        "label": "SSH & Sudo Auth Log",
        "format": "auth",
        "description": "Synthetic Linux auth log with repeated failed logins, a post-failure login, and sudo errors.",
    },
    "app_jsonl": {
        "label": "Structured App Log (JSONL)",
        "format": "jsonl",
        "description": "Synthetic JSON Lines application log containing auth events and an error spike.",
    },
}


def _csv_safe(value: Any) -> str:
    """Prevent CSV formula injection in spreadsheet tools."""
    text = "" if value is None else str(value)
    if text and text[0] in ("=", "+", "-", "@", "\t", "\r"):
        return "'" + text
    return text


def _alerts_to_csv(alerts: list[dict[str, Any]]) -> bytes:
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(
        [
            "alert_id",
            "rule_id",
            "severity",
            "category",
            "title",
            "source",
            "count",
            "first_seen",
            "last_seen",
            "description",
            "remediation",
        ]
    )
    for alert in alerts:
        if not isinstance(alert, dict):
            continue
        writer.writerow(
            [
                _csv_safe(alert.get("id")),
                _csv_safe(alert.get("rule_id")),
                _csv_safe(alert.get("severity")),
                _csv_safe(alert.get("category")),
                _csv_safe(alert.get("title")),
                _csv_safe(alert.get("source")),
                _csv_safe(alert.get("count")),
                _csv_safe(alert.get("first_seen")),
                _csv_safe(alert.get("last_seen")),
                _csv_safe(alert.get("description")),
                _csv_safe(alert.get("remediation")),
            ]
        )
    return buf.getvalue().encode("utf-8")


class DashboardHandler(BaseHTTPRequestHandler):
    server_version = "SentinelLogDefender/1.0"

    def log_message(self, format: str, *args: Any) -> None:
        # Keep console output concise and clean
        print(f"[HTTP] {self.address_string()} - {format % args}")

    def _add_security_headers(self) -> None:
        self.send_header(
            "Content-Security-Policy",
            "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
            "connect-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'",
        )
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Cache-Control", "no-store")

    def _send_json(self, status: int, payload: Dict[str, Any]) -> None:
        body = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self._add_security_headers()
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _send_bytes(self, status: int, content_type: str, body: bytes, filename: str | None = None) -> None:
        self.send_response(status)
        self._add_security_headers()
        self.send_header("Content-Type", content_type)
        if filename:
            self.send_header("Content-Disposition", f'attachment; filename="{filename}"')
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _read_json_body(self) -> Dict[str, Any] | None:
        length_header = self.headers.get("Content-Length")
        if not length_header:
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Missing Content-Length header."})
            return None
        try:
            length = int(length_header)
        except ValueError:
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Invalid Content-Length header."})
            return None
        if length < 0 or length > MAX_REQUEST_BYTES:
            self._send_json(
                HTTPStatus.REQUEST_ENTITY_TOO_LARGE,
                {"error": f"Request body exceeds maximum size of {MAX_REQUEST_BYTES // (1024 * 1024)} MB."},
            )
            return None
        raw = self.rfile.read(length)
        try:
            parsed = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Invalid UTF-8 JSON body."})
            return None
        if not isinstance(parsed, dict):
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Expected a JSON object payload."})
            return None
        return parsed

    def _serve_static(self, rel_path: str) -> None:
        target = (STATIC_DIR / rel_path).resolve()
        try:
            target.relative_to(STATIC_DIR)
        except ValueError:
            self._send_json(HTTPStatus.FORBIDDEN, {"error": "Access denied."})
            return
        if not target.is_file():
            self._send_json(HTTPStatus.NOT_FOUND, {"error": "Not found."})
            return
        mime, _ = mimetypes.guess_type(str(target))
        content_type = mime or "application/octet-stream"
        if content_type.startswith("text/") or content_type in ("application/javascript", "application/json"):
            content_type += "; charset=utf-8"
        self._send_bytes(HTTPStatus.OK, content_type, target.read_bytes())

    def do_GET(self) -> None:
        path = urlparse(self.path).path
        if path == "/":
            self._serve_static("index.html")
            return
        if path.startswith("/static/"):
            self._serve_static(path[len("/static/") :])
            return
        if path == "/api/rules":
            self._send_json(HTTPStatus.OK, {"rules": RULE_CATALOG})
            return
        if path == "/api/samples":
            samples = [
                {"id": k, **v}
                for k, v in SAMPLE_METADATA.items()
                if (SAMPLES_DIR / f"{k}.log").is_file()
            ]
            self._send_json(HTTPStatus.OK, {"samples": samples})
            return
        if path.startswith("/api/samples/"):
            sample_id = path[len("/api/samples/") :]
            if sample_id not in SAMPLE_METADATA:
                self._send_json(HTTPStatus.NOT_FOUND, {"error": "Sample not found."})
                return
            sample_file = (SAMPLES_DIR / f"{sample_id}.log").resolve()
            if not sample_file.is_file():
                self._send_json(HTTPStatus.NOT_FOUND, {"error": "Sample file missing."})
                return
            meta = SAMPLE_METADATA[sample_id]
            self._send_json(
                HTTPStatus.OK,
                {
                    "id": sample_id,
                    "label": meta["label"],
                    "format": meta["format"],
                    "logs": sample_file.read_text(encoding="utf-8"),
                },
            )
            return
        if path == "/api/health":
            self._send_json(HTTPStatus.OK, {"status": "ok"})
            return
        self._send_json(HTTPStatus.NOT_FOUND, {"error": "Endpoint not found."})

    def do_POST(self) -> None:
        path = urlparse(self.path).path
        if path == "/api/analyze":
            payload = self._read_json_body()
            if payload is None:
                return
            logs = payload.get("logs", "")
            if not isinstance(logs, str) or not logs.strip():
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Provide non-empty log text to analyze."})
                return
            log_format = str(payload.get("format", "auto")).lower()
            if log_format not in ("auto", "access", "auth", "jsonl"):
                log_format = "auto"
            config = DetectionConfig.from_dict(payload.get("config") if isinstance(payload.get("config"), dict) else None)
            result = analyze_logs(logs, log_format=log_format, config=config)
            self._send_json(HTTPStatus.OK, result)
            return

        if path == "/api/export/csv":
            payload = self._read_json_body()
            if payload is None:
                return
            alerts = payload.get("alerts")
            if not isinstance(alerts, list):
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Expected 'alerts' list."})
                return
            body = _alerts_to_csv(alerts)
            self._send_bytes(
                HTTPStatus.OK,
                "text/csv; charset=utf-8",
                body,
                filename="defensive-security-alerts.csv",
            )
            return

        self._send_json(HTTPStatus.NOT_FOUND, {"error": "Endpoint not found."})


def main() -> None:
    parser = argparse.ArgumentParser(description="Run the local Defensive Security Log Analyzer web dashboard.")
    parser.add_argument("--port", type=int, default=8080, help="Local port to bind on 127.0.0.1 (default: 8080)")
    args = parser.parse_args()

    host = "127.0.0.1"
    server = ThreadingHTTPServer((host, args.port), DashboardHandler)
    print(f"SentinelLog Defensive Dashboard running at http://{host}:{args.port}")
    print("Bound strictly to loopback (127.0.0.1). Press Ctrl+C to stop.")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nShutting down cleanly.")
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
