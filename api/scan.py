"""POST /api/scan — real skill-audit-guard v4.8.0 static AST & taint scanner."""
from __future__ import annotations

import json
import sys
from http.server import BaseHTTPRequestHandler
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from api._engine import (  # noqa: E402
    ENGINE_NAME,
    ENGINE_VERSION,
    MAX_PAYLOAD_BYTES,
    RULES_COUNT,
    SECURITY_HEADERS,
    ScanError,
    run_scan_payload,
)

MAX_BODY_ENVELOPE = MAX_PAYLOAD_BYTES + 16 * 1024  # allow JSON escaping overhead


class handler(BaseHTTPRequestHandler):
    def _send_json(self, status: int, body: dict) -> None:
        raw = json.dumps(body, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        for k, v in SECURITY_HEADERS.items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(raw)

    def do_OPTIONS(self) -> None:  # noqa: N802
        self.send_response(204)
        for k, v in SECURITY_HEADERS.items():
            self.send_header(k, v)
        self.end_headers()

    def do_GET(self) -> None:  # noqa: N802
        self._send_json(
            200,
            {
                "ok": True,
                "engine": ENGINE_NAME,
                "version": ENGINE_VERSION,
                "rules_count": RULES_COUNT,
                "usage": {
                    "method": "POST",
                    "content_type": "application/json",
                    "body_content_example": {"filename": "SKILL.md", "content": "---\nname: demo\n---\n...", "format": "json"},
                    "body_url_example": {"url": "https://raw.githubusercontent.com/<owner>/<repo>/main/SKILL.md", "format": "sarif"},
                    "formats": ["json", "sarif"],
                    "max_payload_bytes": MAX_PAYLOAD_BYTES,
                },
            },
        )

    def do_POST(self) -> None:  # noqa: N802
        try:
            length_raw = self.headers.get("Content-Length")
            if length_raw is None:
                raise ScanError(411, "Content-Length header is required.", "length_required")
            try:
                content_length = int(length_raw)
            except ValueError as exc:
                raise ScanError(400, "Invalid Content-Length header.", "invalid_length") from exc
            if content_length < 0:
                raise ScanError(400, "Invalid Content-Length header.", "invalid_length")
            if content_length > MAX_BODY_ENVELOPE:
                raise ScanError(413, f"Request body exceeds {MAX_BODY_ENVELOPE} bytes limit.", "payload_too_large")

            raw = self.rfile.read(content_length)
            if len(raw) > MAX_BODY_ENVELOPE:
                raise ScanError(413, f"Request body exceeds {MAX_BODY_ENVELOPE} bytes limit.", "payload_too_large")
            try:
                payload = json.loads(raw.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                raise ScanError(400, "Malformed JSON request body.", "invalid_json") from exc

            result = run_scan_payload(payload)
            if isinstance(result, dict) and result.get("version") == "2.1.0" and "$schema" in result:
                self._send_json(200, result)
            else:
                self._send_json(200, result)
        except ScanError as exc:
            self._send_json(
                exc.status,
                {"ok": False, "error": exc.code, "message": exc.message},
            )
        except Exception:  # noqa: BLE001
            self._send_json(
                500,
                {"ok": False, "error": "internal_error", "message": "Unexpected scanner error."},
            )

    def log_message(self, format: str, *args) -> None:  # noqa: A002
        return
