"""Shared v4.8.0 scan engine, SARIF 2.1.0, live SVG badge & SSRF-safe fetcher."""
from __future__ import annotations

import html
import ipaddress
import re
import socket
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

import skill_audit_guard as sag  # noqa: E402

ENGINE_NAME = "skill-audit-guard"
ENGINE_VERSION = "4.8.0"
RULES_COUNT = len(getattr(sag, "RULE_GUIDANCE", {})) or 74
MAX_PAYLOAD_BYTES = 100 * 1024
FETCH_TIMEOUT_SEC = 8.0
ALLOWED_FETCH_HOSTS = frozenset({"raw.githubusercontent.com", "gist.githubusercontent.com"})

_GITHUB_BLOB_RE = re.compile(r"^/([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+)/blob/([^/]+/.+)$")
_SAFE_FILENAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$")

SECURITY_HEADERS = {
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
    "Cache-Control": "no-store",
    "Access-Control-Allow-Origin": "*",
    "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
    "Access-Control-Allow-Headers": "Content-Type, Accept",
}


class ScanError(ValueError):
    def __init__(self, status: int, message: str, code: str = "invalid_request") -> None:
        super().__init__(message)
        self.status = status
        self.message = message
        self.code = code


def sanitize_filename(name: str | None) -> str:
    candidate = (name or "SKILL.md").strip().split("/")[-1].split("\\")[-1]
    if _SAFE_FILENAME_RE.match(candidate) and ".." not in candidate:
        return candidate
    return "SKILL.md"


def normalize_allowed_url(raw_url: str) -> str:
    url = (raw_url or "").strip()
    if not url:
        raise ScanError(400, "Empty url field.", "empty_url")
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme.lower() != "https":
        raise ScanError(400, "Only HTTPS GitHub raw/blob URLs are allowed.", "disallowed_scheme")
    if parsed.username or parsed.password:
        raise ScanError(400, "Credentials in URL are not allowed.", "disallowed_userinfo")
    if parsed.port not in (None, 443):
        raise ScanError(400, "Non-standard ports are not allowed.", "disallowed_port")
    host = (parsed.hostname or "").lower()
    if host == "github.com":
        m = _GITHUB_BLOB_RE.match(parsed.path)
        if not m:
            raise ScanError(400, "github.com URLs must match /<owner>/<repo>/blob/<ref>/<path>.", "unsupported_github_url")
        owner, repo, rest = m.groups()
        if ".." in urllib.parse.unquote(rest).split("/"):
            raise ScanError(400, "Path traversal segments are not allowed.", "invalid_path")
        return f"https://raw.githubusercontent.com/{owner}/{repo}/{rest}"
    if host not in ALLOWED_FETCH_HOSTS:
        raise ScanError(
            400,
            f"Host '{host}' is blocked. Allowed: raw.githubusercontent.com, gist.githubusercontent.com, github.com/<owner>/<repo>/blob/...",
            "disallowed_host",
        )
    if ".." in urllib.parse.unquote(parsed.path).split("/"):
        raise ScanError(400, "Path traversal segments are not allowed.", "invalid_path")
    return urllib.parse.urlunparse(("https", host, parsed.path, "", parsed.query, ""))


def _assert_public_host(host: str) -> None:
    try:
        ipaddress.ip_address(host)
        raise ScanError(400, "Direct IP addresses are not allowed.", "ip_literal_blocked")
    except ValueError:
        pass
    try:
        infos = socket.getaddrinfo(host, 443, type=socket.SOCK_STREAM)
    except OSError as exc:
        raise ScanError(502, f"DNS resolution failed for {host}.", "dns_failed") from exc
    if not infos:
        raise ScanError(502, f"No DNS records for {host}.", "dns_empty")
    for info in infos:
        ip = ipaddress.ip_address(info[4][0])
        if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_multicast or ip.is_reserved or ip.is_unspecified:
            raise ScanError(400, "Resolved address is not publicly routable.", "private_ip_blocked")


class _NoCrossHostRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):  # type: ignore[override]
        target = normalize_allowed_url(newurl)
        _assert_public_host(urllib.parse.urlparse(target).hostname or "")
        return super().redirect_request(req, fp, code, msg, headers, target)


def fetch_github_raw(raw_url: str) -> tuple[str, str, str]:
    target = normalize_allowed_url(raw_url)
    _assert_public_host(urllib.parse.urlparse(target).hostname or "")
    opener = urllib.request.build_opener(_NoCrossHostRedirect())
    req = urllib.request.Request(
        target,
        headers={"User-Agent": f"{ENGINE_NAME}-api/{ENGINE_VERSION}", "Accept": "text/plain, text/markdown, */*;q=0.5"},
        method="GET",
    )
    try:
        with opener.open(req, timeout=FETCH_TIMEOUT_SEC) as resp:
            status = getattr(resp, "status", 200)
            if status >= 400:
                raise ScanError(502, f"Upstream GitHub returned HTTP {status}.", "upstream_error")
            data = resp.read(MAX_PAYLOAD_BYTES + 1)
    except ScanError:
        raise
    except urllib.error.HTTPError as exc:
        raise ScanError(502, f"Upstream GitHub returned HTTP {exc.code}.", "upstream_error") from exc
    except urllib.error.URLError as exc:
        raise ScanError(502, "Failed to fetch upstream GitHub URL.", "fetch_failed") from exc
    if len(data) > MAX_PAYLOAD_BYTES:
        raise ScanError(413, f"Fetched file exceeds {MAX_PAYLOAD_BYTES} bytes limit.", "payload_too_large")
    return target, sanitize_filename(urllib.parse.urlparse(target).path), data.decode("utf-8", errors="replace")


def _strip_license_noise(result: dict[str, Any], filename: str) -> dict[str, Any]:
    raw_findings = list(result.get("findings") or [])
    filtered = [
        f for f in raw_findings
        if not (f.get("rule") == "license-review" and f.get("path") == "LICENSE" and filename.upper() != "LICENSE")
    ]
    cleaned = dict(result)
    cleaned["findings"] = filtered
    has_block = any(str(f.get("severity") or "").upper() == "BLOCK" for f in filtered)
    has_warn = any(str(f.get("severity") or "").upper() == "WARN" for f in filtered)
    cleaned["verdict"] = "BLOCK" if has_block else ("WARN" if has_warn else "PASS")
    if cleaned["verdict"] == "PASS" and not filtered:
        cleaned["score"] = 0
    return cleaned


def _audit_snippet(filename: str, content: str) -> tuple[dict[str, Any], float, Path]:
    t0 = time.perf_counter()
    with tempfile.TemporaryDirectory(prefix="sag_scan_") as tmp:
        target_dir = Path(tmp)
        (target_dir / filename).write_text(content, encoding="utf-8")
        result = sag.audit(target_dir)
    elapsed_ms = round((time.perf_counter() - t0) * 1000, 2)
    return _strip_license_noise(result, filename), elapsed_ms, target_dir


def _sanitize_sarif_uris(sarif: dict[str, Any], filename: str) -> dict[str, Any]:
    for run in sarif.get("runs") or []:
        for res in run.get("results") or []:
            for loc in res.get("locations") or []:
                art = (loc.get("physicalLocation") or {}).get("artifactLocation")
                if isinstance(art, dict) and isinstance(art.get("uri"), str):
                    uri = art["uri"].replace("\\", "/")
                    if "/" in uri and ("sag_scan_" in uri or uri.startswith("/")):
                        art["uri"] = filename
    return sarif


def _error_badge_svg(label: str = "skill-audit-guard", msg: str = "invalid url", color: str = "#64748b") -> str:
    safe_label = html.escape(label)
    safe_msg = html.escape(msg)
    lw = max(90, len(label) * 6 + 18)
    mw = max(68, len(msg) * 6 + 18)
    tw = lw + mw
    return (
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{tw}" height="20" role="img" aria-label="{safe_label}: {safe_msg}">'
        f'<rect width="{lw}" height="20" rx="3" fill="#0f172a"/>'
        f'<rect x="{lw}" width="{mw}" height="20" rx="3" fill="{color}"/>'
        f'<rect x="{lw}" width="4" height="20" fill="{color}"/>'
        f'<g fill="#fff" text-anchor="middle" font-family="Verdana,Geneva,DejaVu Sans,sans-serif" font-size="11">'
        f'<text x="{lw / 2:.1f}" y="14">{safe_label}</text>'
        f'<text x="{lw + mw / 2:.1f}" y="14">{safe_msg}</text>'
        f'</g></svg>'
    )


def render_badge_svg(raw_url: str) -> tuple[int, str, dict[str, str]]:
    """Fetch & scan an allowlisted GitHub raw/blob URL and return SVG badge."""
    base_headers = {
        "Content-Type": "image/svg+xml; charset=utf-8",
        "X-Content-Type-Options": "nosniff",
        "Referrer-Policy": "no-referrer",
        "Access-Control-Allow-Origin": "*",
    }
    try:
        _, filename, content = fetch_github_raw(raw_url)
        cleaned, _, _ = _audit_snippet(filename, content)
        svg = sag.badge_svg_report(cleaned)
        if not isinstance(svg, str) or "<svg" not in svg:
            svg = _error_badge_svg(msg=cleaned.get("verdict", "PASS"), color="#047857" if cleaned.get("verdict") == "PASS" else "#b91c1c")
        headers = {**base_headers, "Cache-Control": "public, s-maxage=300, stale-while-revalidate=600"}
        return 200, svg, headers
    except ScanError as exc:
        headers = {**base_headers, "Cache-Control": "no-store"}
        return exc.status, _error_badge_svg(msg=exc.code.replace("_", " ")[:24]), headers
    except Exception:  # noqa: BLE001
        headers = {**base_headers, "Cache-Control": "no-store"}
        return 500, _error_badge_svg(msg="scan error", color="#b91c1c"), headers


def run_scan_payload(payload: dict[str, Any]) -> dict[str, Any]:
    if not isinstance(payload, dict):
        raise ScanError(400, "JSON body must be an object.", "invalid_body")
    out_format = str(payload.get("format") or "json").strip().lower()
    if out_format not in {"json", "sarif"}:
        raise ScanError(400, "'format' must be 'json' or 'sarif'.", "invalid_format")
    source_url: str | None = None
    has_content = "content" in payload and payload.get("content") is not None
    has_url = bool((payload.get("url") or "").strip()) if isinstance(payload.get("url"), str) else False
    if not has_content and not has_url:
        raise ScanError(400, "Provide either 'content' (string) or 'url' (raw GitHub HTTPS URL).", "missing_input")
    if has_content:
        content = payload.get("content")
        if not isinstance(content, str):
            raise ScanError(400, "'content' must be a string.", "invalid_content")
        if len(content.encode("utf-8")) > MAX_PAYLOAD_BYTES:
            raise ScanError(413, f"Content exceeds {MAX_PAYLOAD_BYTES} bytes limit.", "payload_too_large")
        if not content.strip():
            raise ScanError(400, "'content' must not be empty.", "empty_content")
        filename = sanitize_filename(payload.get("filename") if isinstance(payload.get("filename"), str) else None)
    else:
        source_url, filename, content = fetch_github_raw(str(payload["url"]))

    cleaned, elapsed_ms, target_dir = _audit_snippet(filename, content)
    if out_format == "sarif":
        sarif_obj = sag.sarif_report(cleaned, target_dir)
        return _sanitize_sarif_uris(sarif_obj, filename)

    findings = cleaned["findings"]
    sev_counts = {"BLOCK": 0, "WARN": 0, "INFO": 0}
    enriched = []
    guidance_map = getattr(sag, "RULE_GUIDANCE", {}) or {}
    standards_map = getattr(sag, "RULE_STANDARDS", {}) or {}
    for f in findings:
        sev = str(f.get("severity") or "INFO").upper()
        sev_counts[sev] = sev_counts.get(sev, 0) + 1
        rule_id = str(f.get("rule") or "")
        item: dict[str, Any] = {"rule": rule_id, "severity": sev, "path": str(f.get("path") or filename), "line": int(f.get("line") or 1)}
        g = guidance_map.get(rule_id)
        if g:
            item["guidance"] = g if isinstance(g, str) else str(g.get("summary") or g.get("fix") or g)
        std = standards_map.get(rule_id)
        if std:
            item["standards"] = list(std) if isinstance(std, (list, tuple)) else [str(std)]
        enriched.append(item)

    return {
        "ok": True,
        "engine": ENGINE_NAME,
        "version": ENGINE_VERSION,
        "rules_count": RULES_COUNT,
        "filename": filename,
        "source_url": source_url,
        "verdict": cleaned["verdict"],
        "risk_score": int(cleaned.get("score") or 0),
        "summary": {"total_findings": len(enriched), "block": sev_counts["BLOCK"], "warn": sev_counts["WARN"], "info": sev_counts["INFO"]},
        "findings": enriched,
        "sha256": cleaned.get("sha256"),
        "elapsed_ms": elapsed_ms,
    }


def health_payload() -> dict[str, Any]:
    return {
        "ok": True,
        "engine": ENGINE_NAME,
        "version": ENGINE_VERSION,
        "rules_count": RULES_COUNT,
        "max_payload_bytes": MAX_PAYLOAD_BYTES,
        "allowed_fetch_hosts": sorted(ALLOWED_FETCH_HOSTS) + ["github.com/<owner>/<repo>/blob/..."],
        "endpoints": ["/api/health", "/api/scan", "/api/badge"],
        "formats": ["json", "sarif"],
        "repo": "https://github.com/AIOADAA/skill-audit-guard",
    }
