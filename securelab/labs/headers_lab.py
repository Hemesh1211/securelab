"""Lab 6: Security Header Configuration — live probe audits and interactive policy builder."""

from __future__ import annotations

from typing import Any

from ..security import DEFAULT_CSP, HARDENED_HEADERS, audit_headers

INSECURE_PROBE_HEADERS: dict[str, str] = {
    "Server": "Werkzeug/3.1.9 Python/3.12.16",
}


def audit_policy_selection(enabled_headers: dict[str, bool], custom_csp: str | None = None) -> dict[str, Any]:
    """Score a user-configured HTTP header selection from the interactive policy builder."""
    simulated: dict[str, str] = {}
    for name, default_value in HARDENED_HEADERS.items():
        if enabled_headers.get(name, False):
            simulated[name] = (custom_csp.strip() if (name == "Content-Security-Policy" and custom_csp) else default_value)
    if enabled_headers.get("Cache-Control", False):
        simulated["Cache-Control"] = "no-store"
    simulated["Server"] = "SecureLab" if enabled_headers.get("Hide-Server", True) else "Werkzeug/3.1.9 Python/3.12.16"
    return audit_headers(simulated)


def get_header_presets() -> dict[str, Any]:
    return {
        "hardened": dict(HARDENED_HEADERS, **{"Cache-Control": "no-store"}),
        "default_csp": DEFAULT_CSP,
        "weak_csp_example": "default-src *; script-src 'self' 'unsafe-eval'",
    }
