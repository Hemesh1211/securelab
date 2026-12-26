"""Lab 8: Safe File Upload Handling — traversal, double extensions, magic bytes, and safe downloads."""

from __future__ import annotations

import os
import re
import sqlite3
import uuid
from typing import Any

from ..db import log_activity

MAX_UPLOAD_BYTES = 256 * 1024  # 256 KiB educational cap
ALLOWED_EXTENSIONS = {".png", ".pdf", ".txt"}
SAFE_FILENAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$")

MAGIC_SIGNATURES: dict[str, bytes] = {
    ".png": b"\x89PNG\r\n\x1a\n",
    ".pdf": b"%PDF-",
}

SAMPLE_UPLOADS: list[dict[str, Any]] = [
    {
        "id": "valid-png",
        "label": "Valid PNG Image",
        "filename": "badge_diagram.png",
        "claimed_mime": "image/png",
        "content_kind": "png_magic",
        "size_bytes": 18420,
    },
    {
        "id": "traversal",
        "label": "Path Traversal (../)",
        "filename": "../../etc/cron.d/evil.sh",
        "claimed_mime": "text/plain",
        "content_kind": "plain_text",
        "size_bytes": 512,
    },
    {
        "id": "double-ext",
        "label": "Double Extension + Spoof",
        "filename": "avatar.php.png",
        "claimed_mime": "image/png",
        "content_kind": "php_text",
        "size_bytes": 2048,
    },
    {
        "id": "oversized",
        "label": "Oversized Upload",
        "filename": "huge_backup.pdf",
        "claimed_mime": "application/pdf",
        "content_kind": "pdf_magic",
        "size_bytes": 5 * 1024 * 1024,
    },
    {
        "id": "fake-png",
        "label": "HTML Disguised as PNG",
        "filename": "welcome.png",
        "claimed_mime": "image/png",
        "content_kind": "html_text",
        "size_bytes": 940,
    },
]

CONTENT_BYTES_MAP: dict[str, bytes] = {
    "png_magic": b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR-synthetic-safe-demo",
    "pdf_magic": b"%PDF-1.7\n%synthetic-safe-demo-document",
    "plain_text": b"Hello SecureLab! Clean plain text upload.",
    "php_text": b"<?php echo 'simulated-untrusted-script'; ?>",
    "html_text": b"<html><body><script>alert('fake-png')</script></body></html>",
}


def get_upload_overview() -> dict[str, Any]:
    return {
        "samples": SAMPLE_UPLOADS,
        "allowed_extensions": sorted(ALLOWED_EXTENSIONS),
        "max_upload_bytes": MAX_UPLOAD_BYTES,
    }


def _inspect_magic_bytes(ext: str, sample_bytes: bytes) -> bool:
    if ext in MAGIC_SIGNATURES:
        return sample_bytes.startswith(MAGIC_SIGNATURES[ext])
    if ext == ".txt":
        # Reject null bytes and HTML/script signatures in plain text uploads
        if b"\x00" in sample_bytes:
            return False
        lowered = sample_bytes.lower()
        return not any(tok in lowered for tok in (b"<script", b"<?php", b"<html"))
    return False


def simulate_upload(
    db: sqlite3.Connection,
    *,
    filename: str,
    claimed_mime: str,
    content_kind: str,
    size_bytes: int,
    mode: str,
) -> tuple[dict[str, Any], int]:
    """Evaluate an upload completely in memory — never writes untrusted bytes to disk."""
    raw_name = str(filename).strip()[:160]
    raw_mime = str(claimed_mime).strip().lower()[:80]
    sample_bytes = CONTENT_BYTES_MAP.get(content_kind, b"synthetic-bytes")
    try:
        declared_size = max(0, int(size_bytes))
    except (ValueError, TypeError):
        declared_size = 0

    has_traversal = (".." in raw_name) or ("/" in raw_name) or ("\\" in raw_name)
    basename = os.path.basename(raw_name.replace("\\", "/"))
    parts = basename.split(".")
    ext = ("." + parts[-1].lower()) if len(parts) >= 2 else ""
    has_double_ext = len(parts) > 2
    magic_ok = _inspect_magic_bytes(ext, sample_bytes)

    if mode == "before":
        risks = []
        if has_traversal:
            risks.append("Path traversal characters ('../' or slashes) could overwrite files outside the upload directory.")
        if ext not in ALLOWED_EXTENSIONS:
            risks.append(f"Executable or disallowed extension '{ext or '(none)'}' accepted.")
        if has_double_ext:
            risks.append("Multiple dots in filename (double extension bypass risk).")
        if not magic_ok:
            risks.append("File contents do not match the declared extension/MIME type (content spoofing).")
        if declared_size > MAX_UPLOAD_BYTES:
            risks.append(f"Oversized file ({declared_size:,} bytes) risks exhausting disk space (DoS).")
        log_activity(
            db,
            "lab",
            "file-uploads",
            "Observed unsafe file upload risk",
            f"Permissive handler accepted '{raw_name}' with {len(risks)} security issue(s).",
            severity="warning" if risks else "info",
        )
        db.commit()
        return {
            "ok": True,
            "mode": "before",
            "accepted": True,
            "stored_path": f"/var/www/uploads/{raw_name}",
            "download_headers": {
                "Content-Type": raw_mime or "application/octet-stream",
                "Content-Disposition": "inline",
            },
            "risks_detected": risks,
            "message": "Simulated only in memory — no file was written to disk.",
        }, 200

    # Hardened ('after') mode
    errors = []
    if has_traversal:
        errors.append("Rejected path separators and '..' traversal sequences.")
    if not SAFE_FILENAME_RE.fullmatch(basename):
        errors.append("Filename contains unsupported characters or exceeds 64 characters.")
    if has_double_ext:
        errors.append("Multiple extensions (e.g., '.php.png') are rejected by strict allowlist policy.")
    if ext not in ALLOWED_EXTENSIONS:
        errors.append(f"Extension '{ext or '(none)'}' is not allowed. Allowed: {', '.join(sorted(ALLOWED_EXTENSIONS))}.")
    if declared_size <= 0 or declared_size > MAX_UPLOAD_BYTES:
        errors.append(f"File size must be between 1 and {MAX_UPLOAD_BYTES:,} bytes.")
    if ext in ALLOWED_EXTENSIONS and not magic_ok:
        errors.append(f"Magic-byte content check failed: file bytes do not match '{ext}'.")

    if errors:
        log_activity(
            db,
            "lab",
            "file-uploads",
            "Blocked unsafe file upload",
            f"Validator rejected '{basename}' ({len(errors)} violation(s)).",
            severity="success",
        )
        db.commit()
        return {
            "ok": False,
            "mode": "after",
            "accepted": False,
            "errors": errors,
            "message": "400 Bad Request — Upload rejected safely before touching storage.",
        }, 400

    # Generate random server-side storage name outside web root
    storage_key = f"{uuid.uuid4().hex}{ext}"
    log_activity(
        db,
        "lab",
        "file-uploads",
        "Verified safe file upload",
        f"Validated magic bytes and renamed '{basename}' -> '{storage_key}'.",
        severity="success",
    )
    db.commit()
    return {
        "ok": True,
        "mode": "after",
        "accepted": True,
        "original_name": basename,
        "stored_key": storage_key,
        "stored_location": f"isolated-object-store://{storage_key} (outside web root)",
        "download_headers": {
            "Content-Type": "application/octet-stream",
            "Content-Disposition": f'attachment; filename="{storage_key}"',
            "X-Content-Type-Options": "nosniff",
        },
        "message": "Passed extension allowlist, size cap, filename hygiene, and magic-byte inspection.",
    }, 200
