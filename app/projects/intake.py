"""Uploaded document intake (PRD 14.1): validate, store, extract, scan, redact.

* Allow-list by extension **and** content (magic bytes / structure).
* DOCX with macros (vbaProject.bin) and encrypted PDFs are rejected.
* Files are stored under a content-addressed name (sha256), never the user's
  filename, outside any web root; there is no download endpoint.
* Extracted text is sanitised: injection/secret lines quarantined, PII redacted.
  Only the sanitised text is stored for agents.
"""

from __future__ import annotations

import hashlib
import io
import re
import zipfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from app.shared.config import get_settings
from app.shared.errors import ValidationFailedError
from app.shared.guardrails.sanitize import sanitize

ALLOWED = {"pdf", "docx", "md", "txt"}
MAX_EXTRACTED_CHARS = 60_000
_SAFE_NAME = re.compile(r"[^A-Za-z0-9._ -]")


@dataclass
class IntakeResult:
    document_name: str
    file_type: str
    size_bytes: int
    checksum: str
    storage_location: str
    scan_status: str  # clean | flagged
    scan_findings: list[dict[str, Any]] = field(default_factory=list)
    extracted_text: str = ""


def _ext(name: str) -> str:
    return name.rsplit(".", 1)[-1].lower() if "." in name else ""


def _validate_content(ext: str, data: bytes) -> None:
    if ext == "pdf":
        if not data.startswith(b"%PDF-"):
            raise ValidationFailedError("File content is not a PDF.")
    elif ext == "docx":
        if not data.startswith(b"PK\x03\x04"):
            raise ValidationFailedError("File content is not a DOCX document.")
        try:
            with zipfile.ZipFile(io.BytesIO(data)) as z:
                names = set(z.namelist())
        except zipfile.BadZipFile as exc:
            raise ValidationFailedError("Corrupt DOCX file.") from exc
        if "word/document.xml" not in names:
            raise ValidationFailedError("File content is not a DOCX document.")
        if any(n.lower().endswith("vbaproject.bin") for n in names):
            raise ValidationFailedError("Documents with macros are not accepted.")
    else:
        if b"\x00" in data:
            raise ValidationFailedError("Text files must not contain binary content.")
        try:
            data.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise ValidationFailedError("Text files must be UTF-8.") from exc


def _extract(ext: str, data: bytes) -> str:
    if ext == "pdf":
        from pypdf import PdfReader

        reader = PdfReader(io.BytesIO(data))
        if reader.is_encrypted:
            raise ValidationFailedError("Encrypted PDFs are not accepted.")
        return "\n".join((page.extract_text() or "") for page in reader.pages)
    if ext == "docx":
        import docx

        d = docx.Document(io.BytesIO(data))
        parts = [p.text for p in d.paragraphs]
        for table in d.tables:
            for row in table.rows:
                parts.append(" | ".join(cell.text for cell in row.cells))
        return "\n".join(parts)
    return data.decode("utf-8")


def process_upload(project_id: int, filename: str, data: bytes) -> IntakeResult:
    s = get_settings()
    name = _SAFE_NAME.sub("_", Path(filename or "document").name)[:200] or "document"
    ext = _ext(name)
    if ext not in ALLOWED:
        raise ValidationFailedError(f"File type '.{ext}' is not allowed. Allowed: {', '.join(sorted(ALLOWED))}.")
    if not data:
        raise ValidationFailedError("The file is empty.")
    if len(data) > s.max_upload_bytes:
        raise ValidationFailedError(f"File exceeds {s.max_upload_bytes // (1024 * 1024)} MB.")
    _validate_content(ext, data)
    text = _extract(ext, data)
    if not text.strip():
        raise ValidationFailedError("No readable text found in the document.")
    findings: list[dict[str, Any]] = []
    if len(text) > MAX_EXTRACTED_CHARS:
        findings.append({"guard": "input_size", "message": f"Truncated to {MAX_EXTRACTED_CHARS} characters."})
        text = text[:MAX_EXTRACTED_CHARS]
    clean = sanitize(text)
    findings.extend(clean.quarantined)
    if clean.pii_counts:
        findings.append({"guard": "pii_redaction", "entity_counts": clean.pii_counts})

    checksum = hashlib.sha256(data).hexdigest()
    rel = Path(str(project_id)) / f"{checksum}.{ext}"
    target = s.upload_dir / rel
    target.parent.mkdir(parents=True, exist_ok=True)
    if not target.exists():
        target.write_bytes(data)
        target.chmod(0o600)
    return IntakeResult(document_name=name, file_type=ext, size_bytes=len(data), checksum=checksum,
                        storage_location=str(rel), scan_status="flagged" if clean.flagged else "clean",
                        scan_findings=findings, extracted_text=clean.text)
