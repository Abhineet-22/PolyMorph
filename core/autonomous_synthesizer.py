"""
autonomous_synthesizer.py
=========================
In-memory autonomous host and benign verification-payload generator for PolyMorph.

Removes all dependency on pre-existing files in the workspace root directory:
any supported host format (PNG, JPEG, GIF, PDF, HTML, SVG, DOCX, JAR) and
benign verification payload format (ZIP, DOCX, JAR, HTML, PHP, SVG, PDF) can be
synthesized deterministically in memory and driven safely from user prompts.
"""

from __future__ import annotations

import io
import re
import zipfile
from typing import Optional

from ..formats import svg as svg_fmt


# Minimal valid fallback image byte constants (used if Pillow is unavailable)
_MINIMAL_PNG = bytes([
    0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A,
    0x00, 0x00, 0x00, 0x0D, 0x49, 0x48, 0x44, 0x52,
    0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01,
    0x08, 0x02, 0x00, 0x00, 0x00, 0x90, 0x77, 0x53, 0xDE,
    0x00, 0x00, 0x00, 0x0C, 0x49, 0x44, 0x41, 0x54,
    0x08, 0xD7, 0x63, 0xF8, 0xCF, 0xC0, 0x00, 0x00,
    0x00, 0x02, 0x00, 0x01, 0xE2, 0x21, 0xBC, 0x33,
    0x00, 0x00, 0x00, 0x00, 0x49, 0x45, 0x4E, 0x44,
    0xAE, 0x42, 0x60, 0x82,
])

_MINIMAL_JPEG = bytes([
    0xFF, 0xD8, 0xFF, 0xE0, 0x00, 0x10, 0x4A, 0x46, 0x49, 0x46, 0x00, 0x01,
    0x01, 0x00, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0xFF, 0xDB, 0x00, 0x43,
    0x00, 0x08, 0x06, 0x06, 0x07, 0x06, 0x05, 0x08, 0x07, 0x07, 0x07, 0x09,
    0x09, 0x08, 0x0A, 0x0C, 0x14, 0x0D, 0x0C, 0x0B, 0x0B, 0x0C, 0x19, 0x12,
    0x13, 0x0F, 0x14, 0x1D, 0x1A, 0x1F, 0x1E, 0x1D, 0x1A, 0x1C, 0x1C, 0x20,
    0x24, 0x2E, 0x27, 0x20, 0x22, 0x2C, 0x23, 0x1C, 0x1C, 0x28, 0x37, 0x29,
    0x2C, 0x30, 0x31, 0x34, 0x34, 0x34, 0x1F, 0x27, 0x39, 0x3D, 0x38, 0x32,
    0x3C, 0x2E, 0x33, 0x34, 0x32, 0xFF, 0xC0, 0x00, 0x0B, 0x08, 0x00, 0x01,
    0x00, 0x01, 0x01, 0x01, 0x11, 0x00, 0xFF, 0xC4, 0x00, 0x1F, 0x00, 0x00,
    0x01, 0x05, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08,
    0x09, 0x0A, 0x0B, 0xFF, 0xC4, 0x00, 0xB5, 0x10, 0x00, 0x02, 0x01, 0x03,
    0x03, 0x02, 0x04, 0x03, 0x05, 0x05, 0x04, 0x04, 0x00, 0x00, 0x01, 0x7D,
    0x01, 0x02, 0x03, 0x00, 0x04, 0x11, 0x05, 0x12, 0x21, 0x31, 0x41, 0x06,
    0x13, 0x51, 0x61, 0x07, 0x22, 0x71, 0x14, 0x32, 0x81, 0x91, 0xA1, 0x08,
    0x23, 0x42, 0xB1, 0xC1, 0x15, 0x52, 0xD1, 0xF0, 0x24, 0x33, 0x62, 0x72,
    0x82, 0x09, 0x0A, 0x16, 0x17, 0x18, 0x19, 0x1A, 0x25, 0x26, 0x27, 0x28,
    0xFF, 0xDA, 0x00, 0x08, 0x01, 0x01, 0x00, 0x00, 0x3F, 0x00, 0xFB, 0xD5,
    0x00, 0x00, 0x00, 0x00, 0xFF, 0xD9,
])

_MINIMAL_GIF = (
    b"GIF89a\x01\x00\x01\x00\x80\x00\x00\xff\xff\xff\x00\x00\x00"
    b"!\xf9\x04\x01\x00\x00\x00\x00,\x00\x00\x00\x00\x01\x00\x01\x00"
    b"\x00\x02\x02D\x01\x00;"
)


def sanitize_marker(text: str, default: str = "PolyMorph Verification Artifact", max_len: int = 96) -> str:
    """Sanitize a prompt-derived label into safe printable ASCII text."""
    cleaned = re.sub(r"[^A-Za-z0-9 ._:()\-/+]", "", (text or "").strip())
    cleaned = re.sub(r"\s+", " ", cleaned).strip()
    return (cleaned[:max_len] or default)


def sanitize_entry_name(name: str, default: str = "polymorph_verify.txt") -> str:
    """Sanitize an archive entry filename to prevent directory traversal or invalid chars."""
    raw = (name or "").replace("\\", "/").split("/")[-1].strip()
    cleaned = re.sub(r"[^A-Za-z0-9._-]", "_", raw).lstrip(".")
    if not cleaned or cleaned in (".", ".."):
        return default
    return cleaned[:64]


def _pillow_image_bytes(pil_format: str) -> Optional[bytes]:
    try:
        from PIL import Image
        buf = io.BytesIO()
        img = Image.new("RGB", (8, 8), color=(30, 144, 255))
        img.save(buf, format=pil_format)
        return buf.getvalue()
    except Exception:
        return None


def build_minimal_png() -> bytes:
    """Return a valid PNG byte stream generated purely in memory."""
    return _pillow_image_bytes("PNG") or _MINIMAL_PNG


def build_minimal_jpeg() -> bytes:
    """Return a valid JPEG byte stream generated purely in memory."""
    return _pillow_image_bytes("JPEG") or _MINIMAL_JPEG


def build_minimal_gif() -> bytes:
    """Return a valid GIF89a byte stream generated purely in memory."""
    return _pillow_image_bytes("GIF") or _MINIMAL_GIF


def build_minimal_pdf(label: str = "PolyMorph Verification PDF") -> bytes:
    """Build a spec-compliant single-page PDF 1.4 document with accurate xref offsets."""
    safe_label = sanitize_marker(label, default="PolyMorph Verification PDF", max_len=80)
    safe_pdf_text = safe_label.replace("\\", "").replace("(", "").replace(")", "")
    stream_body = f"BT\n/F1 12 Tf\n72 720 Td\n({safe_pdf_text}) Tj\nET\n".encode("ascii")

    objects: list[bytes] = [
        b"1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n",
        b"2 0 obj\n<< /Type /Pages /Kids [3 0 R] /Count 1 >>\nendobj\n",
        (
            b"3 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] "
            b"/Resources << /Font << /F1 4 0 R >> >> /Contents 5 0 R >>\nendobj\n"
        ),
        b"4 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>\nendobj\n",
        (
            f"5 0 obj\n<< /Length {len(stream_body)} >>\nstream\n".encode("ascii")
            + stream_body
            + b"endstream\nendobj\n"
        ),
    ]

    buf = io.BytesIO()
    buf.write(b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n")
    offsets: list[int] = [0]
    for obj in objects:
        offsets.append(buf.tell())
        buf.write(obj)

    xref_offset = buf.tell()
    buf.write(f"xref\n0 {len(offsets)}\n".encode("ascii"))
    buf.write(b"0000000000 65535 f \n")
    for off in offsets[1:]:
        buf.write(f"{off:010d} 00000 n \n".encode("ascii"))

    buf.write(
        f"trailer\n<< /Size {len(offsets)} /Root 1 0 R >>\nstartxref\n{xref_offset}\n%%EOF\n".encode("ascii")
    )
    return buf.getvalue()


def build_minimal_html(marker: str = "PolyMorph Verification", include_script: bool = False) -> bytes:
    """Build a valid HTML5 document with an optional benign DOM verification script."""
    safe = sanitize_marker(marker, default="PolyMorph Verification", max_len=80)
    script_block = ""
    if include_script:
        script_block = (
            f"\n<script>"
            f"document.title='POLYMORPH_VERIFY: {safe}';"
            f"console.info('POLYMORPH_VERIFY: {safe}');"
            f"</script>"
        )
    html = (
        f"<!DOCTYPE html>\n"
        f"<html lang=\"en\">\n"
        f"<head><meta charset=\"utf-8\"><title>{safe}</title></head>\n"
        f"<body><p>{safe}</p>{script_block}</body>\n"
        f"</html>\n"
    )
    return html.encode("utf-8")


def build_benign_php_marker(marker: str = "PolyMorph PHP Verification") -> bytes:
    """Build a strictly benign PHP verification tag (no command execution)."""
    safe = sanitize_marker(marker, default="PolyMorph PHP Verification", max_len=80).replace("'", "")
    return f"<?php echo 'POLYMORPH_VERIFY:{safe}_' . phpversion(); ?>\n".encode("utf-8")


def build_minimal_zip(entry_name: str = "polymorph_verify.txt", marker: str = "PolyMorph Verification") -> bytes:
    """Build a valid ZIP archive in memory containing a safe verification text entry."""
    safe_name = sanitize_entry_name(entry_name, default="polymorph_verify.txt")
    safe_msg = sanitize_marker(marker, default="PolyMorph Verification", max_len=120)
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr(safe_name, f"POLYMORPH_VERIFY: {safe_msg}\n")
    return buf.getvalue()


def build_minimal_jar(entry_name: str = "polymorph_verify.txt", marker: str = "PolyMorph Verification") -> bytes:
    """Build a valid minimal JAR (ZIP) archive in memory."""
    safe_name = sanitize_entry_name(entry_name, default="polymorph_verify.txt")
    safe_msg = sanitize_marker(marker, default="PolyMorph Verification", max_len=120)
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("META-INF/MANIFEST.MF", "Manifest-Version: 1.0\nCreated-By: PolyMorph\n")
        zf.writestr(safe_name, f"POLYMORPH_VERIFY: {safe_msg}\n")
    return buf.getvalue()


def build_minimal_docx(entry_name: str = "polymorph_verify.txt", marker: str = "PolyMorph Verification") -> bytes:
    """Build a valid minimal OOXML DOCX (ZIP) archive in memory."""
    safe_name = sanitize_entry_name(entry_name, default="polymorph_verify.txt")
    safe_msg = sanitize_marker(marker, default="PolyMorph Verification", max_len=120)
    content_types = (
        '<?xml version="1.0" encoding="UTF-8"?>'
        '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
        '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>'
        '<Default Extension="xml" ContentType="application/xml"/>'
        '<Override PartName="/word/document.xml" '
        'ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/>'
        '</Types>'
    )
    rels = (
        '<?xml version="1.0" encoding="UTF-8"?>'
        '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
        '<Relationship Id="rId1" '
        'Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" '
        'Target="word/document.xml"/>'
        '</Relationships>'
    )
    doc_xml = (
        '<?xml version="1.0" encoding="UTF-8"?>'
        '<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">'
        f'<w:body><w:p><w:r><w:t>{safe_msg}</w:t></w:r></w:p></w:body></w:document>'
    )
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("[Content_Types].xml", content_types)
        zf.writestr("_rels/.rels", rels)
        zf.writestr("word/document.xml", doc_xml)
        zf.writestr(safe_name, f"POLYMORPH_VERIFY: {safe_msg}\n")
    return buf.getvalue()


def synthesize_host_bytes(fmt: str, marker: str = "") -> bytes:
    """Autonomously generate minimal valid carrier bytes for host format `fmt`."""
    f = (fmt or "").strip().lower()
    label = sanitize_marker(marker, default="PolyMorph Carrier")
    if f == "png":
        return build_minimal_png()
    if f in ("jpeg", "jpg"):
        return build_minimal_jpeg()
    if f == "gif":
        return build_minimal_gif()
    if f == "pdf":
        return build_minimal_pdf(label)
    if f == "html":
        return build_minimal_html(label, include_script=False)
    if f == "svg":
        return svg_fmt.build_standalone_svg(title=label, subtitle="PolyMorph SVG Carrier", payload="")
    if f == "docx":
        return build_minimal_docx(marker=label)
    if f == "jar":
        return build_minimal_jar(marker=label)
    if f == "php":
        return build_benign_php_marker(label)
    raise ValueError(f"Unsupported autonomous host format: '{fmt}'")


def synthesize_payload_bytes(
    fmt: str,
    marker: str = "",
    entry_name: str = "polymorph_verify.txt",
    include_alert: bool = False,
) -> bytes:
    """Autonomously generate benign verification payload bytes for format `fmt`."""
    f = (fmt or "").strip().lower()
    label = sanitize_marker(marker, default="PolyMorph Verification")
    if f == "zip":
        return build_minimal_zip(entry_name=entry_name, marker=label)
    if f == "jar":
        return build_minimal_jar(entry_name=entry_name, marker=label)
    if f == "docx":
        return build_minimal_docx(entry_name=entry_name, marker=label)
    if f == "html":
        if include_alert:
            safe_alert = label.replace("'", "")
            return (
                f"<!DOCTYPE html><html><head><title>{label}</title></head>"
                f"<body><script>document.title='POLYMORPH_VERIFY: {safe_alert}';"
                f"alert('POLYMORPH_VERIFY: {safe_alert}');</script></body></html>\n"
            ).encode("utf-8")
        return build_minimal_html(label, include_script=True)
    if f == "php":
        return build_benign_php_marker(label)
    if f == "svg":
        return svg_fmt.build_standalone_svg(
            title=label,
            subtitle="PolyMorph SVG Verification",
            payload=f'alert("POLYMORPH_VERIFY: {label}");',
        )
    if f == "pdf":
        return build_minimal_pdf(label)
    raise ValueError(f"Unsupported autonomous payload format: '{fmt}'")


def derive_marker_from_prompt(prompt: str, default: str = "PolyMorph Autonomous Synthesis") -> str:
    """Extract a clean, safe verification marker from the user's prompt."""
    text = (prompt or "").strip()
    if not text:
        return default
    # If user quoted a short phrase/label, prefer that
    quoted = re.search(r"""['"]([^'"]{2,64})['"]""", text)
    if quoted:
        return sanitize_marker(quoted.group(1), default=default, max_len=64)
    return sanitize_marker(text, default=default, max_len=64)
