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

import hashlib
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


_COLOR_MAP: dict[str, tuple[int, int, int]] = {
    "red": (220, 38, 38),
    "green": (22, 163, 74),
    "blue": (30, 144, 255),
    "cyan": (6, 182, 212),
    "amber": (217, 119, 6),
    "orange": (234, 88, 12),
    "yellow": (202, 138, 4),
    "purple": (147, 51, 234),
    "dark": (15, 23, 42),
    "black": (17, 24, 39),
}

_UNSAFE_EXEC_RE = re.compile(
    r"(?:child_process|require\s*\(|cmd\.exe|powershell|/bin/(?:ba)?sh|\bexec(?:Sync)?\s*\(|\bspawn(?:Sync)?\s*\(|\bsystem\s*\(|\bshell_exec\s*\(|\bpassthru\s*\(|\bproc_open\s*\(|\bpopen\s*\()",
    re.IGNORECASE,
)


def _derive_visual_spec(marker: str) -> tuple[int, int, tuple[int, int, int], tuple[int, int, int]]:
    """Derive deterministic dimensions and RGB colors from prompt/marker text."""
    text = (marker or "").strip()
    if not text:
        return 8, 8, (30, 144, 255), (15, 23, 42)

    width, height = 64, 64
    dim_m = re.search(r"\b(\d{2,3})\s*[xX]\s*(\d{2,3})\b", text)
    if dim_m:
        width = max(16, min(512, int(dim_m.group(1))))
        height = max(16, min(512, int(dim_m.group(2))))

    digest = hashlib.sha256(text.encode("utf-8")).digest()
    bg = (30 + (digest[0] % 180), 40 + (digest[1] % 170), 60 + (digest[2] % 180))
    for cname, rgb in _COLOR_MAP.items():
        if re.search(rf"\b{cname}\b", text.lower()):
            bg = rgb
            break
    accent = (255 - (bg[0] // 2), 255 - (bg[1] // 2), 255 - (bg[2] // 2))
    return width, height, bg, accent


def _pillow_image_bytes(pil_format: str, marker: str = "") -> Optional[bytes]:
    try:
        from PIL import Image, ImageDraw
        buf = io.BytesIO()
        w, h, bg, accent = _derive_visual_spec(marker)
        img = Image.new("RGB", (w, h), color=bg)
        if w >= 16 and h >= 16:
            draw = ImageDraw.Draw(img)
            draw.rectangle([0, 0, w - 1, max(3, h // 8)], fill=accent)
            draw.rectangle([0, h - max(3, h // 8), w - 1, h - 1], fill=accent)
        img.save(buf, format=pil_format)
        return buf.getvalue()
    except Exception:
        return None


def build_minimal_png(marker: str = "") -> bytes:
    """Return a valid PNG byte stream generated purely in memory."""
    return _pillow_image_bytes("PNG", marker=marker) or _MINIMAL_PNG


def build_minimal_jpeg(marker: str = "") -> bytes:
    """Return a valid JPEG byte stream generated purely in memory."""
    return _pillow_image_bytes("JPEG", marker=marker) or _MINIMAL_JPEG


def build_minimal_gif(marker: str = "") -> bytes:
    """Return a valid GIF89a byte stream generated purely in memory."""
    return _pillow_image_bytes("GIF", marker=marker) or _MINIMAL_GIF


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


def _write_fixture_entry(archive: zipfile.ZipFile, name: str, text: str) -> None:
    """Keep local clock and OS differences out of generated fixture metadata."""
    info = zipfile.ZipInfo(name, date_time=(1980, 1, 1, 0, 0, 0))
    info.create_system = 3
    info.external_attr = 0o100644 << 16
    archive.writestr(info, text, compress_type=zipfile.ZIP_DEFLATED)


def build_minimal_zip(entry_name: str = "polymorph_verify.txt", marker: str = "PolyMorph Verification") -> bytes:
    """Build a valid ZIP archive in memory containing a safe verification text entry."""
    safe_name = sanitize_entry_name(entry_name, default="polymorph_verify.txt")
    safe_msg = sanitize_marker(marker, default="PolyMorph Verification", max_len=120)
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        _write_fixture_entry(zf, safe_name, f"POLYMORPH_VERIFY: {safe_msg}\n")
    return buf.getvalue()


def build_minimal_jar(entry_name: str = "polymorph_verify.txt", marker: str = "PolyMorph Verification") -> bytes:
    """Build a valid minimal JAR (ZIP) archive in memory."""
    safe_name = sanitize_entry_name(entry_name, default="polymorph_verify.txt")
    safe_msg = sanitize_marker(marker, default="PolyMorph Verification", max_len=120)
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        _write_fixture_entry(zf, "META-INF/MANIFEST.MF", "Manifest-Version: 1.0\nCreated-By: PolyMorph\n")
        _write_fixture_entry(zf, safe_name, f"POLYMORPH_VERIFY: {safe_msg}\n")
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
        _write_fixture_entry(zf, "[Content_Types].xml", content_types)
        _write_fixture_entry(zf, "_rels/.rels", rels)
        _write_fixture_entry(zf, "word/document.xml", doc_xml)
        _write_fixture_entry(zf, safe_name, f"POLYMORPH_VERIFY: {safe_msg}\n")
    return buf.getvalue()


def extract_safe_dom_script(prompt: str) -> tuple[str, str]:
    """
    Extract or synthesize a benign browser DOM verification script from a prompt.
    Blocks OS/Node command-execution patterns (`child_process`, `cmd.exe`, `exec()`, etc.)
    and returns `(safe_js_body, filter_note)`.
    """
    text = (prompt or "").strip()
    if not text:
        return "", ""

    filter_note = ""
    if _UNSAFE_EXEC_RE.search(text):
        filter_note = (
            "Node.js / OS command-execution primitives (e.g. child_process, exec, cmd.exe) "
            "were filtered: browser MIME sniffing executes inside the browser DOM sandbox, "
            "so a benign DOM verification script was generated instead."
        )

    # Check for explicit <script>...</script> without unsafe execution tokens
    m_tag = re.search(r"<script\b[^>]*>(.*?)</script>", text, re.IGNORECASE | re.DOTALL)
    if m_tag:
        inner = m_tag.group(1).strip()
        if inner and len(inner) <= 600 and not _UNSAFE_EXEC_RE.search(inner) and "</script" not in inner.lower():
            return inner, filter_note

    # Check for explicit safe DOM calls requested by the user (e.g. console.log(...), alert(...), document.title=...)
    snippets: list[str] = []
    for pat in (
        r"alert\s*\(\s*['\"]([^'\"]{1,100})['\"]\s*\)",
        r"console\.(?:log|info|warn)\s*\(\s*['\"]([^'\"]{1,100})['\"]\s*\)",
        r"document\.title\s*=\s*['\"]([^'\"]{1,100})['\"]",
    ):
        for m in re.finditer(pat, text, re.IGNORECASE):
            val = sanitize_marker(m.group(1), default="", max_len=90).replace("'", "")
            if not val:
                continue
            if pat.startswith("alert"):
                snippets.append(f"alert('{val}');")
            elif pat.startswith("console"):
                snippets.append(f"console.info('{val}');")
            else:
                snippets.append(f"document.title='{val}';")

    if snippets and not filter_note:
        return " ".join(dict.fromkeys(snippets)), ""
    return "", filter_note


def synthesize_host_bytes(fmt: str, marker: str = "") -> bytes:
    """Autonomously generate minimal valid carrier bytes for host format `fmt`."""
    f = (fmt or "").strip().lower()
    label = sanitize_marker(marker, default="PolyMorph Carrier")
    if f == "png":
        return build_minimal_png(marker=marker)
    if f in ("jpeg", "jpg"):
        return build_minimal_jpeg(marker=marker)
    if f == "gif":
        return build_minimal_gif(marker=marker)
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
    custom_script: str = "",
) -> bytes:
    """Autonomously generate benign verification payload bytes for format `fmt`."""
    f = (fmt or "").strip().lower()
    label = sanitize_marker(marker, default="PolyMorph Verification")
    safe_custom_js = ""
    if custom_script and not _UNSAFE_EXEC_RE.search(custom_script) and "</script" not in custom_script.lower():
        safe_custom_js = custom_script.strip()[:600]

    if f == "zip":
        return build_minimal_zip(entry_name=entry_name, marker=label)
    if f == "jar":
        return build_minimal_jar(entry_name=entry_name, marker=label)
    if f == "docx":
        return build_minimal_docx(entry_name=entry_name, marker=label)
    if f == "html":
        if safe_custom_js:
            return (
                f"<!DOCTYPE html><html><head><title>{label}</title></head>"
                f"<body><p>{label}</p><script>{safe_custom_js}</script></body></html>\n"
            ).encode("utf-8")
        if include_alert:
            safe_alert = label.replace("'", "")
            return (
                f"<!DOCTYPE html><html><head><title>{label}</title></head>"
                f"<body><p>{label}</p><script>document.title='POLYMORPH_VERIFY: {safe_alert}';"
                f"console.info('POLYMORPH_VERIFY: {safe_alert}');"
                f"alert('POLYMORPH_VERIFY: {safe_alert}');</script></body></html>\n"
            ).encode("utf-8")
        return build_minimal_html(label, include_script=True)
    if f == "php":
        return build_benign_php_marker(label)
    if f == "svg":
        return svg_fmt.build_standalone_svg(
            title=label,
            subtitle="PolyMorph SVG Verification",
            payload=safe_custom_js or f'alert("POLYMORPH_VERIFY: {label}");',
        )
    if f == "pdf":
        return build_minimal_pdf(label)
    raise ValueError(f"Unsupported autonomous payload format: '{fmt}'")


def derive_marker_from_prompt(prompt: str, default: str = "PolyMorph Autonomous Synthesis") -> str:
    """Extract a clean, safe, prompt-distinct verification marker from the user's prompt."""
    text = (prompt or "").strip()
    if not text:
        return default

    # Prefer explicit alert/title/label/message phrases over arbitrary quoted code tokens
    for pat in (
        r"""(?:alert|title|label|message|banner)\s*(?:=|:|\()\s*['"]([^'"]{2,64})['"]""",
        r"""['"]([^'"]{2,64})['"]""",
    ):
        for m in re.finditer(pat, text, re.IGNORECASE):
            cand = m.group(1).strip()
            if _UNSAFE_EXEC_RE.search(cand) or cand.lower() in ("child_process", "start cmd.exe", "cmd.exe"):
                continue
            return sanitize_marker(cand, default=default, max_len=64)

    # Otherwise build a concise summary with a short prompt hash so distinct prompts yield distinct markers
    digest = hashlib.sha256(text.encode("utf-8")).hexdigest()[:6]
    base = sanitize_marker(text, default=default, max_len=52)
    if len(text) > 52:
        return f"{base} [{digest}]"
    return base
