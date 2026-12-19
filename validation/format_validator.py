from __future__ import annotations
import io, zipfile
from dataclasses import dataclass

@dataclass
class ValidationResult:
    fmt: str
    valid: bool
    detail: str
    # ``valid`` records the outcome of the selected check.  These fields make
    # the strength of that outcome explicit for reports and experiments.
    status: str = "valid"  # valid | invalid | unavailable | skipped
    method: str = ""
    evidence: str = "parser"  # parser | heuristic | signature
    confidence: str = "high"  # high | medium | low | none

class FormatValidator:
    @classmethod
    def validate(cls, data: bytes, fmt: str, *, expected_format=None) -> ValidationResult:
        method = cls._VALIDATORS.get(fmt)
        if method is None:
            return ValidationResult(
                fmt=fmt,
                valid=False,
                detail="No validator registered for this format.",
                status="unavailable",
                method="none",
                evidence="signature",
                confidence="none",
            )
        if fmt == "pillow":
            valid, detail = method(data, expected_format)
        else:
            valid, detail = method(data)
        method_name = getattr(method, "__name__", "validator")
        heuristic = method_name in {"_validate_html", "_validate_php"}
        # Diagnostic strings may contain user filenames. Never classify a check
        # by words that could have come from an archive entry.
        unavailable = detail.startswith(("pypdf unavailable", "Pillow unavailable"))
        signature = unavailable and "signature" in detail.lower()
        evidence = "signature" if signature else ("heuristic" if heuristic else "parser")
        confidence = "low" if heuristic or signature else "high"
        status = "valid" if valid else "invalid"
        if unavailable:
            status = "unavailable"
            valid = False
            confidence = "none"
        return ValidationResult(
            fmt=fmt,
            valid=valid,
            detail=detail,
            status=status,
            method=method_name,
            evidence=evidence,
            confidence=confidence,
        )

    @classmethod
    def validate_both(cls, data, fmt_a, fmt_b, *, expected_a=None, expected_b=None):
        return (cls.validate(data, fmt_a, expected_format=expected_a),
                cls.validate(data, fmt_b, expected_format=expected_b))

    @staticmethod
    def _validate_pdf(data):
        try:
            import pypdf
            r = pypdf.PdfReader(io.BytesIO(data), strict=False)
            return True, f"pypdf: {len(r.pages)} page(s) read successfully."
        except ImportError:
            if data[:4] == b"%PDF" and b"%%EOF" in data:
                return False, "pypdf unavailable — signature-only evidence; parser check not run."
            return False, "pypdf unavailable and signature check failed."
        except Exception as exc:
            return False, f"pypdf: {exc}"

    @staticmethod
    def _validate_zip(data):
        try:
            with zipfile.ZipFile(io.BytesIO(data)) as zf:
                names = zf.namelist()
                bad = zf.testzip()
                if bad:
                    return False, f"CRC error in: {bad}"
                return True, f"zipfile: {len(names)} entr(ies) — {names[:5]}"
        except zipfile.BadZipFile as exc:
            return False, f"zipfile: {exc}"
        except Exception as exc:
            return False, f"zipfile: {exc}"

    @staticmethod
    def _validate_pillow(data, expected_format=None):
        try:
            from PIL import Image
            with Image.open(io.BytesIO(data)) as img:
                detected = (img.format or "").lower()
                expected = "jpeg" if expected_format == "jpg" else expected_format
                if expected in {"png", "jpeg", "gif"} and detected != expected:
                    return False, f"Pillow identified {detected}, expected {expected}."
                img.verify()
                return True, f"Pillow: {img.format} verified."
        except ImportError:
            return False, "Pillow unavailable — image parser check not run."
        except Exception as exc:
            return False, f"Pillow: {exc}"

    @staticmethod
    def _validate_html(data):
        text = data[:4096].decode("utf-8", errors="ignore").lower()
        if any(tag in text for tag in ("<html", "<!doctype", "<script", "<svg", "<body", "<head")):
            return True, "HTML: script or HTML tag structure detected."
        return False, "HTML: no HTML or script tags found in first 4 KB."

    @staticmethod
    def _validate_php(data):
        if b"<?php" in data or b"<?=" in data:
            return True, "PHP: opening script tag (<?php or <?=) detected."
        return False, "PHP: no opening <?php or <?= tag found."

FormatValidator._VALIDATORS = {
    "pypdf":   FormatValidator._validate_pdf,
    "zipfile": FormatValidator._validate_zip,
    "pillow":  FormatValidator._validate_pillow,
    "html":    FormatValidator._validate_html,
    "php":     FormatValidator._validate_php,
    "docx":    FormatValidator._validate_zip,
    "jar":     FormatValidator._validate_zip,
}
