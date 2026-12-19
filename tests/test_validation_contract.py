import pytest

from PolyMorph.probe.target_scanner import ScanOptions, TargetScanner
from PolyMorph.validation.format_validator import FormatValidator


def test_unknown_validator_is_not_reported_as_valid():
    result = FormatValidator.validate(b"artifact", "unregistered-format")
    assert result.valid is False
    assert result.status == "unavailable"
    assert result.confidence == "none"


def test_html_validation_identifies_heuristic_evidence():
    result = FormatValidator.validate(b"<html><body>check</body></html>", "html")
    assert result.valid is True
    assert result.status == "valid"
    assert result.evidence == "heuristic"
    assert result.confidence == "low"


def test_scan_rejects_target_outside_explicit_allowlist():
    scanner = TargetScanner(
        ScanOptions(authorized_hosts=["authorized.local"])
    )
    with pytest.raises(ValueError, match="authorized host allowlist"):
        scanner.scan("http://unapproved.local")


def test_scan_session_rejects_cross_host_request_after_configuration():
    scanner = TargetScanner(ScanOptions())
    scanner._configure_target_policy("http://authorized.local")
    with pytest.raises(ValueError, match="Cross-host request blocked"):
        scanner._session.get("http://other.local/")
