"""Unit tests for content processing attack surface detection and polyglot recommendations.

Tests the extension of TargetScanner to detect attack surfaces beyond traditional
file upload forms (CVE-2025-64512 vector, MIME confusion, cloud storage, API ingestion,
and SVG DOM scripting surfaces — v2.4.0).
"""

from PolyMorph.probe.target_scanner import TargetScanner, ScanOptions, ContentSurface, ScanReport


def test_content_surface_dataclass():
    """Verify ContentSurface dataclass attributes and defaults."""
    s = ContentSurface(
        category="doc_processing",
        label="Document Processing Pipeline (pdfminer.six)",
        url="http://example.com/docs",
        evidence="indicator: pdfminer",
        risk_note="CVE-2025-64512 vector",
        severity="high",
    )
    assert s.category == "doc_processing"
    assert s.severity == "high"


def test_detect_content_surfaces_all_categories():
    """Verify that _detect_content_surfaces detects all 6 surface categories from HTML DOM."""
    scanner = TargetScanner(ScanOptions())

    html = """
    <!DOCTYPE html>
    <html>
    <head><title>Processing Testbed</title></head>
    <body>
      <!-- 1. Media serving without nosniff -->
      <img src="/media/logo.png" alt="Logo">
      
      <!-- 2. Document processing pipeline (CVE-2025-64512 vector) -->
      <script src="/static/js/pdfminer.js"></script>

      <!-- 3. Content embedding without sandbox -->
      <iframe src="/embedded/frame"></iframe>

      <!-- 4. API ingestion -->
      <script>
        const fd = new FormData();
        fetch('/api/upload', { method: 'POST', body: fd });
      </script>

      <!-- 5. Cloud storage reference -->
      <a href="https://s3.amazonaws.com/company-assets/data.zip">S3 Bucket</a>

      <!-- 6. Download / serve route -->
      <a href="/download/export.csv">Download Data</a>
    </body>
    </html>
    """

    surfaces = scanner._detect_content_surfaces(
        html=html,
        page_url="http://target.local/portal",
        headers={"content-type": "text/html"},  # Missing nosniff
        origin="http://target.local",
    )

    categories = {s.category for s in surfaces}
    expected_categories = {
        "media_serving",
        "doc_processing",
        "content_embed",
        "api_ingestion",
        "cloud_storage",
        "download_serve",
    }
    assert expected_categories.issubset(categories)

    # Verify CVE reference attribution
    doc_surface = next(s for s in surfaces if s.category == "doc_processing")
    assert doc_surface.cve_ref == "CVE-2025-64512"
    media_surface = next(s for s in surfaces if s.category == "media_serving")
    assert "MIME Confusion" in media_surface.cve_ref


def test_detect_content_surfaces_from_headers():
    """Verify header-based surface detection on non-HTML responses."""
    scanner = TargetScanner(ScanOptions())

    # Inline file serving without Content-Disposition: attachment
    s1 = scanner._detect_content_surfaces_from_headers(
        url="http://target.local/files/whitepaper.pdf",
        headers={"content-type": "application/pdf"},
    )
    assert len(s1) == 1
    assert s1[0].category == "download_serve"
    assert s1[0].severity == "high"

    # API endpoint accepting multipart binary
    s2 = scanner._detect_content_surfaces_from_headers(
        url="http://target.local/api/v1/ingest",
        headers={"content-type": "multipart/form-data; boundary=xyz"},
    )
    assert len(s2) == 1
    assert s2[0].category == "api_ingestion"


def test_surface_polyglot_recommendations():
    """Verify that discovered content surfaces generate targeted polyglot recommendations."""
    scanner = TargetScanner(ScanOptions())

    surfaces = [
        ContentSurface(
            category="doc_processing",
            label="Document Processing Pipeline (pdfminer.six)",
            url="http://target.local/process",
            evidence="pdfminer indicator",
            risk_note="CVE-2025-64512 vector",
            severity="high",
        ),
        ContentSurface(
            category="media_serving",
            label="Inline Media Serving (no nosniff)",
            url="http://target.local/gallery",
            evidence="img tag",
            risk_note="MIME confusion",
            severity="high",
        ),
    ]

    recs = scanner._generate_recommendations(
        tech_summary={},
        security_gaps=[],
        upload_endpoints=[],
        content_surfaces=surfaces,
    )

    triggers = [r.trigger for r in recs]
    assert any("doc_processing" in t for t in triggers)
    assert any("media_serving" in t for t in triggers)

    doc_rec = next(r for r in recs if "doc_processing" in r.trigger)
    assert doc_rec.strategy == "append"
    assert doc_rec.payload_format == "zip"
    assert "CVE-2025-64512" in doc_rec.risk

    media_rec = next(r for r in recs if "media_serving" in r.trigger)
    assert media_rec.strategy == "inject"
    assert media_rec.payload_format == "html"


def test_source_sink_correlation_static_vs_active():
    """Verify that targets without upload vectors are classified as Latent/Supply-Chain."""
    scanner = TargetScanner(ScanOptions())

    html = """
    <html><body>
      <img src="/me.jpg" alt="Profile">
    </body></html>
    """

    # Static site (no upload forms, no ingress)
    latent_surfs = scanner._detect_content_surfaces(
        html=html,
        page_url="https://static.example.com",
        headers={"content-type": "text/html"},
        origin="https://static.example.com",
        has_ingress=False,
    )
    assert len(latent_surfs) == 1
    assert latent_surfs[0].exploitability == "latent"
    assert latent_surfs[0].severity == "medium"
    assert "Supply-Chain" in latent_surfs[0].label
    assert "https://static.example.com/me.jpg" in latent_surfs[0].endpoints

    # Active site (upload endpoints or API present)
    active_surfs = scanner._detect_content_surfaces(
        html=html,
        page_url="https://app.example.com",
        headers={"content-type": "text/html"},
        origin="https://app.example.com",
        has_ingress=True,
    )
    assert len(active_surfs) == 1
    assert active_surfs[0].exploitability == "active"
    assert active_surfs[0].severity == "high"
    assert "Active Delivery" in active_surfs[0].label


def test_client_side_parameter_reflection_detection():
    """Verify that client-side parameter parsing with DOM embedding sinks is flagged as active ingress."""
    scanner = TargetScanner(ScanOptions())

    html_with_preview = """
    <!DOCTYPE html>
    <html>
    <head><title>Portfolio</title></head>
    <body>
        <script>
            const params = new URLSearchParams(window.location.search);
            const previewUrl = params.get('preview') || params.get('view');
            if (previewUrl) {
                const obj = document.createElement('object');
                obj.data = previewUrl;
                document.body.appendChild(obj);
            }
        </script>
    </body>
    </html>
    """

    surfaces = scanner._detect_content_surfaces(
        html=html_with_preview,
        page_url="https://abhineetagrawal.netlify.app",
        headers={"content-type": "text/html"}, # no nosniff
        origin="https://abhineetagrawal.netlify.app",
        has_ingress=False,
    )

    param_surfs = [s for s in surfaces if s.category == "param_reflection"]
    assert len(param_surfs) == 1
    p = param_surfs[0]
    assert p.exploitability == "active"
    assert p.severity == "high"
    assert "https://abhineetagrawal.netlify.app?preview=" in p.endpoints
    assert "DOM Media/Object Viewer" in p.label

    # Verify recommendation synthesis
    recs = scanner._generate_recommendations(
        tech_summary={},
        security_gaps=[],
        upload_endpoints=[],
        content_surfaces=surfaces,
        target_url="https://abhineetagrawal.netlify.app",
    )
    rec_param = next((r for r in recs if "param_reflection" in r.trigger), None)
    assert rec_param is not None
    assert rec_param.strategy == "inject"
    assert rec_param.payload_format == "html"
    assert rec_param.exploitability == "active"


def test_svg_surface_detection():
    """Verify SVG inline element and upload forms are detected as svg_serving surface.

    SVG is an XML DOM format with native W3C <script> support (SVG spec §18.5).
    Unlike PNG/JPEG which are binary pixel matrices, SVG instantiates a full DOM
    when served as image/svg+xml, allowing script execution in the serving origin.
    This test validates that the recon module correctly identifies SVG attack surfaces
    and generates appropriate inject-strategy recommendations.
    """
    scanner = TargetScanner(ScanOptions())

    html_with_svg = """\
    <!DOCTYPE html>
    <html>
    <head><title>Gallery</title></head>
    <body>
        <!-- External SVG asset served via <object> without type= attribute -->
        <object data="/assets/logo.svg"></object>

        <!-- Inline SVG element in page source -->
        <svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24">
          <path d="M3 6H21M3 12H21M3 18H21"/>
        </svg>

        <!-- Image upload form accepting any image (SVG capable) -->
        <form method="POST" action="/api/avatar" enctype="multipart/form-data">
          <input type="file" name="avatar" accept="image/*"/>
          <button type="submit">Upload Avatar</button>
        </form>
    </body>
    </html>
    """

    surfaces = scanner._detect_content_surfaces(
        html=html_with_svg,
        page_url="https://app.example.com/gallery",
        headers={"content-type": "text/html"},  # no CSP, no nosniff
        origin="https://app.example.com",
        has_ingress=True,
    )

    svg_surfs = [s for s in surfaces if s.category == "svg_serving"]
    assert len(svg_surfs) == 1, f"Expected 1 svg_serving surface, got {len(svg_surfs)}"

    s = svg_surfs[0]
    assert s.severity == "high", "SVG without CSP script-src:none should be high severity"
    assert s.exploitability == "active", "Upload form present — should be active, not latent"
    assert "SVG" in s.cve_ref, f"CWE reference should mention SVG, got: {s.cve_ref}"
    assert s.delivery_chain, "Delivery chain must be populated"

    # Verify recommendation is generated for svg_serving surface
    recs = scanner._generate_recommendations(
        tech_summary={},
        security_gaps=[],
        upload_endpoints=[],
        content_surfaces=svg_surfs,
        target_url="https://app.example.com/gallery",
    )
    rec_svg = next((r for r in recs if "svg" in r.trigger.lower()), None)
    assert rec_svg is not None, "No recommendation generated for svg_serving surface"
    assert rec_svg.strategy == "inject"
    assert rec_svg.payload_format == "html"


def test_svg_csp_severity_downgrade():
    """Verify SVG browsing-context embed severity is downgraded to medium when CSP blocks scripts."""
    scanner = TargetScanner(ScanOptions())

    html_with_svg = """\
    <html><body>
      <object data="/uploads/avatar.svg"></object>
    </body></html>
    """

    # CSP with script-src 'none' — should block SVG script execution
    surfaces = scanner._detect_content_surfaces(
        html=html_with_svg,
        page_url="https://secure.example.com",
        headers={
            "content-type": "text/html",
            "content-security-policy": "default-src 'self'; script-src 'none'",
        },
        origin="https://secure.example.com",
        has_ingress=False,
    )

    svg_surfs = [s for s in surfaces if s.category == "svg_serving"]
    assert len(svg_surfs) == 1

    # CSP with script-src 'none' should downgrade severity
    assert svg_surfs[0].severity == "medium", (
        f"CSP-protected SVG should be medium severity, got: {svg_surfs[0].severity}"
    )


def test_no_false_positive_on_text_multipart_form_and_benign_page():
    """Regression test: text-only <form enctype='multipart/form-data'> with a base64 CAPTCHA,
    static inline SVG hamburger icon, analytics location.search, Google Maps iframe,
    and prose mentioning '.docx' must NOT trigger api_ingestion, svg_serving,
    doc_processing, or param_reflection false positives.
    """
    scanner = TargetScanner(ScanOptions())

    benign_php_form = """\
    <!DOCTYPE html>
    <html>
    <head><title>Application Form</title></head>
    <body>
      <nav>
        <svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24"><path d="M3 6H21"/></svg>
      </nav>
      <p>Please complete the inquiry form. Do not send .docx resumes by post.</p>
      <form method="POST" action="/application-form.php" enctype="multipart/form-data">
        <input type="text" name="name" />
        <input type="text" name="contact_num" />
        <input type="email" name="query_email" />
        <img src="data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNkYAAAAAYAAjCB0C8AAAAASUVORK5CYII=" alt="captcha" />
        <input type="text" name="enter_captcha_codes" />
        <button type="submit" name="submit" value="1">Submit</button>
      </form>
      <iframe src="https://maps.google.com/maps?q=NFSU"></iframe>
      <script>
        // Standard analytics reading URLSearchParams / location.search without DOM media sink
        const utm = new URLSearchParams(window.location.search).get('utm_source');
      </script>
    </body>
    </html>
    """

    surfaces = scanner._detect_content_surfaces(
        html=benign_php_form,
        page_url="https://example.com/application-form.php",
        headers={"content-type": "text/html"},
        origin="https://example.com",
        has_ingress=False,
    )

    cats = {s.category for s in surfaces}
    assert "api_ingestion" not in cats, f"False positive api_ingestion on text multipart form: {surfaces}"
    assert "svg_serving" not in cats, f"False positive svg_serving on static icon: {surfaces}"
    assert "doc_processing" not in cats, f"False positive doc_processing on prose '.docx': {surfaces}"
    assert "param_reflection" not in cats, f"False positive param_reflection on analytics + external iframe: {surfaces}"

    # Default recommendations must also suppress speculative 'latent' asset-poisoning vectors
    recs = scanner._generate_recommendations(
        tech_summary={"PHP": 4},
        security_gaps=[],
        upload_endpoints=[],
        content_surfaces=surfaces,
        target_url="https://example.com/application-form.php",
        has_ingress=False,
        include_latent=False,
    )
    assert recs == [], f"Expected 0 actionable recommendations without ingress, got: {recs}"


def test_directory_fuzzing_robots_sitemap_discovery():
    """Verify TargetScanner parses robots.txt & sitemap.xml, filters soft-404s,
    records discovered_endpoints, and feeds live fuzzed pages into upload-form recon.
    """
    from unittest.mock import MagicMock

    scanner = TargetScanner(
        ScanOptions(
            max_depth=1,
            max_pages=15,
            probe_common_paths=True,
            fuzz_directories=True,
            use_seclists_agent=False,
            probe_workers=4,
        )
    )

    class _FakeResp:
        def __init__(self, url, status_code=200, text="", headers=None, history=None):
            self.url = url
            self.status_code = status_code
            self._text = text
            self.content = text.encode("utf-8")
            self.headers = headers or {"Content-Type": "text/html; charset=utf-8", "Content-Length": str(len(self.content))}
            self.history = history or []
            self.raw = MagicMock()
            self.raw.read = MagicMock(return_value=b"")

        @property
        def text(self):
            return self._text

    home_html = "<html><body><h1>Home</h1></body></html>"
    robots_txt = "User-agent: *\nDisallow: /secret-portal\nSitemap: http://lab.local/sitemap.xml\n"
    sitemap_xml = (
        '<?xml version="1.0" encoding="UTF-8"?>'
        '<urlset><url><loc>http://lab.local/hidden-docs</loc></url></urlset>'
    )
    upload_html = (
        '<html><body><form method="POST" action="/upload.php" enctype="multipart/form-data">'
        '<input type="file" name="avatar" accept="image/*" /></form></body></html>'
    )
    portal_html = "<html><body><h1>Secret Portal</h1></body></html>"
    docs_html = "<html><body><h1>Docs</h1></body></html>"

    routes = {
        "http://lab.local": (200, home_html, "text/html"),
        "http://lab.local/": (200, home_html, "text/html"),
        "http://lab.local/robots.txt": (200, robots_txt, "text/plain"),
        "http://lab.local/sitemap.xml": (200, sitemap_xml, "application/xml"),
        "http://lab.local/upload.php": (200, upload_html, "text/html"),
        "http://lab.local/secret-portal": (200, portal_html, "text/html"),
        "http://lab.local/hidden-docs": (200, docs_html, "text/html"),
    }

    def _fake_request(url, **kwargs):
        clean_u = url.rstrip("/") if url == "http://lab.local/" else url
        if clean_u in routes:
            st, body, ct = routes[clean_u]
            return _FakeResp(url, status_code=st, text=body, headers={"Content-Type": ct, "Content-Length": str(len(body))})
        return _FakeResp(url, status_code=404, text="Not Found")

    scanner._session.get = _fake_request
    scanner._session.head = _fake_request

    report = scanner.scan("http://lab.local")

    discovered_urls = {ep.url for ep in report.discovered_endpoints}
    assert "http://lab.local/secret-portal" in discovered_urls
    assert "http://lab.local/hidden-docs" in discovered_urls
    assert "http://lab.local/upload.php" in discovered_urls

    # Unlinked /upload.php found ONLY by directory fuzzing must have been crawled for upload forms!
    upload_urls = {ep.url for ep in report.upload_endpoints}
    assert "http://lab.local/upload.php" in upload_urls, f"Fuzzed upload page was not crawled: {upload_urls}"


def test_seclists_workspace_and_traversal_guard():
    """Verify SecListsWorkspace detects local SecLists-master and blocks traversal."""
    from PolyMorph.probe.seclists_tools import SecListsWorkspace

    ws = SecListsWorkspace()
    assert ws.available is True, "Expected SecLists-master in PolyMorph/"

    listing = ws.list_seclists("Discovery/Web-Content")
    assert listing["available"] is True
    assert any(f["path"].endswith("common.txt") for f in listing["files"])

    # Traversal attempt must fail safely
    blocked = ws.list_seclists("../../..")
    assert "error" in blocked


def test_ollama_agentic_recon_and_post_fuzz_deep_recon():
    """Verify Ollama tool-calling recon loop fuzzes subdomains + directories via SecLists,
    then runs deep recon (banner grabbing, OS inference, upload form crawl) on hits.
    """
    from unittest.mock import MagicMock, patch
    from PolyMorph.probe.agentic_recon import OllamaToolClient

    scanner = TargetScanner(
        ScanOptions(
            max_depth=1,
            max_pages=20,
            probe_common_paths=True,
            fuzz_directories=True,
            use_seclists_agent=True,
            max_fuzz_entries=600,
            probe_workers=4,
        )
    )

    class _FakeResp:
        def __init__(self, url, status_code=200, text="", headers=None):
            self.url = url
            self.status_code = status_code
            self._text = text
            self.content = text.encode("utf-8")
            self.headers = headers or {"Content-Type": "text/html", "Content-Length": str(len(self.content))}
            self.history = []
            self.cookies = []
            self.raw = MagicMock()
            self.raw.read = MagicMock(return_value=b"")

        @property
        def text(self):
            return self._text

    root_html = "<html><body><h1>Demo Corp</h1></body></html>"
    mail_sub_html = "<html><body><h1>Mail Web Portal</h1></body></html>"
    admin_html = (
        '<html><body><form method="POST" action="/admin/upload" enctype="multipart/form-data">'
        '<input type="file" name="doc" accept=".pdf,.svg" /></form></body></html>'
    )

    routes = {
        "http://target.test": (200, root_html, {"Content-Type": "text/html", "Server": "nginx/1.24.0 (Ubuntu)"}),
        "http://target.test/": (200, root_html, {"Content-Type": "text/html", "Server": "nginx/1.24.0 (Ubuntu)"}),
        "http://target.test/admin": (200, admin_html, {"Content-Type": "text/html", "Server": "nginx/1.24.0 (Ubuntu)", "X-Powered-By": "PHP/8.2"}),
        "http://mail.target.test": (200, mail_sub_html, {"Content-Type": "text/html", "Server": "uvicorn", "X-Powered-By": "FastAPI"}),
        "http://mail.target.test/": (200, mail_sub_html, {"Content-Type": "text/html", "Server": "uvicorn", "X-Powered-By": "FastAPI"}),
    }

    def _fake_request(url, **kwargs):
        norm = url.rstrip("/") if url.rstrip("/") in routes else url
        if norm in routes:
            st, body, hdrs = routes[norm]
            h = dict(hdrs)
            h["Content-Length"] = str(len(body))
            return _FakeResp(url, status_code=st, text=body, headers=h)
        return _FakeResp(url, status_code=404, text="Not Found")

    scanner._session.get = _fake_request
    scanner._session.head = _fake_request

    # Mock DNS resolution so mail.target.test resolves and wildcard check does not
    def _fake_getaddrinfo(host, *args, **kwargs):
        import socket
        if host in ("mail.target.test", "target.test"):
            return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 0))]
        raise socket.gaierror("NXDOMAIN")

    # Scripted Ollama tool-calling conversation
    ollama_turns = iter([
        {
            "message": {
                "role": "assistant",
                "content": "Inspecting target and SecLists.",
                "tool_calls": [
                    {"function": {"name": "inspect_target_raw", "arguments": {"url": "http://target.test"}}},
                    {"function": {"name": "list_seclists", "arguments": {"subpath": "Discovery/Web-Content"}}},
                ],
            }
        },
        {
            "message": {
                "role": "assistant",
                "content": "Fuzzing subdomains and common web endpoints.",
                "tool_calls": [
                    {"function": {"name": "fuzz_subdomains", "arguments": {"domain": "target.test", "wordlist_path": "Discovery/DNS/deepmagic.com-prefixes-top500.txt", "max_entries": 150}}},
                    {"function": {"name": "fuzz_directories", "arguments": {"base_url": "http://target.test", "wordlist_path": "Discovery/Web-Content/common.txt", "max_entries": 600}}},
                ],
            }
        },
        {
            "message": {
                "role": "assistant",
                "content": '{"status": "complete"}',
                "tool_calls": [],
            }
        },
    ])

    with patch.object(OllamaToolClient, "get_available_model", return_value="qwen2.5:7b"), \
         patch.object(OllamaToolClient, "chat", side_effect=lambda *a, **kw: next(ollama_turns)), \
         patch("PolyMorph.probe.seclists_tools.socket.getaddrinfo", side_effect=_fake_getaddrinfo):
        report = scanner.scan("http://target.test")

    assert report.agent_info["mode"] == "ollama_agent"
    assert report.agent_info["model"] == "qwen2.5:7b"
    assert any("common.txt" in wl for wl in report.agent_info["wordlists_used"])
    assert any(sd["subdomain"] == "mail.target.test" for sd in report.discovered_subdomains)

    # Post-fuzzing deep recon must have crawled /admin + mail.target.test and profiled OS/banners
    assert any(ep.url == "http://target.test/admin/upload" for ep in report.upload_endpoints)
    assert any("Ubuntu" in hp.get("os_guess", "") for hp in report.host_profiles)
    assert "FastAPI" in report.tech_summary or "PHP" in report.tech_summary


def test_root_404_headers_do_not_mask_missing_security_headers():
    """Regression test: when root / returns 404 with framework default nosniff/CSP
    (e.g. Express finalhandler), TargetScanner must use live 200 endpoints for
    security_gaps and must not award MIME-Sniff Protection from a 404 page.
    """
    from unittest.mock import MagicMock

    scanner = TargetScanner(
        ScanOptions(
            max_depth=1,
            max_pages=10,
            probe_common_paths=True,
            fuzz_directories=False,
            use_seclists_agent=False,
            probe_workers=4,
        )
    )

    class _FakeResp:
        def __init__(self, url, status_code=200, text="", headers=None):
            self.url = url
            self.status_code = status_code
            self._text = text
            self.content = text.encode("utf-8")
            self.headers = headers or {}
            self.history = []
            self.cookies = []
            self.raw = MagicMock()
            self.raw.read = MagicMock(return_value=b"")

        @property
        def text(self):
            return self._text

    routes = {
        "http://api.local": (
            404,
            "Cannot GET /",
            {
                "X-Powered-By": "Express",
                "X-Content-Type-Options": "nosniff",
                "Content-Security-Policy": "default-src 'none'",
                "Content-Type": "text/html; charset=utf-8",
            },
        ),
        "http://api.local/files": (
            200,
            "[]",
            {"X-Powered-By": "Express", "Content-Type": "application/json"},
        ),
        "http://api.local/extracted": (
            200,
            "[]",
            {"X-Powered-By": "Express", "Content-Type": "application/json"},
        ),
    }

    def _fake_request(url, **kwargs):
        norm = url.rstrip("/") if url.rstrip("/") in routes else url
        if norm in routes:
            st, body, hdrs = routes[norm]
            h = dict(hdrs)
            h["Content-Length"] = str(len(body))
            return _FakeResp(url, status_code=st, text=body, headers=h)
        return _FakeResp(url, status_code=404, text="Cannot GET", headers={"X-Powered-By": "Express", "X-Content-Type-Options": "nosniff"})

    scanner._session.get = _fake_request
    scanner._session.head = _fake_request

    report = scanner.scan("http://api.local")
    assert "MIME-Sniff Protection" not in report.tech_summary
    assert "CSP" not in report.tech_summary
    gap_headers = {g.header for g in report.security_gaps}
    assert "x-content-type-options" in gap_headers
    assert "content-security-policy" in gap_headers
    assert any(ep.url == "http://api.local/files" for ep in report.discovered_endpoints)
    assert len(report.recommendations) >= 1


def test_decoupled_spa_js_upload_target_resolution():
    """Regression test: when an HTML <form> lacks an action attribute and submits
    FormData via JS fetch(`${API}/upload`, { method: 'POST', body: formData })
    to a same-host API origin (e.g. :3000 -> :3001), TargetScanner must resolve
    the actual API upload endpoint rather than reporting the static page URL.
    """
    from unittest.mock import MagicMock

    scanner = TargetScanner(
        ScanOptions(
            max_depth=1,
            max_pages=15,
            probe_common_paths=True,
            fuzz_directories=False,
            use_seclists_agent=False,
            probe_workers=4,
        )
    )

    class _FakeResp:
        def __init__(self, url, status_code=200, text="", headers=None):
            self.url = url
            self.status_code = status_code
            self._text = text
            self.content = text.encode("utf-8")
            self.headers = headers or {}
            self.history = []
            self.cookies = []
            self.raw = MagicMock()
            self.raw.read = MagicMock(return_value=b"")

        @property
        def text(self):
            return self._text

    frontend_html = """<!DOCTYPE html>
    <html><body>
      <form id="upload-form" enctype="multipart/form-data">
        <input type="file" id="file-input" name="file" accept="image/*" />
        <button type="submit">Upload</button>
      </form>
      <script>
        const API = 'http://app.local:3001';
        document.getElementById('upload-form').addEventListener('submit', async () => {
          const formData = new FormData();
          formData.append('file', document.getElementById('file-input').files[0]);
          await fetch(`${API}/upload`, { method: 'POST', body: formData });
        });
        async function load() {
          await fetch(`${API}/files`);
          await fetch(`${API}/extracted`);
        }
      </script>
    </body></html>"""

    routes = {
        "http://app.local:3000": (200, frontend_html, {"Server": "nginx/1.31.8", "Content-Type": "text/html"}),
        "http://app.local:3001/files": (200, "[]", {"X-Powered-By": "Express", "Content-Type": "application/json"}),
        "http://app.local:3001/extracted": (200, "[]", {"X-Powered-By": "Express", "Content-Type": "application/json"}),
        "http://app.local:3001/health": (200, '{"status":"ok"}', {"X-Powered-By": "Express", "Content-Type": "application/json"}),
    }

    def _fake_request(url, **kwargs):
        norm = url.rstrip("/") if url.rstrip("/") in routes else url
        if norm in routes:
            st, body, hdrs = routes[norm]
            h = dict(hdrs)
            h["Content-Length"] = str(len(body))
            return _FakeResp(url, status_code=st, text=body, headers=h)
        return _FakeResp(url, status_code=404, text="Cannot GET", headers={"X-Powered-By": "Express"})

    scanner._session.get = _fake_request
    scanner._session.head = _fake_request
    scanner._session.options = lambda url, **kw: _FakeResp(url, status_code=204 if url == "http://app.local:3001/upload" else 404)

    report = scanner.scan("http://app.local:3000")

    upload_urls = {ep.url for ep in report.upload_endpoints}
    assert "http://app.local:3001/upload" in upload_urls, f"Expected :3001/upload, got {upload_urls}"
    assert "http://app.local:3000" not in upload_urls, f"Static frontend :3000 should not be upload target: {upload_urls}"

    discovered_urls = {ep.url for ep in report.discovered_endpoints}
    assert "http://app.local:3001/upload" in discovered_urls
    assert "http://app.local:3001/files" in discovered_urls

    assert report.server_info.get("server") == "nginx/1.31.8"
    assert report.server_info.get("x-powered-by") == "Express"

    api_surf = next((s for s in report.content_surfaces if s.category == "api_ingestion"), None)
    assert api_surf is not None
    assert "http://app.local:3001/upload" in api_surf.endpoints


def test_recon_enumerates_auth_forms_params_cookies_and_inferred_db():
    """Verify TargetScanner reports non-upload interactive forms, parameterized routes,
    session cookies, JSP/Coyote runtime, Swagger specs, and inferred DB persistence.
    """
    from unittest.mock import MagicMock

    scanner = TargetScanner(
        ScanOptions(
            max_depth=2,
            max_pages=20,
            probe_common_paths=False,
            fuzz_directories=False,
            use_seclists_agent=False,
        )
    )

    class _FakeResp:
        def __init__(self, url, status_code=200, text="", headers=None):
            self.url = url
            self.status_code = status_code
            self._text = text
            self.content = text.encode("utf-8")
            self.headers = headers or {}
            self.history = []
            self.cookies = []
            self.raw = MagicMock()
            self.raw.read = MagicMock(return_value=b"")
            self.raw.headers = None

        @property
        def text(self):
            return self._text

    home_html = """<!DOCTYPE html><html><body>
      <a href="/login.jsp">Sign In</a>
      <a href="/subscribe.jsp">Subscribe</a>
      <a href="/feedback.jsp">Feedback</a>
      <a href="/bank/showAccount?listAccounts=800004">View Account</a>
      <a href="/swagger/index.html">REST API</a>
      <form action="/search.jsp" method="get">
        <input type="text" name="query" />
        <input type="submit" value="Go" />
      </form>
    </body></html>"""

    login_html = """<html><body>
      <form action="/doLogin" method="post">
        <input type="text" name="uid" />
        <input type="password" name="passw" />
        <input type="submit" value="Login" />
      </form>
    </body></html>"""

    subscribe_html = """<html><body>
      <form action="/subscribe.jsp" method="post">
        <input type="email" name="txtEmail" />
        <input type="submit" value="Subscribe" />
      </form>
    </body></html>"""

    feedback_html = """<html><body>
      <form action="/sendFeedback" method="post">
        <input type="text" name="name" />
        <textarea name="comments"></textarea>
        <input type="submit" value="Submit" />
      </form>
    </body></html>"""

    swagger_html = """<html><body><script>
      window.ui = SwaggerUIBundle({ url: "/swagger/properties.json" });
    </script></body></html>"""

    swagger_json = '{"swagger":"2.0","basePath":"/api","paths":{"/login":{"post":{"summary":"Login"}},"/account/{accountNo}":{"get":{"parameters":[{"name":"accountNo","in":"path"}]}}}}'

    base_hdrs = {"Server": "Apache-Coyote/1.1", "Content-Type": "text/html"}
    login_hdrs = {
        "Server": "Apache-Coyote/1.1",
        "Content-Type": "text/html",
        "Set-Cookie": "JSESSIONID=ABC123DEF456; Path=/; HttpOnly",
    }

    routes = {
        "http://bank.test": (200, home_html, base_hdrs),
        "http://bank.test/login.jsp": (200, login_html, login_hdrs),
        "http://bank.test/subscribe.jsp": (200, subscribe_html, base_hdrs),
        "http://bank.test/feedback.jsp": (200, feedback_html, base_hdrs),
        "http://bank.test/bank/showAccount": (200, "<html><body>Account</body></html>", base_hdrs),
        "http://bank.test/swagger/index.html": (200, swagger_html, base_hdrs),
        "http://bank.test/swagger/properties.json": (200, swagger_json, {"Server": "Apache-Coyote/1.1", "Content-Type": "application/json"}),
    }

    def _fake_get(url, **kwargs):
        norm = url.rstrip("/") if url.rstrip("/") in routes else url.split("?")[0]
        if norm in routes:
            st, body, hdrs = routes[norm]
            return _FakeResp(url, status_code=st, text=body, headers=dict(hdrs))
        return _FakeResp(url, status_code=404, text="Not Found", headers={"Content-Type": "text/html"})

    scanner._session.get = _fake_get
    scanner._session.head = _fake_get

    report = scanner.scan("http://bank.test")

    # Java / Coyote / JSP runtime must now be detected
    assert "Apache Tomcat / Coyote (Java)" in report.tech_summary
    assert "Java Servlet (JSP)" in report.tech_summary
    assert report.upload_endpoints == []
    assert any(p.forms_found >= 1 for p in report.crawled_pages)

    # Interactive & parameterized endpoints must be classified for enumeration
    cats = {ep.category for ep in report.inspection_endpoints}
    assert {"authentication", "registration", "search_query", "feedback_contact", "parameterized", "api_docs"}.issubset(cats)

    auth_ep = next(ep for ep in report.inspection_endpoints if ep.category == "authentication" and ep.url.endswith("/doLogin"))
    assert auth_ep.has_csrf_token is False
    assert any(i["name"] == "uid" for i in auth_ep.inputs)
    assert any(i["name"] == "passw" and i["type"] == "password" for i in auth_ep.inputs)

    param_ep = next(ep for ep in report.inspection_endpoints if ep.category == "parameterized" and "showAccount" in ep.url)
    assert "listAccounts" in param_ep.query_params

    # Session cookie security posture captured
    jsess = next((c for c in report.session_cookies if c["name"] == "JSESSIONID"), None)
    assert jsess is not None
    assert jsess["is_session_cookie"] is True
    assert jsess["http_only"] is True
    assert jsess["same_site"] == "unset"
    assert jsess["issued_pre_auth"] is True

    # Database presence inferred from Java/Coyote + auth/registration/search/feedback endpoints
    assert report.infrastructure_summary["persistence_status"] == "inferred"
    assert any("JDBC" in cand for cand in report.infrastructure_summary["inferred_databases"])
    assert len(report.infrastructure_summary["persistence_drivers"]) >= 4


def test_recon_observes_explicit_database_signals():
    """Verify TargetScanner records explicit DB engine signals from health/status/HTML bodies."""
    from unittest.mock import MagicMock

    scanner = TargetScanner(
        ScanOptions(
            max_depth=1,
            max_pages=10,
            probe_common_paths=False,
            fuzz_directories=False,
            use_seclists_agent=False,
        )
    )

    class _FakeResp:
        def __init__(self, url, status_code=200, text="", headers=None):
            self.url = url
            self.status_code = status_code
            self._text = text
            self.content = text.encode("utf-8")
            self.headers = headers or {}
            self.history = []
            self.cookies = []
            self.raw = MagicMock()
            self.raw.read = MagicMock(return_value=b"")
            self.raw.headers = None

        @property
        def text(self):
            return self._text

    index_html = """<html><body>
      <a href="/health">Health</a>
      <form action="/login.php" method="post">
        <input type="text" name="user" />
        <input type="password" name="pass" />
      </form>
    </body></html>"""

    routes = {
        "http://app.test": (200, index_html, {"X-Powered-By": "PHP/8.2", "Content-Type": "text/html"}),
        "http://app.test/health": (200, '{"status":"ok","database":"PostgreSQL 16"}', {"Content-Type": "application/json"}),
    }

    def _fake_get(url, **kwargs):
        norm = url.rstrip("/") if url.rstrip("/") in routes else url
        if norm in routes:
            st, body, hdrs = routes[norm]
            return _FakeResp(url, status_code=st, text=body, headers=dict(hdrs))
        return _FakeResp(url, status_code=404, text="Not Found", headers={"Content-Type": "text/html"})

    scanner._session.get = _fake_get
    scanner._session.head = _fake_get

    report = scanner.scan("http://app.test")
    assert report.infrastructure_summary["persistence_status"] == "observed"
    obs_engines = {d["engine"] for d in report.infrastructure_summary["observed_databases"]}
    assert "PostgreSQL" in obs_engines


def test_authenticated_form_login_csrf_rotation_and_logout_skip():
    """Verify auto/form login preserves CSRF tokens & submit button, detects cookie rotation, skips logout, and discovers post-login uploads."""
    from http.cookiejar import Cookie
    from unittest.mock import MagicMock

    scanner = TargetScanner(
        ScanOptions(
            max_depth=2,
            max_pages=20,
            probe_common_paths=True,
            fuzz_directories=False,
            use_seclists_agent=False,
            auth_mode="auto",
            username="admin",
            password="super_secret_password_123",
            auth_cookies="security=low",
        )
    )

    state = {"logged_in": False, "logout_hit": False, "post_payload": {}}

    class _FakeResp:
        def __init__(self, url, status_code=200, text="", headers=None, history=None):
            self.url = url
            self.status_code = status_code
            self._text = text
            self.content = text.encode("utf-8")
            self.headers = headers or {}
            self.history = history or []
            self.cookies = []
            self.raw = MagicMock()
            self.raw.read = MagicMock(return_value=b"")
            self.raw.headers = None

        @property
        def text(self):
            return self._text

    def _set_jar_cookie(name, value):
        scanner._session.cookies.set(name, value, domain="dvwa.test", path="/")

    login_html = """<html><body>
      <form action="login.php" method="post">
        <input type="text" name="username" />
        <input type="password" name="password" />
        <input type="submit" name="Login" value="Login" />
        <input type="hidden" name="user_token" value="csrf_tok_99" />
      </form>
    </body></html>"""

    index_html = """<html><body>
      <a href="/vulnerabilities/upload/">Upload</a>
      <a href="/setup.php">Setup</a>
      <a href="/logout.php">Logout</a>
    </body></html>"""

    upload_html = """<html><body>
      <form enctype="multipart/form-data" method="post" action="#">
        <input type="file" name="uploaded" />
        <input type="submit" name="Upload" value="Upload" />
      </form>
    </body></html>"""

    setup_html = """<html><body>Backend database: MySQL<br/>PHP version: 7.4</body></html>"""

    def _fake_get(url, **kwargs):
        u_clean = url.rstrip("/")
        if u_clean == "http://dvwa.test/__polymorph_nonexistent_probe_9f8a7b__":
            return _FakeResp(url, status_code=404, text="Not Found", headers={"Content-Type": "text/html"})
        if u_clean == "http://dvwa.test/logout.php":
            state["logout_hit"] = True
            state["logged_in"] = False
            return _FakeResp("http://dvwa.test/login.php", status_code=200, text=login_html, headers={"Content-Type": "text/html"})
        if u_clean in ("http://dvwa.test", "http://dvwa.test/index.php"):
            if not state["logged_in"]:
                _set_jar_cookie("PHPSESSID", "pre_sess_111")
                h302 = _FakeResp(
                    "http://dvwa.test/",
                    status_code=302,
                    headers={"Location": "login.php", "Set-Cookie": "PHPSESSID=pre_sess_111; path=/; HttpOnly"},
                )
                return _FakeResp(
                    "http://dvwa.test/login.php",
                    status_code=200,
                    text=login_html,
                    headers={"Content-Type": "text/html"},
                    history=[h302],
                )
            return _FakeResp("http://dvwa.test/index.php", status_code=200, text=index_html, headers={"Content-Type": "text/html"})
        if u_clean == "http://dvwa.test/login.php":
            return _FakeResp(url, status_code=200, text=login_html, headers={"Content-Type": "text/html"})
        if u_clean == "http://dvwa.test/vulnerabilities/upload":
            if not state["logged_in"]:
                return _FakeResp("http://dvwa.test/login.php", status_code=200, text=login_html, history=[_FakeResp(url, 302)])
            return _FakeResp("http://dvwa.test/vulnerabilities/upload/", status_code=200, text=upload_html, headers={"Content-Type": "text/html"})
        if u_clean == "http://dvwa.test/setup.php":
            return _FakeResp(url, status_code=200, text=setup_html, headers={"Content-Type": "text/html"})
        return _FakeResp(url, status_code=404, text="Not Found", headers={"Content-Type": "text/html"})

    def _fake_post(url, data=None, **kwargs):
        state["post_payload"] = dict(data or {})
        if (
            data
            and data.get("username") == "admin"
            and data.get("password") == "super_secret_password_123"
            and data.get("user_token") == "csrf_tok_99"
            and data.get("Login") == "Login"
        ):
            state["logged_in"] = True
            _set_jar_cookie("PHPSESSID", "auth_sess_999")
            h302 = _FakeResp(
                url,
                status_code=302,
                headers={"Set-Cookie": "PHPSESSID=auth_sess_999; path=/; HttpOnly"},
            )
            return _FakeResp(
                "http://dvwa.test/index.php",
                status_code=200,
                text=index_html,
                headers={"Content-Type": "text/html"},
                history=[h302],
            )
        return _FakeResp(url, status_code=200, text=login_html, headers={"Content-Type": "text/html"})

    scanner._session.get = _fake_get
    scanner._session.head = _fake_get
    scanner._session.post = _fake_post

    report = scanner.scan("http://dvwa.test")
    assert report.auth_summary["authenticated"] is True
    assert report.auth_summary["mode"] == "form"
    assert report.auth_summary["session_rotated"] is True
    assert state["logout_hit"] is False
    assert "super_secret_password_123" not in report.as_json()
    assert any("/vulnerabilities/upload/" in ep.url for ep in report.upload_endpoints)
    assert any("MySQL" in d.engine and d.confidence == "observed" for d in report.database_signals)
    phpsess = next((c for c in report.session_cookies if c["name"] == "PHPSESSID"), None)
    assert phpsess is not None and phpsess.get("rotated_on_login") is True


def test_authenticated_json_api_jwt_login():
    """Verify JSON API /rest/user/login authenticates via Bearer JWT and skips leaking raw token."""
    from unittest.mock import MagicMock

    scanner = TargetScanner(
        ScanOptions(
            max_depth=1,
            max_pages=10,
            probe_common_paths=False,
            fuzz_directories=False,
            use_seclists_agent=False,
            auth_mode="json_api",
            login_url="/rest/user/login",
            username="admin@juice-sh.op",
            password="juice_secret_password",
        )
    )

    seen_auth_headers = []

    class _FakeResp:
        def __init__(self, url, status_code=200, text="", json_data=None, headers=None):
            self.url = url
            self.status_code = status_code
            self._text = text
            self._json = json_data
            self.content = text.encode("utf-8")
            self.headers = headers or {}
            self.history = []
            self.cookies = []
            self.raw = MagicMock()
            self.raw.read = MagicMock(return_value=b"")
            self.raw.headers = None

        @property
        def text(self):
            return self._text

        def json(self):
            return self._json

    def _fake_get(url, **kwargs):
        seen_auth_headers.append(scanner._session.headers.get("Authorization", ""))
        return _FakeResp(url, status_code=200, text="<html><body><a href='/profile'>Profile</a></body></html>", headers={"Content-Type": "text/html"})

    def _fake_post(url, json=None, **kwargs):
        if url == "http://juice.test/rest/user/login" and json == {"email": "admin@juice-sh.op", "password": "juice_secret_password"}:
            return _FakeResp(
                url,
                status_code=200,
                text='{"authentication":{"token":"eyJhbGciOiJIUzI1NiJ9.payload.sig"}}',
                json_data={"authentication": {"token": "eyJhbGciOiJIUzI1NiJ9.payload.sig"}},
                headers={"Content-Type": "application/json"},
            )
        return _FakeResp(url, status_code=401, text="Unauthorized")

    scanner._session.get = _fake_get
    scanner._session.head = _fake_get
    scanner._session.post = _fake_post

    report = scanner.scan("http://juice.test")
    assert report.auth_summary["authenticated"] is True
    assert report.auth_summary["mode"] == "json_api"
    assert any(h == "Bearer eyJhbGciOiJIUzI1NiJ9.payload.sig" for h in seen_auth_headers)
    serialized = report.as_json()
    assert "juice_secret_password" not in serialized
    assert "eyJhbGciOiJIUzI1NiJ9" not in serialized


def test_auth_redirect_not_exposed_and_apache_autoindex_ignored():
    """Verify 302->login.php paths are flagged auth-gated instead of 200 exposed, and Apache /docs/?C=N;O=D links are cleaned."""
    from unittest.mock import MagicMock

    scanner = TargetScanner(
        ScanOptions(
            max_depth=1,
            max_pages=15,
            probe_common_paths=True,
            fuzz_directories=False,
            use_seclists_agent=False,
        )
    )

    class _FakeResp:
        def __init__(self, url, status_code=200, text="", headers=None, history=None):
            self.url = url
            self.status_code = status_code
            self._text = text
            self.content = text.encode("utf-8")
            self.headers = headers or {}
            self.history = history or []
            self.cookies = []
            self.raw = MagicMock()
            self.raw.read = MagicMock(return_value=b"")
            self.raw.headers = None

        @property
        def text(self):
            return self._text

    docs_html = """<html><head><title>Index of /docs</title></head><body>
      <h1>Index of /docs</h1>
      <a href="?C=N;O=D">Name</a>
      <a href="?C=M;O=A">Last modified</a>
      <a href="DVWA_v1.3.pdf">DVWA_v1.3.pdf</a>
    </body></html>"""

    def _fake_get(url, **kwargs):
        u = url.rstrip("/")
        if u == "http://dvwa.test":
            return _FakeResp(url, 200, '<html><body><a href="/docs/">docs</a></body></html>', {"Content-Type": "text/html"})
        if u == "http://dvwa.test/docs":
            return _FakeResp("http://dvwa.test/docs/", 200, docs_html, {"Content-Type": "text/html"})
        if u == "http://dvwa.test/phpinfo.php":
            return _FakeResp(
                "http://dvwa.test/login.php",
                200,
                "<html><form><input type='password' name='password'/></form></html>",
                {"Content-Type": "text/html"},
                history=[_FakeResp(url, 302, headers={"Location": "login.php"})],
            )
        return _FakeResp(url, 404, "Not Found", {"Content-Type": "text/html"})

    scanner._session.get = _fake_get
    scanner._session.head = _fake_get

    report = scanner.scan("http://dvwa.test")
    assert all("phpinfo.php [200]" not in p for p in report.exposed_paths)
    phpinfo_dep = next((d for d in report.discovered_endpoints if d.url.endswith("/phpinfo.php")), None)
    assert phpinfo_dep is not None and phpinfo_dep.status_code == 302 and "auth-gated" in phpinfo_dep.notes
    assert "API Docs (FastAPI/etc.)" not in report.tech_summary
    assert not any(ep.category == "parameterized" and "/docs" in ep.url for ep in report.inspection_endpoints)
    assert any(ep.category == "directory_listing" and "/docs" in ep.url for ep in report.inspection_endpoints)


def test_login_url_seed_probes_origin_and_finds_post_auth_upload():
    """Verify passing /login.php as Target URL probes origin (not /login.php/wp-admin) and crawls post-login landing_url."""
    from unittest.mock import MagicMock

    scanner = TargetScanner(
        ScanOptions(
            max_depth=2,
            max_pages=8,
            probe_common_paths=True,
            fuzz_directories=False,
            use_seclists_agent=False,
            auth_mode="auto",
            username="admin",
            password="password",
        )
    )

    state = {"logged_in": False, "probed_urls": []}

    class _FakeResp:
        def __init__(self, url, status_code=200, text="", headers=None, history=None):
            self.url = url
            self.status_code = status_code
            self._text = text
            self.content = text.encode("utf-8")
            self.headers = headers or {}
            self.history = history or []
            self.cookies = []
            self.raw = MagicMock()
            self.raw.read = MagicMock(return_value=b"")
            self.raw.headers = None

        @property
        def text(self):
            return self._text

    login_html = """<html><body>
      <form action="login.php" method="post">
        <input type="text" name="username" />
        <input type="password" name="password" />
        <input type="submit" name="Login" value="Login" />
      </form>
    </body></html>"""

    index_html = """<html><body><a href="/vulnerabilities/upload/">Upload</a></body></html>"""
    upload_html = """<html><body><form enctype="multipart/form-data" method="post"><input type="file" name="uploaded"/></form></body></html>"""

    def _fake_get(url, **kwargs):
        state["probed_urls"].append(url)
        u = url.rstrip("/")
        if u == "http://dvwa.test/login.php":
            return _FakeResp(url, 200, login_html, {"Content-Type": "text/html"})
        if u == "http://dvwa.test/index.php" or u == "http://dvwa.test":
            return _FakeResp(url, 200, index_html if state["logged_in"] else login_html, {"Content-Type": "text/html"})
        if u == "http://dvwa.test/vulnerabilities/upload":
            return _FakeResp(url, 200, upload_html, {"Content-Type": "text/html"})
        # Simulate Apache PHP PATH_INFO returning 200 on /login.php/anything if incorrectly probed
        if "/login.php/" in u:
            return _FakeResp(url, 200, login_html, {"Content-Type": "text/html"})
        return _FakeResp(url, 404, "Not Found", {"Content-Type": "text/html"})

    def _fake_post(url, data=None, **kwargs):
        state["logged_in"] = True
        return _FakeResp("http://dvwa.test/index.php", 200, index_html, {"Content-Type": "text/html"})

    scanner._session.get = _fake_get
    scanner._session.head = _fake_get
    scanner._session.post = _fake_post

    report = scanner.scan("http://dvwa.test/login.php")
    assert report.auth_summary["authenticated"] is True
    assert not any("/login.php/" in u for u in state["probed_urls"])
    assert any("/vulnerabilities/upload/" in ep.url for ep in report.upload_endpoints)


def test_static_ui_images_not_mapped_as_active_delivery_false_positive():
    """Regression test (DVWA pattern): static UI images (/dvwa/images/*.png) on a target
    missing X-Content-Type-Options: nosniff must NOT be flagged as a HIGH ACTIVE DELIVERY
    media_serving chain even when an upload form exists on /dvwa/vulnerabilities/upload/.
    Missing nosniff must be kept as a genuine medium security header gap, while unrelated
    routes / sandboxed iframes / 403 upload dirs must not fabricate active delivery vectors.
    """
    from unittest.mock import MagicMock

    scanner = TargetScanner(
        ScanOptions(
            max_depth=2,
            max_pages=15,
            probe_common_paths=True,
            fuzz_directories=False,
            use_seclists_agent=False,
            probe_workers=4,
        )
    )

    class _FakeResp:
        def __init__(self, url, status_code=200, text="", headers=None, history=None):
            self.url = url
            self.status_code = status_code
            self._text = text
            self.content = text.encode("utf-8")
            self.headers = headers or {}
            self.history = history or []
            self.cookies = []
            self.raw = MagicMock()
            self.raw.read = MagicMock(return_value=b"")
            self.raw.headers = None

        @property
        def text(self):
            return self._text

    index_html = """<!DOCTYPE html><html><body>
      <img src="/dvwa/images/login_logo.png" alt="Logo" />
      <img src="/dvwa/images/RandomStorm.png" alt="Banner" />
      <img src="/static/img/theme.png" alt="Theme" />
      <a href="/assets/manual.pdf">Manual</a>
      <iframe src="/dvwa/help.php" sandbox="allow-scripts"></iframe>
      <a href="/dvwa/vulnerabilities/upload/">Upload</a>
      <a href="/dvwa/about.php">About</a>
    </body></html>"""

    upload_html = """<html><body>
      <img src="/dvwa/images/spanner.png" alt="Icon" />
      <form enctype="multipart/form-data" method="POST" action="#">
        <input type="file" name="uploaded" />
        <input type="submit" name="Upload" value="Upload" />
      </form>
    </body></html>"""

    about_html = """<html><body>
      <img src="/photo.jpg" alt="Team" />
      <a href="/download/DVWA_v1.3.pdf">Docs</a>
    </body></html>"""

    html_hdrs = {"Server": "Apache/2.4.54", "X-Powered-By": "PHP/8.1", "Content-Type": "text/html"}
    routes = {
        "http://dvwa.test/dvwa/index.php": (200, index_html, html_hdrs),
        "http://dvwa.test/dvwa/vulnerabilities/upload": (200, upload_html, html_hdrs),
        "http://dvwa.test/dvwa/about.php": (200, about_html, html_hdrs),
        "http://dvwa.test/dvwa/help.php": (200, "<html><body>Help</body></html>", html_hdrs),
        "http://dvwa.test/dvwa/images/login_logo.png": (200, "PNGDATA", {"Content-Type": "image/png"}),
        "http://dvwa.test/dvwa/images/spanner.png": (200, "PNGDATA", {"Content-Type": "image/png"}),
        "http://dvwa.test/uploads": (403, "Forbidden", {"Content-Type": "text/html"}),
    }

    def _fake_get(url, **kwargs):
        u = url.rstrip("/")
        if u in routes:
            st, body, hdrs = routes[u]
            return _FakeResp(url, st, body, dict(hdrs))
        return _FakeResp(url, 404, "Not Found", {"Content-Type": "text/html"})

    scanner._session.get = _fake_get
    scanner._session.head = _fake_get

    report = scanner.scan("http://dvwa.test/dvwa/index.php")

    # 1. Missing X-Content-Type-Options: nosniff kept as genuine medium header gap
    nosniff_gap = next((g for g in report.security_gaps if g.header == "x-content-type-options"), None)
    assert nosniff_gap is not None
    assert nosniff_gap.severity in ("low", "medium")

    # 2. Static UI images (/dvwa/images/*.png, /static/img/*) must NOT trigger media_serving at all
    media_eps = [ep for s in report.content_surfaces if s.category == "media_serving" for ep in s.endpoints]
    assert not any("/dvwa/images/" in ep or "/static/img/" in ep for ep in media_eps), (
        f"Static UI images falsely mapped into media_serving: {media_eps}"
    )

    # 3. Uncorrelated assets on /dvwa/about.php (/photo.jpg, /download/DVWA_v1.3.pdf) must NOT be HIGH ACTIVE DELIVERY
    active_media = [s for s in report.content_surfaces if s.category == "media_serving" and s.exploitability == "active"]
    assert active_media == [], f"Uncorrelated media falsely marked ACTIVE DELIVERY: {active_media}"
    active_dl = [s for s in report.content_surfaces if s.category == "download_serve" and s.exploitability == "active"]
    assert active_dl == [], f"Uncorrelated download/assets falsely marked ACTIVE DELIVERY: {active_dl}"

    # 4. Sandboxed iframe must NOT trigger content_embed
    assert not any(s.category == "content_embed" for s in report.content_surfaces)

    # 5. Recommendations must not cite /dvwa/images/*.png or fabricate Archive worker on plain PHP upload
    rec_eps = [ep for r in report.recommendations for ep in r.endpoints]
    assert not any("/dvwa/images/" in ep for ep in rec_eps)
    assert not any("archive worker" in r.trigger.lower() for r in report.recommendations)


def test_correlated_upload_storage_media_and_nosniff_header_verification():
    """Verify genuine upload storage (/uploads/*) without nosniff IS active delivery,
    while /uploads/* served WITH X-Content-Type-Options: nosniff is accurately excluded.
    """
    from unittest.mock import MagicMock

    def _run_case(image_headers: dict) -> ScanReport:
        scanner = TargetScanner(
            ScanOptions(
                max_depth=1,
                max_pages=10,
                probe_common_paths=True,
                fuzz_directories=False,
                use_seclists_agent=False,
            )
        )

        class _FakeResp:
            def __init__(self, url, status_code=200, text="", headers=None):
                self.url = url
                self.status_code = status_code
                self._text = text
                self.content = text.encode("utf-8")
                self.headers = headers or {}
                self.history = []
                self.cookies = []
                self.raw = MagicMock()
                self.raw.read = MagicMock(return_value=b"")
                self.raw.headers = None

            @property
            def text(self):
                return self._text

        page_html = """<html><body>
          <form method="POST" action="/upload" enctype="multipart/form-data">
            <input type="file" name="file" accept="image/*" />
          </form>
          <img src="/uploads/avatar_1.png" alt="Avatar" />
        </body></html>"""

        routes = {
            "http://app.test": (200, page_html, {"Content-Type": "text/html"}),
            "http://app.test/uploads/avatar_1.png": (200, "PNGDATA", image_headers),
        }

        def _fake_get(url, **kwargs):
            u = url.rstrip("/")
            if u in routes:
                st, body, hdrs = routes[u]
                return _FakeResp(url, st, body, dict(hdrs))
            return _FakeResp(url, 404, "Not Found", {"Content-Type": "text/html"})

        scanner._session.get = _fake_get
        scanner._session.head = _fake_get
        return scanner.scan("http://app.test")

    # Without nosniff on /uploads/avatar_1.png -> genuine Active Delivery
    vuln_report = _run_case({"Content-Type": "image/png"})
    active_media = [s for s in vuln_report.content_surfaces if s.category == "media_serving" and s.exploitability == "active"]
    assert len(active_media) == 1
    assert "http://app.test/uploads/avatar_1.png" in active_media[0].endpoints

    # With X-Content-Type-Options: nosniff on /uploads/avatar_1.png -> mitigated, no media_serving false positive
    safe_report = _run_case({"Content-Type": "image/png", "X-Content-Type-Options": "nosniff"})
    assert not any(s.category == "media_serving" for s in safe_report.content_surfaces)









