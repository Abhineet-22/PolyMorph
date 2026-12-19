"""
target_scanner.py
=================
General-purpose passive web reconnaissance module for PolyMorph.

Design principles
-----------------
* Technology-agnostic: fingerprinting is evidence-based (headers, cookies,
  HTML markers, JS paths, URL path patterns).  No hardcoded if/else per
  runtime tier.
* Passive: only standard HTTP requests.  No active exploitation or brute-force.
* Crawls same-origin links up to a configurable depth.
* Produces a structured ScanReport (dataclass) + serialisable dict.
* Feeds directly into the PolyMorph strategy-suggestion layer.

Usage (programmatic)
--------------------
    from PolyMorph.probe.target_scanner import TargetScanner, ScanOptions

    opts  = ScanOptions(max_depth=2, timeout=10, max_pages=50)
    scanner = TargetScanner(opts)
    report  = scanner.scan("http://localhost:8081")
    print(report.as_json())

Usage (CLI wrapper — see cli.py `scan` command)
-----------------------------------------------
    python -m PolyMorph scan --url http://target --depth 2 --out report.json
"""

from __future__ import annotations

import json
import logging
import re
import ipaddress
import socket
import time
from collections import defaultdict, deque
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, field, asdict
from pathlib import Path
from typing import Optional
from urllib.parse import parse_qs, urljoin, urlparse
import datetime

logger = logging.getLogger(__name__)

# ── Optional deps (graceful degradation) ──────────────────────────────────────
try:
    import requests
    from requests import Session
    from requests.adapters import HTTPAdapter
    from urllib3.util.retry import Retry
    _REQUESTS_OK = True
except ImportError:
    _REQUESTS_OK = False

try:
    import certifi
    _CERTIFI_BUNDLE: str | bool = certifi.where()
except ImportError:
    _CERTIFI_BUNDLE = True

try:
    from bs4 import BeautifulSoup
    _BS4_OK = True
except ImportError:
    _BS4_OK = False


class _TargetPolicySession(Session if _REQUESTS_OK else object):
    """Session wrapper that rejects requests outside the authorized target."""

    def __init__(self, scanner: "TargetScanner") -> None:
        if _REQUESTS_OK:
            super().__init__()
        self._scanner = scanner

    def request(self, method, url, *args, **kwargs):  # type: ignore[no-untyped-def]
        self._scanner._assert_allowed_url(url)
        response = super().request(method, url, *args, **kwargs)
        final_url = getattr(response, "url", None)
        if final_url:
            self._scanner._assert_allowed_url(final_url)
        return response


# ─────────────────────────────────────────────────────────────────────────────
# Data structures
# ─────────────────────────────────────────────────────────────────────────────

@dataclass
class UploadEndpoint:
    """A discovered file-upload surface."""
    url:          str
    method:       str = "POST"                 # inferred from <form method>
    enctype:      str = "multipart/form-data"  # <form enctype>
    accept:       list[str] = field(default_factory=list)  # <input accept=>
    field_name:   str = "file"                 # name of the file input
    extra_inputs: dict[str, str] = field(default_factory=dict)  # hidden fields
    source_page:  str = ""                     # page where the form was found
    notes:        str = ""


@dataclass
class TechEvidence:
    """
    One observed piece of technology evidence.
    Multiple TechEvidence objects accumulate per technology label.
    """
    tech:     str
    category: str    # webserver | runtime | framework | frontend | cms | api | exposure | upload
    weight:   int
    source:   str    # e.g. "header:server", "path:/phpinfo", "html:wp-content"
    value:    str    # the raw observed value that triggered the match


@dataclass
class SecurityGap:
    """A missing or misconfigured security header."""
    header:   str
    gap:      str
    severity: str = "medium"   # low | medium | high


@dataclass
class ContentSurface:
    """
    A discovered content processing surface beyond traditional upload forms.
    Represents any point where the target ingests, processes, or serves
    external/user-influenced content — each of which may be exploitable
    via polyglot parser differentials even without an explicit upload form.
    """
    category:    str    # media_serving | doc_processing | content_embed |
                        # api_ingestion | cloud_storage | download_serve
    label:       str    # human-readable label (e.g. "Inline Image Serving")
    url:         str    # the URL or resource where the surface was observed
    evidence:    str    # what was observed (tag, header, pattern)
    risk_note:   str    # why this matters for polyglots
    severity:       str = "medium"   # low | medium | high
    cve_ref:        str = ""         # CVE or CWE reference identifier (e.g. "CVE-2025-64512")
    endpoints:      list[str] = field(default_factory=list)  # Concrete mapped target endpoint URLs / paths
    exploitability: str = "active"   # active (source+sink confirmed) | latent (sink only, requires supply-chain)
    delivery_chain: str = ""         # Concrete explanation of delivery path


@dataclass
class PolyglotRecommendation:
    """
    A recommended polyglot strategy derived from the discovered evidence.
    Maps directly to PolyMorph's constructor interface.
    """
    trigger:        str    # what evidence triggered this recommendation
    strategy:       str    # append | inject
    host_formats:   list[str]
    payload_note:   str
    risk:           str
    payload_format: str = "zip"
    endpoints:      list[str] = field(default_factory=list)  # Triggering target endpoints / evidence paths
    exploitability: str = "active"   # active | latent


@dataclass
class DiscoveredEndpoint:
    """An endpoint discovered during crawl, robots.txt, sitemap.xml, or directory fuzzing."""
    url:          str
    status_code:  int = 0
    content_type: str = ""
    source:       str = "crawl"   # crawl | robots.txt | sitemap.xml | dir_fuzz
    notes:        str = ""


@dataclass
class InspectionEndpoint:
    """An interactive, stateful, parameterized, or administrative endpoint requiring further enumeration."""
    url:               str
    category:          str   # authentication | registration | search_query | feedback_contact | state_changing | file_upload | parameterized | admin_surface | api_docs | status_health | general_form
    method:            str = "GET"
    source_page:       str = ""
    inputs:            list[dict[str, str]] = field(default_factory=list)
    query_params:      list[str] = field(default_factory=list)
    has_csrf_token:    Optional[bool] = None
    enumeration_focus: list[str] = field(default_factory=list)
    notes:             str = ""


@dataclass
class DatabaseSignal:
    """Observed or inferred database / persistence indicator."""
    engine:     str
    confidence: str   # observed | inferred
    source:     str
    evidence:   str


@dataclass
class PageInfo:
    """Metadata captured for each crawled page."""
    url:          str
    status_code:  int
    content_type: str
    response_headers: dict[str, str]
    redirect_chain:   list[str] = field(default_factory=list)
    links_found:      list[str] = field(default_factory=list)
    forms_found:      int = 0
    crawl_depth:      int = 0
    error:            str = ""
    set_cookies:      list[str] = field(default_factory=list)
    final_url:        str = ""


@dataclass
class ScanReport:
    """
    Top-level reconnaissance report.
    Produced by TargetScanner.scan() and consumed by the CLI renderer.
    """
    target:              str
    scan_time_utc:       str
    duration_seconds:    float
    pages_crawled:       int
    tech_summary:        dict[str, int]       # tech label -> accumulated weight
    tech_evidence:       list[TechEvidence]
    upload_endpoints:    list[UploadEndpoint]
    content_surfaces:    list[ContentSurface]  # non-upload content processing surfaces
    security_gaps:       list[SecurityGap]
    recommendations:     list[PolyglotRecommendation]
    server_info:         dict[str, str]       # raw key headers from root page
    crawled_pages:       list[PageInfo]
    exposed_paths:       list[str]            # paths with high-exposure weight
    discovered_endpoints: list[DiscoveredEndpoint] = field(default_factory=list)
    discovered_subdomains: list[dict]            = field(default_factory=list)
    host_profiles:         list[dict]            = field(default_factory=list)
    agent_trace:           list[dict]            = field(default_factory=list)
    agent_info:            dict                  = field(default_factory=dict)
    inspection_endpoints:  list[InspectionEndpoint] = field(default_factory=list)
    database_signals:      list[DatabaseSignal]     = field(default_factory=list)
    infrastructure_summary: dict                    = field(default_factory=dict)
    session_cookies:       list[dict]               = field(default_factory=list)
    auth_summary:          dict                     = field(default_factory=dict)
    error:               str = ""

    # ── Serialisation ──────────────────────────────────────────────────────────
    def as_dict(self) -> dict:
        return asdict(self)

    def as_json(self, indent: int = 2) -> str:
        return json.dumps(self.as_dict(), indent=indent, default=str)

    def save(self, path: str | Path) -> None:
        Path(path).write_text(self.as_json(), encoding="utf-8")


# ─────────────────────────────────────────────────────────────────────────────
# Scanner options
# ─────────────────────────────────────────────────────────────────────────────

@dataclass
class ScanOptions:
    max_depth:   int   = 2       # BFS crawl depth
    timeout:     int   = 10      # per-request timeout for crawling (seconds)
    probe_timeout: int = 3       # per-request timeout for discovery probing (shorter)
    probe_workers: int = 20      # parallel threads for discovery-path probing
    max_pages:   int   = 50      # hard cap on pages crawled
    user_agent:  str   = (
        "Mozilla/5.0 (compatible; PolyMorphRecon/1.0; research-scanner)"
    )
    follow_redirects: bool  = True
    probe_common_paths: bool = True  # probe discovery paths / run SecLists fuzzing
    fuzz_directories:   bool = True  # parse robots.txt, sitemap.xml & fuzz endpoints into crawl queue
    use_seclists_agent: bool = True  # use Ollama tool-calling + SecLists-master when available
    ollama_model:       Optional[str] = None
    max_fuzz_entries:   int = 1200   # cap per SecLists wordlist run
    include_latent_recommendations: bool = False  # suppress speculative Git/CDN asset-poisoning recs by default
    respect_robots:     bool = False # future: parse robots.txt exclusions
    verify_tls:         bool | str = True # verify TLS with certifi CA bundle by default
    ca_bundle:          Optional[str] = None # custom CA certificate bundle if specified
    cancel_event:       Optional[object] = None # cooperative threading.Event for scan cancellation
    auth_mode:          str = "auto"            # auto | none | form | json_api | cookie_header
    login_url:          Optional[str] = None    # optional login path or full URL
    username:           Optional[str] = None    # optional credential username/email
    password:           Optional[str] = None    # optional credential password (never logged/echoed)
    auth_cookies:       Optional[str] = None    # optional Cookie header string (e.g. "PHPSESSID=...; security=low")
    auth_headers:       Optional[dict[str, str]] = None  # optional extra headers (e.g. {"Authorization": "Bearer ..."})
    authorized_hosts:   Optional[list[str]] = None  # explicit host allowlist; seed host is allowed by default
    allow_private_networks: bool = True  # local Docker lab mode; disable for untrusted deployments


# ─────────────────────────────────────────────────────────────────────────────
# Well-known discovery paths & directory fuzz wordlist
# Probed concurrently with soft-404 calibration; live HTML pages feed into recon.
# ─────────────────────────────────────────────────────────────────────────────

DISCOVERY_PATHS: list[str] = [
    # Admin / management panels
    "/admin", "/admin/", "/administrator", "/admin.php", "/wp-admin",
    "/wp-login.php", "/wp-content", "/wp-includes",
    "/phpMyAdmin", "/phpmyadmin", "/adminer.php", "/adminer",
    "/django-admin", "/login", "/login.php", "/login.jsp", "/signin", "/dashboard", "/portal", "/panel",
    "/setup.php", "/security.php", "/rest/user/login", "/rest/admin/application-version", "/ftp", "/assets",
    # API surfaces
    "/api", "/api/v1", "/api/v2", "/graphql", "/swagger", "/swagger/index.html",
    "/swagger-ui.html", "/openapi.json", "/api-docs", "/v2/api-docs", "/v3/api-docs", "/docs", "/redoc",
    "/actuator", "/actuator/health", "/health", "/healthz", "/status", "/status_check.jsp",
    "/metrics",
    # Database / debug / info endpoints
    "/db", "/database",
    "/phpinfo.php", "/info.php", "/debug", "/console",
    "/_debug_toolbar", "/server-status", "/.env", "/.git",
    "/__pycache__", "/__debug__",
    # Upload / form / document ingestion / interactive surfaces
    "/upload", "/upload.php", "/uploader", "/uploads", "/uploads/",
    "/files", "/files/", "/extracted", "/media", "/media/upload",
    "/file-upload", "/attachments", "/documents", "/import", "/export",
    "/convert", "/converter", "/pdf", "/preview", "/viewer", "/download",
    "/profile", "/profile.php", "/avatar", "/account", "/settings",
    "/contact", "/contact.php", "/feedback", "/feedback.jsp", "/support", "/ticket",
    "/search", "/search.jsp",
    "/apply", "/application", "/application-form.php", "/careers", "/resume",
    "/register", "/register.php", "/register.jsp", "/signup", "/signup.jsp", "/subscribe.jsp",
    "/api/upload", "/api/files", "/api/import", "/api/convert",
    # Configuration / secrets / sitemaps
    "/.htaccess", "/config.php", "/config.json", "/settings.py",
    "/web.config", "/robots.txt", "/sitemap.xml", "/sitemap_index.xml",
    # Cloud / serverless / backup indicators
    "/.well-known", "/.well-known/security.txt",
    "/backup", "/backups", "/tmp", "/temp",
    "/favicon.ico",
]


# ─────────────────────────────────────────────────────────────────────────────
# Main scanner class
# ─────────────────────────────────────────────────────────────────────────────

class TargetScanner:
    """
    General-purpose passive web reconnaissance scanner.

    Completely technology-agnostic — detection is driven by
    fingerprint_signatures.json (evidence patterns, NOT tier names).
    """

    _SIGNATURES_PATH = Path(__file__).parent / "fingerprint_signatures.json"

    def __init__(self, options: Optional[ScanOptions] = None) -> None:
        if not _REQUESTS_OK:
            raise ImportError(
                "TargetScanner requires 'requests'. "
                "Install it: pip install requests"
            )
        self.opts = options or ScanOptions()
        self._authorized_hosts: set[str] = set()
        self._target_host: str = ""
        self._sigs = self._load_signatures()
        self._session = self._build_session()

    def _is_cancelled(self) -> bool:
        ev = self.opts.cancel_event
        return bool(ev is not None and getattr(ev, "is_set", None) and ev.is_set())

    # ── Public API ────────────────────────────────────────────────────────────

    def scan(self, url: str) -> ScanReport:
        """
        Run a complete reconnaissance scan against *url*.

        Parameters
        ----------
        url : str
            The base URL to scan (scheme required, e.g. "http://localhost:8081").

        Returns
        -------
        ScanReport
            Fully populated report dataclass.
        """
        t0 = time.monotonic()
        url = url.rstrip("/")
        self._configure_target_policy(url)
        origin = self._origin(url)

        evidence_accumulator: list[TechEvidence]       = []
        upload_endpoints:     list[UploadEndpoint]     = []
        inspection_endpoints: list[InspectionEndpoint] = []
        database_signals:     list[DatabaseSignal]     = []
        content_surfaces:     list[ContentSurface]     = []
        crawled_pages:        list[PageInfo]            = []
        exposed_paths:        list[str]                 = []
        server_info:          dict[str, str]            = {}
        # html bodies keyed by url for surface analysis after crawl
        _html_bodies:         dict[str, str]            = {}
        discovered_map:       dict[str, DiscoveredEndpoint] = {}

        visited:   set[str]            = set()
        queue:     deque[tuple[str, int]] = deque([(url, 0)])
        url_sources: dict[str, str]    = {url: "seed"}
        discovered_subdomains: list[dict] = []
        host_profiles:         list[dict] = []
        agent_trace:           list[dict] = []
        agent_info:            dict       = {}
        probed_origins: set[str] = {origin}
        requeued_auth_urls: set[str] = set()
        pending_probe_urls: list[str] = []
        self._auth_attempts = 0
        auth_summary, _auth_cookie_events = self._authenticate_session(url, origin)

        seed_path = urlparse(url).path or "/"
        is_seed_file_or_login = (
            self._is_login_path(seed_path)
            or bool(re.search(r"\.(?:php|html?|jsp|aspx?|do|action)$", seed_path, re.IGNORECASE))
        )
        probe_base = origin if (is_seed_file_or_login or url == origin) else url

        if auth_summary.get("authenticated") and is_seed_file_or_login:
            landing_u = str(auth_summary.get("landing_url") or "").rstrip("/")
            if landing_u and landing_u != url and self._origin(landing_u) == origin:
                queue.appendleft((landing_u, 0))
                url_sources.setdefault(landing_u, "auth_landing")
            if origin != url and origin != landing_u:
                queue.appendleft((origin, 0))
                url_sources.setdefault(origin, "origin_seed")

        def _ingest_probe_results(
            probe_results: list[tuple[list[TechEvidence], list[str], list[DiscoveredEndpoint]]]
        ) -> None:
            for ev, exposed, found_eps in probe_results:
                evidence_accumulator.extend(ev)
                exposed_paths.extend(exposed)
                for dep in found_eps:
                    if dep.url not in discovered_map:
                        discovered_map[dep.url] = dep
                    url_sources.setdefault(dep.url, dep.source)
                    if auth_summary.get("authenticated") and self._is_logout_url(dep.url):
                        continue
                    ct_l = dep.content_type.lower()
                    if dep.status_code in (200, 201) and (
                        "html" in ct_l or "json" in ct_l or ct_l == "" or dep.url.endswith((".php", ".asp", ".aspx", ".jsp", "/"))
                    ):
                        if dep.url not in visited:
                            pending_probe_urls.append(dep.url)

        # ── 0. Pre-crawl seeding: robots.txt, sitemap.xml & SecLists / Ollama fuzzing ─
        if self.opts.fuzz_directories:
            robots_paths, sitemap_urls = self._parse_robots_txt(probe_base, origin)
            for r_url in robots_paths:
                discovered_map.setdefault(
                    r_url, DiscoveredEndpoint(url=r_url, source="robots.txt", notes="Listed in robots.txt")
                )
                url_sources.setdefault(r_url, "robots.txt")
                if r_url not in visited:
                    pending_probe_urls.append(r_url)

            if not sitemap_urls:
                sitemap_urls = [f"{probe_base}/sitemap.xml"]
            for sm_url in sitemap_urls[:5]:
                for sm_entry in self._parse_sitemap_xml(sm_url, origin):
                    discovered_map.setdefault(
                        sm_entry, DiscoveredEndpoint(url=sm_entry, source="sitemap.xml", notes="Listed in sitemap.xml")
                    )
                    url_sources.setdefault(sm_entry, "sitemap.xml")
                    if sm_entry not in visited:
                        pending_probe_urls.append(sm_entry)

        if self.opts.probe_common_paths:
            from .seclists_tools import SecListsWorkspace, grab_banner_and_os
            from .agentic_recon import AgenticReconOrchestrator

            ws = SecListsWorkspace()
            if self.opts.use_seclists_agent and ws.available:
                orch = AgenticReconOrchestrator(
                    preferred_model=self.opts.ollama_model,
                    max_entries_per_list=self.opts.max_fuzz_entries,
                    session=self._session,
                    verify_tls=self._get_verify_target(),
                    timeout=self.opts.probe_timeout,
                    cancel_event=self.opts.cancel_event,
                )
                agent_res = orch.run(probe_base, probe_workers=self.opts.probe_workers)
                discovered_subdomains = agent_res.discovered_subdomains
                host_profiles = agent_res.host_profiles
                agent_trace = agent_res.agent_trace
                agent_info = {
                    "mode": agent_res.mode,
                    "model": agent_res.model,
                    "seclists_available": agent_res.seclists_available,
                    "wordlists_used": agent_res.wordlists_used,
                    "summary": agent_res.summary,
                    "error": agent_res.error,
                }

                # Feed discovered subdomains into recon queue
                for sd in discovered_subdomains:
                    sd_url = sd.get("url", "")
                    if sd_url:
                        discovered_map.setdefault(
                            sd_url,
                            DiscoveredEndpoint(
                                url=sd_url,
                                source=sd.get("source", "subdomain_fuzz"),
                                notes=", ".join(sd.get("ips", [])),
                            ),
                        )
                        url_sources.setdefault(sd_url, sd.get("source", "subdomain_fuzz"))
                        if sd_url not in visited:
                            queue.append((sd_url, 1))

                # Feed fuzzed SecLists hits into deep recon + BFS crawl queue
                for hit in agent_res.fuzzed_hits:
                    h_url = hit.get("url", "")
                    if not h_url:
                        continue
                    h_status = int(hit.get("status_code", 0))
                    h_ct = str(hit.get("content_type", ""))
                    h_src = str(hit.get("source", "dir_fuzz"))
                    h_gated = bool(hit.get("auth_gated"))
                    discovered_map[h_url] = DiscoveredEndpoint(
                        url=h_url,
                        status_code=h_status,
                        content_type=h_ct,
                        source=h_src,
                        notes=f"HTTP {h_status}" + (" (auth-gated)" if h_gated else ""),
                    )
                    url_sources.setdefault(h_url, h_src)
                    if not h_gated:
                        evidence_accumulator.extend(self._match_path_signatures(h_url))
                        if self._is_exposure_path(h_url) and h_status not in (301, 302, 303, 307, 308, 401, 403):
                            exposed_paths.append(f"{h_url} [{h_status}]")
                    if auth_summary.get("authenticated") and self._is_logout_url(h_url):
                        continue
                    if not h_gated and h_status in (200, 201) and (
                        "html" in h_ct.lower() or "json" in h_ct.lower() or h_ct == "" or h_url.endswith((".php", ".asp", ".aspx", ".jsp", "/"))
                    ):
                        if h_url not in visited:
                            pending_probe_urls.append(h_url)

            # Always run lightweight DISCOVERY_PATHS probe as well so API/upload/health
            # routes missing from a truncated SecLists wordlist are still discovered.
            if not self._is_cancelled():
                _ingest_probe_results(self._probe_discovery_paths(probe_base, origin))
            if not host_profiles and not self._is_cancelled():
                host_profiles = [
                    grab_banner_and_os(
                        probe_base, session=self._session, verify_tls=self._get_verify_target(), timeout=self.opts.probe_timeout
                    )
                ]

        # ── BFS crawl (covers seed + robots.txt + sitemap.xml + fuzzed paths/subdomains) ─
        while (queue or pending_probe_urls) and len(crawled_pages) < self.opts.max_pages and not self._is_cancelled():
            if pending_probe_urls and (not queue or queue[0][1] > 0):
                for p_u in pending_probe_urls:
                    if p_u not in visited:
                        queue.append((p_u, 1))
                pending_probe_urls.clear()
            if not queue:
                break
            current_url, depth = queue.popleft()
            if current_url in visited:
                continue
            if current_url.rstrip("/") == origin and origin in visited:
                continue
            if auth_summary.get("authenticated") and self._is_logout_url(current_url):
                continue
            visited.add(current_url)

            page = self._fetch_page(current_url, depth)
            crawled_pages.append(page)

            if page.error:
                continue

            current_origin = self._origin(current_url)
            req_path = urlparse(current_url).path.rstrip("/") or "/"
            fin_path = urlparse(page.final_url or current_url).path.rstrip("/") or "/"
            redirected_to_login = bool(
                page.redirect_chain
                and self._is_login_path(fin_path)
                and not self._is_login_path(req_path)
            )
            effective_status = 302 if redirected_to_login else page.status_code

            if redirected_to_login and (
                self.opts.auth_mode != "none"
                and self.opts.username
                and self.opts.password is not None
                and self._auth_attempts < 2
                and current_url not in requeued_auth_urls
            ):
                gate_summary, gate_events = self._authenticate_session(
                    page.final_url or current_url, current_origin
                )
                _auth_cookie_events.extend(gate_events)
                if gate_summary.get("authenticated"):
                    auth_summary = gate_summary
                    requeued_auth_urls.add(current_url)
                    visited.discard(current_url)
                    queue.appendleft((current_url, depth))
                    continue

            if effective_status not in (404, 410):
                src_label = url_sources.get(current_url, "crawl")
                discovered_map[current_url] = DiscoveredEndpoint(
                    url=current_url,
                    status_code=effective_status,
                    content_type=page.content_type.split(";")[0].strip(),
                    source=src_label,
                    notes=(
                        f"HTTP {effective_status} (auth-gated -> {fin_path})"
                        if redirected_to_login
                        else f"depth={depth}"
                    ),
                )

            # Collect server info from root page and merge interesting headers from live API origins
            if page.status_code not in (404, 410):
                page_srv = self._extract_server_info(page.response_headers)
                if current_url == url and not server_info:
                    server_info = page_srv
                else:
                    for k, v in page_srv.items():
                        server_info.setdefault(k, v)

            # Evidence from HTTP headers (ignore default 404/410 security headers such as Express's 404 nosniff/CSP)
            hdr_evs = self._match_header_signatures(page.response_headers, current_url)
            if page.status_code in (404, 410):
                hdr_evs = [ev for ev in hdr_evs if ev.category != "security_header_present"]
            evidence_accumulator.extend(hdr_evs)

            # Evidence from URL path (only for non-404/410 responses; upload evidence requires 200/201)
            if page.status_code not in (404, 410):
                path_evs = self._match_path_signatures(current_url)
                if effective_status not in (200, 201):
                    path_evs = [ev for ev in path_evs if ev.category != "upload"]
                evidence_accumulator.extend(path_evs)

            # Track high-exposure paths
            if self._is_exposure_path(current_url) and effective_status not in (301, 302, 303, 307, 308, 401, 403, 404, 410):
                exposed_paths.append(f"{current_url} [{effective_status}]")

            # Evidence from response headers for database / persistence markers
            database_signals.extend(
                self._match_database_signatures(
                    " ".join(f"{k}: {v}" for k, v in page.response_headers.items()),
                    f"header:{current_url}",
                )
            )

            # Inspect JSON / status / health / API spec endpoints passively
            ct_lower = page.content_type.lower()
            path_lower = urlparse(current_url).path.lower()
            is_spec_or_status = (
                "json" in ct_lower
                or path_lower.endswith((".json", "/health", "/healthz", "/status", "/status_check.jsp"))
                or any(tok in path_lower for tok in ("/openapi", "/swagger", "/api-docs", "/actuator/health"))
            )
            if page.status_code == 200 and is_spec_or_status and "html" not in ct_lower:
                spec_or_status_body = self._fetch_body(current_url)
                if spec_or_status_body:
                    database_signals.extend(
                        self._match_database_signatures(spec_or_status_body, f"body:{current_url}")
                    )
                    if "json" in ct_lower or path_lower.endswith(".json") or "api-docs" in path_lower:
                        self._ingest_openapi_spec(
                            spec_or_status_body,
                            current_origin,
                            discovered_map,
                            upload_endpoints,
                            evidence_accumulator,
                            inspection_endpoints=inspection_endpoints,
                        )

            # Check redirect chain URLs for exposed query parameters
            for redir_url in page.redirect_chain:
                if "?" in redir_url and self._origin(redir_url) == current_origin:
                    p_ep = self._build_param_inspection_endpoint(redir_url, source_page=current_url)
                    if p_ep:
                        inspection_endpoints.append(p_ep)

            # Parse HTML body
            if _BS4_OK and "html" in page.content_type:
                html_body = self._fetch_body(current_url)
                if html_body:
                    if (
                        not auth_summary.get("authenticated")
                        and self.opts.auth_mode != "none"
                        and self.opts.username
                        and self.opts.password is not None
                        and self._auth_attempts < 2
                        and current_url not in requeued_auth_urls
                        and self._extract_login_form_payload(html_body, page.final_url or current_url, self.opts.username, self.opts.password)
                    ):
                        gate_summary, gate_events = self._authenticate_session(
                            page.final_url or current_url, current_origin
                        )
                        _auth_cookie_events.extend(gate_events)
                        if gate_summary.get("authenticated"):
                            auth_summary = gate_summary
                            requeued_auth_urls.add(current_url)
                            visited.discard(current_url)
                            queue.appendleft((current_url, depth))
                            continue

                    _html_bodies[current_url] = html_body
                    if re.search(r"<title>\s*index of\s+/", html_body[:2048], re.IGNORECASE):
                        inspection_endpoints.append(InspectionEndpoint(
                            url=current_url,
                            category="directory_listing",
                            method="GET",
                            source_page=current_url,
                            enumeration_focus=[
                                "Web server directory indexing enabled — inspect listed files for documentation, backups, or sensitive artifacts",
                            ],
                            notes="Open directory index detected (<title>Index of /...)",
                        ))
                    # HTML evidence & observed DB signals
                    evidence_accumulator.extend(
                        self._match_html_signatures(html_body, current_url)
                    )
                    database_signals.extend(
                        self._match_database_signatures(html_body, f"html:{current_url}")
                    )
                    # Script signal analysis (also resolves JS template-literal API/upload routes)
                    sig_info = self._analyze_script_signals(html_body, current_url)
                    js_upload_routes: list[str] = list(sig_info.get("upload_api_routes", []))

                    # Discover Swagger/OpenAPI JSON specs linked inside Swagger UI HTML
                    for spec_url in self._extract_swagger_spec_urls(html_body, current_url, current_origin):
                        url_sources.setdefault(spec_url, "swagger_ui")
                        if spec_url not in visited:
                            queue.append((spec_url, depth + 1))

                    # Extract ALL HTML forms (auth, registration, search, feedback, state-changing, upload)
                    all_form_eps, found_forms = self._extract_forms_and_uploads(
                        html_body, current_url, current_origin, js_upload_routes=js_upload_routes
                    )
                    page.forms_found = len(all_form_eps)
                    upload_endpoints.extend(found_forms)
                    inspection_endpoints.extend(all_form_eps)

                    # Register JS-driven upload endpoints if not already covered by an HTML form
                    existing_up_urls = {ep.url for ep in upload_endpoints}
                    if not found_forms:
                        for js_up in js_upload_routes:
                            if js_up not in existing_up_urls:
                                upload_endpoints.append(UploadEndpoint(
                                    url=js_up,
                                    method="POST",
                                    enctype="multipart/form-data",
                                    source_page=current_url,
                                    notes="Discovered from client JavaScript FormData/fetch call",
                                ))
                                existing_up_urls.add(js_up)
                                inspection_endpoints.append(InspectionEndpoint(
                                    url=js_up,
                                    category="file_upload",
                                    method="POST",
                                    source_page=current_url,
                                    enumeration_focus=[
                                        "File extension, MIME, and magic-byte validation",
                                        "Served Content-Type / Content-Disposition / nosniff headers",
                                    ],
                                    notes="JS-driven upload API endpoint",
                                ))

                    # Record path evidence & endpoint discovery for cross-origin/JS upload endpoints
                    for up_ep in upload_endpoints:
                        if up_ep.source_page == current_url and up_ep.url != current_url:
                            evidence_accumulator.extend(self._match_path_signatures(up_ep.url))
                            if up_ep.url not in discovered_map:
                                opt_status = 0
                                if self.opts.probe_common_paths:
                                    try:
                                        opt_r = self._session.options(
                                            up_ep.url,
                                            timeout=self.opts.probe_timeout,
                                            verify=self._get_verify_target(),
                                        )
                                        if getattr(opt_r, "status_code", 0) not in (0, 404, 405):
                                            opt_status = int(opt_r.status_code)
                                    except Exception:
                                        opt_status = 0
                                discovered_map[up_ep.url] = DiscoveredEndpoint(
                                    url=up_ep.url,
                                    status_code=opt_status,
                                    content_type="application/json",
                                    source="js_api_ref",
                                    notes=f"{up_ep.method} upload endpoint",
                                )

                    # Enqueue same-origin links + capture parameterized links + same-host API origins
                    new_links, param_eps = self._extract_links_and_params(
                        html_body, current_url, current_origin
                    )
                    inspection_endpoints.extend(param_eps)
                    if depth < self.opts.max_depth:
                        page.links_found = new_links
                        for link in new_links:
                            if auth_summary.get("authenticated") and self._is_logout_url(link):
                                continue
                            url_sources.setdefault(link, "crawl")
                            if link not in visited:
                                queue.append((link, depth + 1))

                        for api_base in self._extract_same_host_api_origins(html_body, current_url):
                            if api_base not in probed_origins:
                                probed_origins.add(api_base)
                                if self.opts.probe_common_paths:
                                    _ingest_probe_results(self._probe_discovery_paths(api_base, api_base))
                            for suffix in ("/files", "/extracted", "/health", "/openapi.json", "/docs"):
                                api_url = f"{api_base}{suffix}"
                                url_sources.setdefault(api_url, "js_api_ref")
                                if api_url not in visited:
                                    queue.append((api_url, depth + 1))

                        for js_route in sig_info.get("explicit_api_routes", []):
                            abs_route = urljoin(current_url, js_route)
                            path_l = urlparse(abs_route).path.lower()
                            if any(skip in path_l for skip in ("/clear", "/delete", "/logout", "/reset")):
                                continue
                            if abs_route not in existing_up_urls:
                                url_sources.setdefault(abs_route, "js_api_ref")
                                if abs_route not in visited:
                                    queue.append((abs_route, depth + 1))

        # ── Security gap analysis ─────────────────────────────────────────────
        # Prefer headers from a live (non-404/410) response so Express/API 404 defaults
        # (like X-Content-Type-Options: nosniff on 404) do not mask missing headers on live routes.
        root_page = next((p for p in crawled_pages if p.url == url), None)
        live_page = next((p for p in crawled_pages if not p.error and p.status_code in (200, 201)), None)
        effective_page = (
            root_page
            if (root_page and not root_page.error and root_page.status_code not in (404, 410))
            else (live_page or root_page)
        )
        effective_headers = effective_page.response_headers if effective_page else {}
        if not server_info and effective_headers:
            server_info = self._extract_server_info(effective_headers)
        security_gaps = self._check_security_gaps(effective_headers)

        # ── Ingress source correlation check ──────────────────────────────────
        has_upload_forms = len(upload_endpoints) > 0
        has_upload_api = any(ev.category == "upload" for ev in evidence_accumulator)
        api_ingestion_pages: set[str] = set()
        upload_api_routes: set[str] = set()
        has_archive_signals = False
        archive_kw_re = re.compile(r"(?:adm-zip|zipfile|extractall|unzip|tarfile)", re.IGNORECASE)
        for p_url, html in _html_bodies.items():
            sig_info = self._analyze_script_signals(html, p_url)
            if sig_info["has_api_ingestion"]:
                api_ingestion_pages.add(p_url)
                for r in sig_info.get("upload_api_routes", []) or sig_info.get("explicit_api_routes", []):
                    upload_api_routes.add(urljoin(p_url, str(r)))
            if archive_kw_re.search(str(sig_info.get("script_lower", ""))):
                has_archive_signals = True
        for dep_url, dep in discovered_map.items():
            if dep.status_code in (200, 201):
                dep_path = urlparse(dep_url).path.lower()
                if any(k in dep_path for k in ("/extracted", "/unzip", "/archive", "/extract")):
                    has_archive_signals = True
                    break
        has_server_ingress = has_upload_forms or bool(api_ingestion_pages) or has_upload_api

        # ── Content processing surface analysis ───────────────────────────────
        crawled_by_url = {p.url: p for p in crawled_pages if not p.error}
        for page_url, html_body in _html_bodies.items():
            page_obj = crawled_by_url.get(page_url)
            page_headers = page_obj.response_headers if page_obj else {}
            raw_surfs = self._detect_content_surfaces(
                html_body, page_url, page_headers, self._origin(page_url), has_ingress=has_server_ingress
            )
            for surf in raw_surfs:
                filtered = self._refine_surface_with_correlation(
                    surface=surf,
                    page_url=page_url,
                    upload_endpoints=upload_endpoints,
                    api_ingestion_pages=api_ingestion_pages,
                    upload_api_routes=upload_api_routes,
                    has_server_ingress=has_server_ingress,
                    crawled_by_url=crawled_by_url,
                )
                if filtered is not None:
                    content_surfaces.append(filtered)

        # Also check response headers of non-HTML endpoints (download, API)
        for page_obj in crawled_pages:
            if "html" not in page_obj.content_type and not page_obj.error:
                raw_hdr_surfs = self._detect_content_surfaces_from_headers(
                    page_obj.url, page_obj.response_headers, has_ingress=has_server_ingress
                )
                for surf in raw_hdr_surfs:
                    filtered = self._refine_surface_with_correlation(
                        surface=surf,
                        page_url=page_obj.url,
                        upload_endpoints=upload_endpoints,
                        api_ingestion_pages=api_ingestion_pages,
                        upload_api_routes=upload_api_routes,
                        has_server_ingress=has_server_ingress,
                        crawled_by_url=crawled_by_url,
                    )
                    if filtered is not None:
                        content_surfaces.append(filtered)

        # Deduplicate surfaces by (category + exploitability + evidence) and merge endpoints
        seen_surfaces: dict[str, ContentSurface] = {}
        for s in content_surfaces:
            key = f"{s.category}:{s.exploitability}:{s.evidence[:60]}"
            if key not in seen_surfaces:
                seen_surfaces[key] = s
            else:
                for ep in s.endpoints:
                    if ep not in seen_surfaces[key].endpoints:
                        seen_surfaces[key].endpoints.append(ep)
        content_surfaces = list(seen_surfaces.values())

        # ── Aggregate tech evidence ───────────────────────────────────────────
        tech_summary = self._aggregate_tech(evidence_accumulator)

        # ── Enrich inspection_endpoints with discovered admin/API/status routes ─
        inspection_endpoints = self._augment_and_dedup_inspection_endpoints(
            inspection_endpoints, discovered_map
        )

        # ── Session & cookie security posture ─────────────────────────────────
        session_cookies = self._analyze_session_cookies(
            crawled_pages,
            inspection_endpoints,
            extra_cookie_events=_auth_cookie_events,
            auth_summary=auth_summary,
            session_cookies_jar=getattr(self._session, "cookies", None),
        )

        # ── Database & backend infrastructure assessment ──────────────────────
        database_signals, infrastructure_summary = self._build_infrastructure_assessment(
            database_signals=database_signals,
            tech_summary=tech_summary,
            server_info=server_info,
            inspection_endpoints=inspection_endpoints,
            discovered_endpoints=list(discovered_map.values()),
        )

        # ── Generate polyglot recommendations ────────────────────────────────
        recommendations = self._generate_recommendations(
            tech_summary,
            security_gaps,
            upload_endpoints,
            content_surfaces,
            target_url=url,
            tech_evidence=evidence_accumulator,
            has_ingress=has_server_ingress,
            include_latent=self.opts.include_latent_recommendations,
            has_archive_signals=has_archive_signals,
        )

        duration = time.monotonic() - t0

        return ScanReport(
            target=url,
            scan_time_utc=datetime.datetime.now(datetime.timezone.utc).isoformat().replace("+00:00", "Z"),
            duration_seconds=round(duration, 2),
            pages_crawled=len(crawled_pages),
            tech_summary=dict(sorted(tech_summary.items(), key=lambda x: x[1], reverse=True)),
            tech_evidence=evidence_accumulator,
            upload_endpoints=upload_endpoints,
            content_surfaces=content_surfaces,
            security_gaps=security_gaps,
            recommendations=recommendations,
            server_info=server_info,
            crawled_pages=crawled_pages,
            exposed_paths=list(dict.fromkeys(exposed_paths)),  # dedup, preserve order
            discovered_endpoints=list(discovered_map.values()),
            discovered_subdomains=discovered_subdomains,
            host_profiles=host_profiles,
            agent_trace=agent_trace,
            agent_info=agent_info,
            inspection_endpoints=inspection_endpoints,
            database_signals=database_signals,
            infrastructure_summary=infrastructure_summary,
            session_cookies=session_cookies,
            auth_summary=auth_summary,
            error="Scan cancelled by user." if self._is_cancelled() else "",
        )

    # ── Internal: HTTP layer ───────────────────────────────────────────────────

    def _get_verify_target(self) -> str | bool:
        """
        Return the TLS certificate bundle to use for requests.
        Uses certifi's trusted Mozilla root CA store by default when verify_tls=True.
        Avoids InsecureRequestWarning and enforces transport compliance.
        """
        if self.opts.ca_bundle:
            return self.opts.ca_bundle
        if self.opts.verify_tls is True:
            return _CERTIFI_BUNDLE
        return self.opts.verify_tls

    @staticmethod
    def _parse_cookie_string(cookie_str: str) -> dict[str, str]:
        """Parse a 'k1=v1; k2=v2' Cookie header string into a clean name->value map."""
        out: dict[str, str] = {}
        attr_skip = {"path", "domain", "expires", "max-age", "samesite", "httponly", "secure"}
        for part in (cookie_str or "").split(";"):
            part = part.strip()
            if not part or "=" not in part:
                continue
            name, val = part.split("=", 1)
            name = name.strip()
            if not name or name.lower() in attr_skip:
                continue
            out[name] = val.strip()
        return out

    @staticmethod
    def _is_login_path(path: str) -> bool:
        """Return True if URL path looks like a login/signin endpoint."""
        p = (path or "/").lower().rstrip("/") or "/"
        login_exact = (
            "/login", "/login.php", "/login.jsp", "/signin", "/sign-in",
            "/auth", "/auth/login", "/rest/user/login", "/api/auth/login",
            "/api/login", "/wp-login.php",
        )
        return p in login_exact or p.endswith(login_exact)

    @staticmethod
    def _is_logout_url(url_str: str) -> bool:
        """Return True if URL path points to a logout/signoff route that would end an auth session."""
        p = urlparse(url_str).path.lower()
        return bool(re.search(r"/(?:logout|log[-_]?out|sign[-_]?off|sign[-_]?out)(?:\.[a-z0-9]+)?(?:$|[/?#])", p))

    def _cookie_snapshot(self) -> dict[str, str]:
        """Snapshot current session cookie name->value pairs safely."""
        snap: dict[str, str] = {}
        try:
            for c in getattr(self._session, "cookies", []) or []:
                name = getattr(c, "name", None)
                if name:
                    snap[str(name)] = str(getattr(c, "value", "") or "")
        except Exception:
            pass
        return snap

    def _apply_cookie_overrides(self, cookies: dict[str, str], hostname: str, skip_keys: Optional[set[str]] = None) -> None:
        """Set explicit cookie overrides onto self._session.cookies."""
        if not cookies:
            return
        jar = getattr(self._session, "cookies", None)
        if jar is None or not hasattr(jar, "set"):
            return
        for k, v in cookies.items():
            if skip_keys and k.lower() in skip_keys:
                continue
            try:
                if hostname:
                    jar.set(k, v, domain=hostname, path="/")
                else:
                    jar.set(k, v, path="/")
            except Exception:
                try:
                    jar.set(k, v)
                except Exception:
                    pass

    def _extract_cookies_from_response_chain(self, resp: object) -> list[str]:
        """Collect all Set-Cookie header lines across redirect history and final response."""
        collected: list[str] = []
        seen: set[str] = set()
        chain = list(getattr(resp, "history", None) or []) + [resp]
        for item in chain:
            hdrs = getattr(item, "headers", None) or {}
            hdrs_lc = {str(k).lower(): str(v) for k, v in hdrs.items()}
            for sc in self._extract_raw_set_cookies(item, hdrs_lc):
                if sc not in seen:
                    seen.add(sc)
                    collected.append(sc)
        return collected

    @staticmethod
    def _extract_login_form_payload(
        html: str, page_url: str, username: str, password: str
    ) -> Optional[tuple[str, dict[str, str]]]:
        """Locate a password-bearing HTML form and construct a submission payload preserving CSRF hidden tokens."""
        if not _BS4_OK or not html:
            return None
        try:
            soup = BeautifulSoup(html, "html.parser")
            for form in soup.find_all("form"):
                pw_inputs = [
                    inp for inp in form.find_all("input")
                    if (inp.get("type") or "").strip().lower() == "password"
                ]
                if not pw_inputs:
                    continue
                action = (form.get("action") or "").strip()
                post_url = urljoin(page_url, action) if action else page_url
                payload: dict[str, str] = {}
                user_assigned = False
                text_candidates: list[str] = []
                submit_added = False
                for inp in form.find_all("input"):
                    name = (inp.get("name") or "").strip()
                    if not name:
                        continue
                    itype = (inp.get("type") or "text").strip().lower()
                    if itype in ("reset", "button", "image", "file"):
                        continue
                    if itype == "password":
                        payload[name] = password
                    elif itype == "submit":
                        if not submit_added:
                            payload[name] = inp.get("value") or "Login"
                            submit_added = True
                    elif itype in ("checkbox", "radio"):
                        if inp.has_attr("checked"):
                            payload[name] = inp.get("value") or "on"
                    elif itype in ("text", "email", "tel"):
                        low_n = name.lower()
                        if not user_assigned and any(tok in low_n for tok in ("user", "email", "mail", "login", "uid", "account", "uname", "name")):
                            payload[name] = username
                            user_assigned = True
                        else:
                            text_candidates.append(name)
                            if inp.get("value") is not None:
                                payload[name] = str(inp.get("value"))
                    else:
                        # Hidden / CSRF / static fields
                        payload[name] = str(inp.get("value") or "")
                if not user_assigned and text_candidates:
                    payload[text_candidates[0]] = username
                    user_assigned = True
                if not submit_added:
                    for btn in form.find_all("button"):
                        bname = (btn.get("name") or "").strip()
                        btype = (btn.get("type") or "submit").strip().lower()
                        if bname and btype == "submit":
                            payload[bname] = btn.get("value") or "Login"
                            break
                if any((inp.get("name") or "").strip() in payload for inp in pw_inputs):
                    return (post_url, payload)
        except Exception:
            pass
        return None

    @staticmethod
    def _extract_token_from_json(data: object) -> str:
        """Extract a JWT/Bearer token from common JSON login response shapes."""
        if not isinstance(data, dict):
            return ""
        token_keys = ("token", "access_token", "jwt", "id_token", "auth_token")
        for k in token_keys:
            val = data.get(k)
            if isinstance(val, str) and len(val) >= 12:
                return val
        for sub_key in ("authentication", "data", "result", "user"):
            sub = data.get(sub_key)
            if isinstance(sub, dict):
                for k in token_keys:
                    val = sub.get(k)
                    if isinstance(val, str) and len(val) >= 12:
                        return val
        return ""

    def _authenticate_session(
        self, target_url: str, origin: str
    ) -> tuple[dict, list[tuple[str, list[str], bool]]]:
        """
        Establish an authenticated HTTP session before discovery/crawling when credentials,
        cookies, or auth headers are provided. Never returns raw secrets in summary output.
        """
        mode_req = (self.opts.auth_mode or "auto").strip().lower()
        has_creds = bool(self.opts.username and self.opts.password is not None)
        has_cookies = bool((self.opts.auth_cookies or "").strip())
        has_headers = bool(self.opts.auth_headers)

        summary: dict = {
            "attempted": False,
            "authenticated": False,
            "mode": "none",
            "login_url": "",
            "session_rotated": None,
            "identity": "",
            "cookie_header_applied": False,
            "headers_applied": [],
            "notes": [],
        }
        cookie_events: list[tuple[str, list[str], bool]] = []

        if mode_req == "none" or (not has_creds and not has_cookies and not has_headers):
            return summary, cookie_events

        self._auth_attempts = getattr(self, "_auth_attempts", 0) + 1
        summary["attempted"] = True
        parsed_origin = urlparse(origin)
        target_netloc = parsed_origin.netloc.lower()
        hostname = parsed_origin.hostname or ""
        session_tokens = ("jsessionid", "phpsessid", "asp.net_sessionid", "session", "sid", "auth", "token")

        if has_headers and isinstance(self.opts.auth_headers, dict):
            applied_names: list[str] = []
            for hk, hv in self.opts.auth_headers.items():
                hk_s = str(hk).strip()
                if hk_s and hv is not None:
                    self._session.headers[hk_s] = str(hv)
                    applied_names.append(hk_s)
            if applied_names:
                summary["headers_applied"] = applied_names
                summary["notes"].append(f"Applied auth header(s): {', '.join(applied_names)}")

        parsed_cookies = self._parse_cookie_string(self.opts.auth_cookies or "")
        if parsed_cookies:
            self._apply_cookie_overrides(parsed_cookies, hostname)
            summary["cookie_header_applied"] = True
            summary["notes"].append(f"Applied cookie override(s): {', '.join(parsed_cookies.keys())}")

        if mode_req == "cookie_header" or not has_creds:
            if parsed_cookies or summary["headers_applied"]:
                summary["mode"] = "cookie_header" if parsed_cookies else "headers"
                summary["authenticated"] = True
            return summary, cookie_events

        summary["identity"] = str(self.opts.username or "")
        candidate_login = urljoin(origin + "/", self.opts.login_url) if self.opts.login_url else target_url
        if urlparse(candidate_login).netloc.lower() != target_netloc:
            summary["notes"].append("Skipped authentication: login_url is outside target origin")
            return summary, cookie_events

        pre_cookies = self._cookie_snapshot()
        r0 = None
        r0_text = ""
        r0_url = candidate_login
        r0_ct = ""
        try:
            r0 = self._session.get(
                candidate_login,
                timeout=self.opts.timeout,
                allow_redirects=True,
                verify=self._get_verify_target(),
            )
            r0_url = str(getattr(r0, "url", "") or candidate_login)
            r0_ct = str((getattr(r0, "headers", None) or {}).get("Content-Type", "") or getattr(r0, "headers", {}).get("content-type", "")).lower()
            r0_text = str(getattr(r0, "text", "") or "")
            sc_pre = self._extract_cookies_from_response_chain(r0)
            if sc_pre:
                cookie_events.append((r0_url, sc_pre, True))
            pre_cookies = self._cookie_snapshot()
            if parsed_cookies:
                self._apply_cookie_overrides(parsed_cookies, hostname)
        except Exception as exc:
            summary["notes"].append(f"Pre-auth probe failed: {exc}")

        # Try HTML form discovery/submission first unless mode explicitly requests json_api
        form_spec = None
        if mode_req in ("auto", "form") and r0_text and "json" not in r0_ct:
            form_spec = self._extract_login_form_payload(r0_text, r0_url, self.opts.username or "", self.opts.password or "")

        if mode_req in ("auto", "form") and not form_spec and not self.opts.login_url:
            probe_candidates: list[str] = []
            if _BS4_OK and r0_text:
                try:
                    soup = BeautifulSoup(r0_text, "html.parser")
                    for tag in soup.find_all("a", href=True):
                        href_full = urljoin(r0_url, tag["href"].strip()).split("#")[0]
                        if urlparse(href_full).netloc.lower() == target_netloc and self._is_login_path(urlparse(href_full).path):
                            if href_full not in probe_candidates:
                                probe_candidates.append(href_full)
                except Exception:
                    pass
            for fallback_p in ("/login", "/login.php", "/signin", "/auth/login"):
                u = origin + fallback_p
                if u not in probe_candidates:
                    probe_candidates.append(u)
            for cand_u in probe_candidates[:4]:
                try:
                    rc = self._session.get(
                        cand_u,
                        timeout=self.opts.probe_timeout,
                        allow_redirects=True,
                        verify=self._get_verify_target(),
                    )
                    rc_url = str(getattr(rc, "url", "") or cand_u)
                    rc_text = str(getattr(rc, "text", "") or "")
                    sc_cand = self._extract_cookies_from_response_chain(rc)
                    if sc_cand:
                        cookie_events.append((rc_url, sc_cand, True))
                    pre_cookies = self._cookie_snapshot()
                    if parsed_cookies:
                        self._apply_cookie_overrides(parsed_cookies, hostname)
                    spec = self._extract_login_form_payload(rc_text, rc_url, self.opts.username or "", self.opts.password or "")
                    if spec:
                        form_spec = spec
                        break
                except Exception:
                    continue

        if mode_req in ("auto", "form") and form_spec:
            post_url, payload = form_spec
            if urlparse(post_url).netloc.lower() == target_netloc:
                try:
                    post_r = self._session.post(
                        post_url,
                        data=payload,
                        timeout=self.opts.timeout,
                        allow_redirects=True,
                        verify=self._get_verify_target(),
                    )
                    sc_post = self._extract_cookies_from_response_chain(post_r)
                    if sc_post:
                        cookie_events.append((post_url, sc_post, False))
                    post_cookies = self._cookie_snapshot()

                    overlapping_sess = [
                        k for k in pre_cookies
                        if k in post_cookies and any(tok in k.lower() for tok in session_tokens)
                    ]
                    if overlapping_sess:
                        summary["session_rotated"] = any(pre_cookies[k] != post_cookies[k] for k in overlapping_sess)

                    if parsed_cookies:
                        rotated_names = {k.lower() for k in overlapping_sess if summary.get("session_rotated")}
                        self._apply_cookie_overrides(parsed_cookies, hostname, skip_keys=rotated_names)

                    post_final_url = str(getattr(post_r, "url", "") or post_url)
                    post_final_path = urlparse(post_final_url).path.rstrip("/") or "/"
                    post_text = str(getattr(post_r, "text", "") or "")
                    post_low = post_text.lower()
                    has_fail = any(m in post_low for m in ("login failed", "invalid credentials", "incorrect password", "authentication failed"))
                    still_login_form = bool(self._extract_login_form_payload(post_text, post_final_url, self.opts.username or "", self.opts.password or ""))
                    if int(getattr(post_r, "status_code", 0) or 0) < 400 and not has_fail and (not self._is_login_path(post_final_path) or not still_login_form):
                        summary["authenticated"] = True
                        summary["mode"] = "form"
                        summary["login_url"] = post_url
                        summary["landing_url"] = post_final_url
                        summary["notes"].append(f"Form authentication succeeded via {urlparse(post_url).path or '/'}")
                        return summary, cookie_events
                    summary["login_url"] = post_url
                    summary["mode"] = "form"
                    summary["notes"].append(f"Form login at {urlparse(post_url).path or '/'} did not confirm authenticated state")
                except Exception as exc:
                    summary["notes"].append(f"Form login request failed: {exc}")

        # Try JSON API login (explicit json_api mode, API/REST login_url, or fallback in auto mode)
        if mode_req == "json_api" or (
            mode_req == "auto"
            and not summary["authenticated"]
            and (
                not form_spec
                or any(k in candidate_login.lower() for k in ("/rest/", "/api/", "/auth/"))
            )
        ):
            api_candidates = (
                [candidate_login]
                if self.opts.login_url
                else [origin + p for p in ("/rest/user/login", "/api/auth/login", "/api/login", "/auth/login")]
            )
            for api_u in api_candidates[:4]:
                if urlparse(api_u).netloc.lower() != target_netloc:
                    continue
                use_email_first = ("@" in (self.opts.username or "")) or ("/rest/user/login" in api_u.lower())
                first_body = {"email": self.opts.username, "password": self.opts.password} if use_email_first else {"username": self.opts.username, "password": self.opts.password}
                alt_body = {"username": self.opts.username, "password": self.opts.password} if use_email_first else {"email": self.opts.username, "password": self.opts.password}
                for req_body in (first_body, alt_body):
                    try:
                        api_r = self._session.post(
                            api_u,
                            json=req_body,
                            timeout=self.opts.probe_timeout,
                            allow_redirects=True,
                            verify=self._get_verify_target(),
                        )
                    except Exception:
                        break
                    sc_api = self._extract_cookies_from_response_chain(api_r)
                    if sc_api:
                        cookie_events.append((api_u, sc_api, False))
                    st = int(getattr(api_r, "status_code", 0) or 0)
                    if st in (200, 201):
                        token = ""
                        try:
                            token = self._extract_token_from_json(api_r.json())
                        except Exception:
                            token = ""
                        if token:
                            self._session.headers["Authorization"] = f"Bearer {token}"
                            summary["authenticated"] = True
                            summary["mode"] = "json_api"
                            summary["login_url"] = api_u
                            summary["notes"].append(f"JSON API auth succeeded via {urlparse(api_u).path} (Bearer token attached)")
                            return summary, cookie_events
                        post_cookies = self._cookie_snapshot()
                        if post_cookies != pre_cookies:
                            summary["authenticated"] = True
                            summary["mode"] = "json_api"
                            summary["login_url"] = api_u
                            summary["notes"].append(f"JSON API auth set session cookie via {urlparse(api_u).path}")
                            return summary, cookie_events
                        break
                    if st not in (400, 422):
                        break

        return summary, cookie_events

    def _build_session(self) -> "Session":
        s = _TargetPolicySession(self)
        retry = Retry(total=2, backoff_factor=0.3, status_forcelist=[500, 502, 503])
        adapter = HTTPAdapter(max_retries=retry)
        s.mount("http://",  adapter)
        s.mount("https://", adapter)
        s.headers.update({"User-Agent": self.opts.user_agent})
        s.verify = self._get_verify_target()
        return s

    def _configure_target_policy(self, url: str) -> None:
        """Validate the seed and establish the scan's explicit host boundary."""
        parsed = urlparse(url)
        if parsed.scheme not in {"http", "https"} or not parsed.hostname:
            logger.warning("Rejected recon target with invalid URL: %s", url)
            raise ValueError("Scan target must be an absolute HTTP or HTTPS URL.")
        if parsed.username or parsed.password:
            logger.warning("Rejected recon target containing embedded credentials: %s", url)
            raise ValueError("Credentials must not be embedded in a scan URL.")
        host = parsed.hostname.lower().rstrip(".")
        configured = {
            value.lower().rstrip(".")
            for value in (self.opts.authorized_hosts or [])
            if value and value.strip()
        }
        self._authorized_hosts = configured or {host}
        if host not in self._authorized_hosts:
            logger.warning("Rejected recon target outside authorized host policy: %s", host)
            raise ValueError(f"Target host '{host}' is not in the authorized host allowlist.")
        self._target_host = host
        logger.info(
            "Authorized recon target host=%s hosts=%s private_networks=%s",
            host,
            sorted(self._authorized_hosts),
            self.opts.allow_private_networks,
        )
        if not self.opts.allow_private_networks:
            try:
                addresses = socket.getaddrinfo(
                    host,
                    parsed.port or (443 if parsed.scheme == "https" else 80),
                    type=socket.SOCK_STREAM,
                )
            except socket.gaierror as exc:
                logger.warning("Recon target DNS resolution failed for %s: %s", host, exc)
                raise ValueError(f"Target DNS resolution failed for '{host}': {exc}") from exc
            for address in addresses:
                ip = ipaddress.ip_address(address[4][0])
                if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved:
                    logger.warning("Rejected recon target resolving to restricted address: %s", ip)
                    raise ValueError(f"Target resolves to restricted address {ip}.")

    def _assert_allowed_url(self, url: str) -> None:
        """Reject cross-host or non-HTTP requests before they leave the scanner."""
        parsed = urlparse(str(url))
        host = (parsed.hostname or "").lower().rstrip(".")
        if parsed.scheme not in {"http", "https"} or not host:
            logger.warning("Blocked scanner request with invalid URL: %s", url)
            raise ValueError("Scanner only permits absolute HTTP or HTTPS URLs.")
        if self._authorized_hosts and host not in self._authorized_hosts:
            logger.warning("Blocked scanner cross-host request host=%s allowed=%s", host, sorted(self._authorized_hosts))
            raise ValueError(f"Cross-host request blocked by target policy: {host}")

    def _fetch_page(self, url: str, depth: int = 0) -> PageInfo:
        """Fetch page metadata via GET (no body stored here — _fetch_body for that)."""
        try:
            r = self._session.get(
                url,
                timeout=(5, self.opts.timeout),  # (connect_timeout, read_timeout)
                allow_redirects=self.opts.follow_redirects,
                verify=self._get_verify_target(),
                stream=True,
            )
            headers_lc = {k.lower(): v for k, v in r.headers.items()}
            set_cookies = self._extract_cookies_from_response_chain(r)
            redirect_chain = [resp.url for resp in r.history]
            ct = headers_lc.get("content-type", "")
            r.raw.read(1)
            return PageInfo(
                url=url,
                status_code=r.status_code,
                content_type=ct,
                response_headers=headers_lc,
                redirect_chain=redirect_chain,
                crawl_depth=depth,
                set_cookies=set_cookies,
                final_url=str(getattr(r, "url", "") or url),
            )
        except Exception as exc:
            return PageInfo(
                url=url,
                status_code=0,
                content_type="",
                response_headers={},
                crawl_depth=depth,
                error=str(exc),
            )

    def _fetch_body(self, url: str) -> str:
        """Fetch and return full HTML body text (UTF-8, capped at 512 KB)."""
        try:
            r = self._session.get(
                url,
                timeout=self.opts.timeout,
                allow_redirects=self.opts.follow_redirects,
                verify=self._get_verify_target(),
            )
            raw = r.content[:524288]   # 512 KB cap
            return raw.decode("utf-8", errors="replace")
        except Exception:
            return ""

    def _calibrate_soft_404(self, base: str) -> tuple[Optional[int], Optional[int], str]:
        """
        Probe a guaranteed non-existent path once to fingerprint wildcard / catch-all
        responses (e.g. SPAs returning 200 index.html or global redirects to /).
        Returns (status_code, content_length, final_url_path).
        """
        sentinel = f"{base}/__polymorph_nonexistent_probe_9f8a7b__"
        try:
            r = self._session.get(
                sentinel,
                timeout=self.opts.probe_timeout,
                allow_redirects=True,
                verify=self._get_verify_target(),
                stream=True,
            )
            cl_hdr = r.headers.get("content-length")
            cl = int(cl_hdr) if (cl_hdr and cl_hdr.isdigit()) else len(r.content[:131072])
            final_path = urlparse(r.url).path.rstrip("/") or "/"
            return (r.status_code, cl, final_path)
        except Exception:
            return (None, None, "")

    def _parse_robots_txt(self, base: str, origin: str) -> tuple[list[str], list[str]]:
        """
        Fetch and parse /robots.txt for Allow/Disallow endpoints and Sitemap directives.
        Returns (endpoint_urls, sitemap_urls).
        """
        endpoints: list[str] = []
        sitemaps: list[str] = []
        try:
            r = self._session.get(
                f"{base}/robots.txt",
                timeout=self.opts.probe_timeout,
                allow_redirects=self.opts.follow_redirects,
                verify=self._get_verify_target(),
            )
            if r.status_code != 200 or "html" in r.headers.get("content-type", "").lower():
                return (endpoints, sitemaps)
            for raw_line in r.text[:131072].splitlines():
                line = raw_line.split("#", 1)[0].strip()
                if not line or ":" not in line:
                    continue
                directive, value = line.split(":", 1)
                directive = directive.strip().lower()
                value = value.strip()
                if not value:
                    continue
                if directive == "sitemap":
                    abs_sm = urljoin(base + "/", value)
                    if self._origin(abs_sm) == origin and abs_sm not in sitemaps:
                        sitemaps.append(abs_sm)
                elif directive in ("allow", "disallow"):
                    clean = value.rstrip("*$")
                    if not clean or clean == "/" or "*" in clean:
                        continue
                    abs_ep = urljoin(base + "/", clean).split("#")[0]
                    if self._origin(abs_ep) == origin and abs_ep not in endpoints:
                        endpoints.append(abs_ep)
        except Exception:
            pass
        return (endpoints[:60], sitemaps[:10])

    def _parse_sitemap_xml(
        self, sitemap_url: str, origin: str, max_urls: int = 80, _depth: int = 0
    ) -> list[str]:
        """
        Fetch and parse XML sitemap (<loc> entries) safely via regex (XXE-immune).
        Supports one level of <sitemapindex> recursion.
        """
        if _depth > 1:
            return []
        urls: list[str] = []
        try:
            r = self._session.get(
                sitemap_url,
                timeout=self.opts.probe_timeout,
                allow_redirects=self.opts.follow_redirects,
                verify=self._get_verify_target(),
            )
            ct = r.headers.get("content-type", "").lower()
            if r.status_code != 200 or ("xml" not in ct and "<urlset" not in r.text[:512].lower() and "<sitemapindex" not in r.text[:512].lower()):
                return []
            body = r.text[:524288]
            is_index = "<sitemapindex" in body[:1024].lower()
            locs = re.findall(r"<loc>\s*([^<\s]+)\s*</loc>", body, re.IGNORECASE)
            for loc in locs:
                abs_loc = urljoin(sitemap_url, loc.strip()).split("#")[0]
                if self._origin(abs_loc) != origin:
                    continue
                if is_index and abs_loc.lower().endswith(".xml") and _depth == 0:
                    for sub_u in self._parse_sitemap_xml(abs_loc, origin, max_urls=max_urls, _depth=1):
                        if sub_u not in urls:
                            urls.append(sub_u)
                else:
                    if abs_loc not in urls:
                        urls.append(abs_loc)
                if len(urls) >= max_urls:
                    break
        except Exception:
            pass
        return urls[:max_urls]

    @staticmethod
    @staticmethod
    def _extract_script_code(html: str, lowercase: bool = True) -> str:
        """Return concatenated inline <script> bodies from HTML."""
        if not _BS4_OK:
            code = "\n".join(re.findall(r"<script\b[^>]*>(.*?)</script>", html, re.IGNORECASE | re.DOTALL))
        else:
            soup = BeautifulSoup(html, "html.parser")
            code = "\n".join(s.get_text(" ", strip=False) for s in soup.find_all("script"))
        return code.lower() if lowercase else code

    @staticmethod
    def _resolve_script_urls(script_raw: str, page_url: str = "") -> tuple[list[str], list[str]]:
        """
        Resolve same-host API/upload URLs from inline JS (including template-literal
        base variables like `const API = 'http://localhost:3001'; fetch(`${API}/upload`, ...)`).
        Returns (explicit_api_routes, upload_api_routes).
        """
        parsed_page = urlparse(page_url) if page_url else None
        page_host = (parsed_page.hostname or "").lower() if parsed_page else ""

        def _is_same_host_or_relative(cand: str) -> bool:
            if not cand or cand.startswith(("//", "data:", "javascript:")):
                return False
            if cand.startswith("/"):
                return True
            pc = urlparse(cand)
            if pc.scheme not in ("http", "https") or not pc.hostname:
                return False
            return (not page_host) or (pc.hostname.lower() == page_host)

        # 1. Extract simple base-URL/path variable assignments: const API = 'http://host:3001'
        var_map: dict[str, str] = {}
        for m in re.finditer(
            r"\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*['\"`]((?:https?://[^'\"`\s]+)|(?:/[^'\"`\s]*))['\"`]",
            script_raw,
        ):
            val = m.group(2).rstrip("/")
            if _is_same_host_or_relative(val or "/"):
                var_map[m.group(1)] = val

        # 2. Expand `${VAR}/path` and `VAR + '/path'` references
        resolved = script_raw
        if var_map:
            def _sub_tpl(m: re.Match) -> str:
                return var_map.get(m.group(1), m.group(0))

            resolved = re.sub(r"\$\{([A-Za-z_$][\w$]*)\}", _sub_tpl, resolved)
            for vname, vval in var_map.items():
                resolved = re.sub(
                    rf"\b{re.escape(vname)}\s*\+\s*['\"](/[^'\"`\s]*)['\"]",
                    lambda mm, base=vval: f"'{base}{mm.group(1)}'",
                    resolved,
                )

        # 3. Inspect fetch(...) / axios / XHR calls for POST/FormData upload targets
        upload_routes: list[str] = []
        explicit_routes: list[str] = []

        def _record_route(raw_u: str, is_upload: bool = False) -> None:
            if "${" in raw_u or not _is_same_host_or_relative(raw_u):
                return
            norm = urljoin(page_url, raw_u) if (page_url and raw_u.startswith("http")) else raw_u
            if norm not in explicit_routes:
                explicit_routes.append(norm)
            if is_upload and norm not in upload_routes:
                upload_routes.append(norm)

        # Match fetch(url, { ... })
        for m in re.finditer(
            r"\bfetch\s*\(\s*['\"`]((?:https?://[A-Za-z0-9._-]+(?::\d+)?)?/[^'\"`\s${}]*)['\"`]\s*(?:,\s*(\{[^;]{0,260}\}))?",
            resolved,
            re.IGNORECASE | re.DOTALL,
        ):
            u_str = m.group(1)
            opts_str = (m.group(2) or "").lower()
            is_post_upload = (
                ("post" in opts_str or "put" in opts_str)
                and any(k in opts_str for k in ("formdata", "file", "blob", "upload", "multipart"))
            ) or bool(re.search(r"/(?:upload|import|ingest|convert)(?:$|[/?#])", u_str, re.IGNORECASE))
            _record_route(u_str, is_upload=is_post_upload)

        # Match axios.post(url, ...) / axios.put(url, ...)
        for m in re.finditer(
            r"\baxios\.(?:post|put|patch)\s*\(\s*['\"`]((?:https?://[A-Za-z0-9._-]+(?::\d+)?)?/[^'\"`\s${}]*)['\"`]",
            resolved,
            re.IGNORECASE,
        ):
            u_str = m.group(1)
            _record_route(u_str, is_upload=bool(re.search(r"/(?:upload|import|ingest|convert|files)(?:$|[/?#])", u_str, re.IGNORECASE)))

        # Match explicit quoted API/upload paths
        for m in re.finditer(
            r"['\"`]((?:https?://[A-Za-z0-9._-]+(?::\d+)?)?/(?:api/)?(?:upload|import|ingest|parse|convert|files|extracted|health)[^'\"`\s${}]*)['\"`]",
            resolved,
            re.IGNORECASE,
        ):
            u_str = m.group(1)
            is_up = bool(re.search(r"/(?:api/)?(?:upload|import|ingest|convert)(?:$|[/?#])", u_str, re.IGNORECASE))
            _record_route(u_str, is_upload=is_up)

        return explicit_routes, upload_routes

    @classmethod
    def _analyze_script_signals(cls, html: str, page_url: str = "") -> dict[str, object]:
        """
        Inspect extracted <script> blocks (not raw HTML form attributes or data URIs)
        for genuine JS binary API ingestion and client-side DOM parameter reflection.
        """
        script_raw = cls._extract_script_code(html, lowercase=False)
        script_lower = script_raw.lower()
        html_lower = html.lower()

        explicit_api_routes, upload_api_routes = cls._resolve_script_urls(script_raw, page_url)
        # Fallback: also scan raw HTML for /api/(upload|...) string literals outside <script>
        for raw_m in re.findall(
            r"['\"](/api/(?:upload|import|ingest|parse|convert|files)[^'\"]*)['\"]",
            html,
            re.IGNORECASE,
        ):
            if raw_m not in explicit_api_routes:
                explicit_api_routes.append(raw_m)

        # Binary JS upload indicators (inside <script> only!)
        has_network_call = any(k in script_lower for k in ("fetch(", "xmlhttprequest", "axios", ".ajax(", "navigator.sendbeacon"))
        has_file_ref = any(k in script_lower for k in (".files", "type='file'", 'type="file"', "new blob(", "new file(", "readasarraybuffer", "readasbinarystring"))

        matched_api: list[tuple[str, str]] = []
        if explicit_api_routes:
            matched_api.append((explicit_api_routes[0], "API upload/ingestion route referenced in client code"))
        if "filereader" in script_lower and any(k in script_lower for k in (".files", "readasarraybuffer", "readasbinarystring", "readasdataurl")):
            matched_api.append(("filereader", "FileReader API reading client files for upload/processing"))
        if "formdata" in script_lower and (has_file_ref or (has_network_call and ".append(" in script_lower)):
            matched_api.append(("formdata", "FormData binary/file submission in JavaScript"))
        if "application/octet-stream" in script_lower and has_network_call:
            matched_api.append(("application/octet-stream", "Raw binary octet-stream transmission in JavaScript"))
        if "arraybuffer" in script_lower and has_network_call:
            matched_api.append(("arraybuffer", "ArrayBuffer binary upload/transmission in JavaScript"))
        if "base64" in script_lower and has_network_call and any(k in script_lower for k in ("atob", "btoa", "filereader", "/api/", "upload")):
            matched_api.append(("base64", "Base64-encoded binary payload transfer via JS network call"))

        # Client-side URL parameter -> DOM media/object sink inside <script>
        has_url_params = any(p in script_lower for p in ("urlsearchparams", "location.search", "location.hash", "window.location.search"))
        has_dom_sink = any(s in script_lower for s in (
            "createelement('object')", 'createelement("object")',
            "createelement('embed')", 'createelement("embed")',
            "createelement('iframe')", 'createelement("iframe")',
            ".data =", ".data=", "setattribute('data'", 'setattribute("data"',
        )) or (
            any(s in script_lower for s in (".src =", ".src=", "setattribute('src'", 'setattribute("src"'))
            and any(t in html_lower for t in ("<object", "<embed", "<iframe"))
        )

        return {
            "has_api_ingestion": len(matched_api) > 0,
            "matched_api": matched_api,
            "explicit_api_routes": list(dict.fromkeys(explicit_api_routes)),
            "upload_api_routes": list(dict.fromkeys(upload_api_routes)),
            "has_param_reflection": has_url_params and has_dom_sink,
            "script_lower": script_lower,
        }

    def _probe_discovery_paths(
        self, base: str, origin: str
    ) -> list[tuple[list[TechEvidence], list[str], list[DiscoveredEndpoint]]]:
        """
        Parallel directory/endpoint fuzzing across DISCOVERY_PATHS using a thread pool,
        with soft-404 / catch-all calibration to eliminate wildcard false positives.
        Returns list of (evidence_list, exposed_paths, discovered_endpoints) tuples.
        """
        results: list[tuple[list[TechEvidence], list[str], list[DiscoveredEndpoint]]] = []
        soft_status, soft_len, soft_final_path = self._calibrate_soft_404(base)

        def _probe_one(path: str) -> tuple[list[TechEvidence], list[str], list[DiscoveredEndpoint]]:
            if self._is_cancelled():
                return ([], [], [])
            probe_url = base + path
            evs: list[TechEvidence] = []
            exposed: list[str] = []
            found_eps: list[DiscoveredEndpoint] = []
            try:
                r = self._session.head(
                    probe_url,
                    timeout=self.opts.probe_timeout,
                    allow_redirects=True,
                    verify=self._get_verify_target(),
                )
                if r.status_code == 405:
                    r = self._session.get(
                        probe_url,
                        timeout=self.opts.probe_timeout,
                        allow_redirects=True,
                        verify=self._get_verify_target(),
                        stream=True,
                    )
                if r.status_code not in (404, 410):
                    headers_lc = {k.lower(): v for k, v in r.headers.items()}
                    cl_hdr = headers_lc.get("content-length")
                    cl = int(cl_hdr) if (cl_hdr and cl_hdr.isdigit()) else None
                    final_path = urlparse(r.url).path.rstrip("/") or "/"

                    # Filter out soft-404 catch-alls (same status + same length or redirected to catch-all page)
                    is_soft_404 = False
                    if soft_status == r.status_code and r.status_code == 200:
                        if soft_len and cl and abs(cl - soft_len) <= 32:
                            is_soft_404 = True
                        elif r.history and soft_final_path and final_path == soft_final_path:
                            is_soft_404 = True

                    if is_soft_404:
                        return (evs, exposed, found_eps)

                    ct_clean = headers_lc.get("content-type", "").split(";")[0].strip()
                    req_path = urlparse(probe_url).path.rstrip("/") or "/"
                    redirected_to_login = bool(
                        r.history
                        and self._is_login_path(final_path)
                        and not self._is_login_path(req_path)
                    )
                    reported_status = (
                        int(getattr(r.history[0], "status_code", 302) or 302)
                        if redirected_to_login
                        else r.status_code
                    )
                    if not redirected_to_login:
                        path_evs = self._match_path_signatures(probe_url)
                        if reported_status not in (200, 201):
                            path_evs = [ev for ev in path_evs if ev.category != "upload"]
                        evs.extend(path_evs)
                        evs.extend(self._match_header_signatures(headers_lc, probe_url))
                    if reported_status in (200, 201, 301, 302, 401, 403):
                        note_str = (
                            f"HTTP {reported_status} (auth-gated -> {final_path})"
                            if redirected_to_login
                            else f"HTTP {reported_status}" + (f" -> {final_path}" if r.history else "")
                        )
                        found_eps.append(DiscoveredEndpoint(
                            url=probe_url,
                            status_code=reported_status,
                            content_type=ct_clean,
                            source="dir_fuzz",
                            notes=note_str,
                        ))
                        if not redirected_to_login and reported_status not in (301, 302, 401, 403) and self._is_exposure_path(probe_url):
                            exposed.append(f"{probe_url} [{reported_status}]")
                        if not redirected_to_login and reported_status in (200, 201) and any(kw in path for kw in ("/upload", "/files", "/media/upload")):
                            evs.append(TechEvidence(
                                tech="File Upload Endpoint",
                                category="upload",
                                weight=4,
                                source=f"path_probe:{path}",
                                value=f"HTTP {reported_status}",
                            ))
            except Exception:
                pass   # closed port / timeout — silently skip
            return (evs, exposed, found_eps)

        with ThreadPoolExecutor(max_workers=self.opts.probe_workers) as pool:
            futures = {pool.submit(_probe_one, path): path for path in DISCOVERY_PATHS}
            for future in as_completed(futures):
                try:
                    results.append(future.result())
                except Exception:
                    results.append(([], [], []))

        return results

    # ── Internal: Signature matching ───────────────────────────────────────────

    def _match_header_signatures(
        self, headers: dict[str, str], source_url: str
    ) -> list[TechEvidence]:
        evs: list[TechEvidence] = []
        for sig in self._sigs.get("header_signatures", []):
            hdr = sig["header"]
            val = headers.get(hdr, "")
            if val == "" and sig["pattern"] == "":
                # Header present but pattern is empty → presence-only match
                if hdr in headers:
                    evs.append(TechEvidence(
                        tech=sig["tech"],
                        category=sig["category"],
                        weight=sig["weight"],
                        source=f"header:{hdr}",
                        value=headers[hdr][:120],
                    ))
            elif val and sig["pattern"] and sig["pattern"].lower() in val.lower():
                evs.append(TechEvidence(
                    tech=sig["tech"],
                    category=sig["category"],
                    weight=sig["weight"],
                    source=f"header:{hdr}",
                    value=val[:120],
                ))
        return evs

    def _match_path_signatures(self, url: str) -> list[TechEvidence]:
        evs: list[TechEvidence] = []
        path = urlparse(url).path.lower()
        for sig in self._sigs.get("path_signatures", []):
            pat = sig["pattern"].lower()
            if not pat:
                continue
            if pat.startswith(".") and not pat.startswith("/."):
                matched = bool(re.search(rf"{re.escape(pat)}(?:$|/)", path))
            else:
                matched = pat in path
            if matched:
                evs.append(TechEvidence(
                    tech=sig["tech"],
                    category=sig["category"],
                    weight=sig["weight"],
                    source=f"path:{path}",
                    value=path,
                ))
        return evs

    def _match_database_signatures(self, text: str, source: str) -> list[DatabaseSignal]:
        """Scan text (headers, HTML, JSON, status payloads) for explicit DB/ORM/driver indicators."""
        if not text:
            return []
        signals: list[DatabaseSignal] = []
        text_sample = text[:200000]
        for sig in self._sigs.get("database_signatures", []):
            pat = sig.get("pattern", "")
            if not pat:
                continue
            m = re.search(pat, text_sample, re.IGNORECASE)
            if m:
                snippet = text_sample[max(0, m.start() - 20): m.end() + 30].replace("\n", " ").strip()
                signals.append(DatabaseSignal(
                    engine=sig["engine"],
                    confidence="observed",
                    source=source,
                    evidence=snippet[:120],
                ))
        return signals

    @staticmethod
    def _extract_raw_set_cookies(resp: object, headers_lc: dict[str, str]) -> list[str]:
        """Extract individual Set-Cookie header strings safely from real or mocked responses."""
        raw = getattr(resp, "raw", None)
        raw_hdrs = getattr(raw, "headers", None) if raw is not None else None
        getlist = getattr(raw_hdrs, "getlist", None) if raw_hdrs is not None else None
        if callable(getlist):
            try:
                vals = getlist("Set-Cookie")
                if isinstance(vals, list) and all(isinstance(v, str) for v in vals) and vals:
                    return vals
            except Exception:
                pass
        sc = headers_lc.get("set-cookie", "")
        if not sc:
            return []
        # Split comma-joined Set-Cookie headers without splitting inside Expires=... dates
        parts = re.split(r",(?=\s*[A-Za-z0-9_.-]+=)", sc)
        return [p.strip() for p in parts if p.strip()]

    def _match_html_signatures(self, html: str, source_url: str) -> list[TechEvidence]:
        evs: list[TechEvidence] = []
        html_lower = html.lower()
        for sig in self._sigs.get("html_signatures", []):
            pat = sig["pattern"].lower()
            if pat and re.search(pat, html_lower):
                # Extract a short snippet for context
                m = re.search(pat, html_lower)
                snippet = html[max(0, m.start()-20): m.end()+40].replace("\n", " ").strip() if m else ""
                evs.append(TechEvidence(
                    tech=sig["tech"],
                    category=sig["category"],
                    weight=sig["weight"],
                    source=f"html:{source_url}",
                    value=snippet[:100],
                ))
        # Match JS bundle paths in HTML
        for sig in self._sigs.get("js_path_signatures", []):
            pat = sig["pattern"].lower()
            if pat and pat in html_lower:
                evs.append(TechEvidence(
                    tech=sig["tech"],
                    category=sig["category"],
                    weight=sig["weight"],
                    source=f"html_script:{source_url}",
                    value=pat,
                ))
        return evs

    @staticmethod
    def _classify_form_endpoint(
        action_url: str,
        page_url: str,
        method: str,
        inputs: list[dict[str, str]],
        has_file_input: bool,
    ) -> tuple[str, list[str]]:
        """Classify an HTML form into an enumeration category and neutral inspection checklist."""
        if has_file_input:
            return (
                "file_upload",
                [
                    "File extension, Content-Type, and magic-byte validation",
                    "Served Content-Type, Content-Disposition, and nosniff headers",
                    "Post-upload archive / document parser handling",
                ],
            )

        names_str = " ".join(inp["name"].lower() for inp in inputs)
        types_set = {inp["type"].lower() for inp in inputs}
        url_context = f"{urlparse(action_url).path} {urlparse(page_url).path}".lower()

        if "password" in types_set or any(
            k in url_context for k in ("login", "signin", "auth", "dologin")
        ) or any(k in names_str for k in ("passw", "passwd", "password")):
            return (
                "authentication",
                [
                    "Backend credential lookup / SQL or NoSQL query parameterization",
                    "Account enumeration via error message or response differential",
                    "Session cookie flags (HttpOnly/Secure/SameSite) & ID rotation on login",
                    "Anti-CSRF token and rate-limiting controls",
                ],
            )

        if any(k in url_context for k in ("register", "signup", "subscribe", "create_account", "join")):
            return (
                "registration",
                [
                    "Backend user/subscriber persistence & database input validation",
                    "Duplicate account/email enumeration behavior",
                    "Anti-CSRF token validation on POST submission",
                ],
            )

        if any(k in url_context for k in ("search", "query", "find", "lookup")) or any(
            k in names_str for k in ("query", "search", "keyword", "q")
        ) or types_set == {"search"}:
            return (
                "search_query",
                [
                    "Reflected HTML/JS output encoding of search terms",
                    "Server-side search / database query construction",
                    "Query parameter reflection & error leakage",
                ],
            )

        if any(k in url_context for k in ("feedback", "contact", "comment", "support", "ticket", "message")) or (
            "textarea" in types_set
        ):
            return (
                "feedback_contact",
                [
                    "Stored or reflected input sanitization / HTML encoding",
                    "Backend persistence / database or mail-header handling",
                    "Anti-CSRF protection on form submission",
                ],
            )

        if method == "POST" and any(
            k in url_context or k in names_str
            for k in ("transfer", "payment", "amount", "account", "delete", "update", "settings", "password", "edit", "admin")
        ):
            return (
                "state_changing",
                [
                    "Anti-CSRF token, SameSite cookie, and Origin/Referer validation",
                    "Server-side authorization and account/object ownership checks",
                    "Database transaction / numeric input validation",
                ],
            )

        focus = ["Input validation and output encoding", "Backend data store / parameter handling"]
        if method == "POST":
            focus.append("Anti-CSRF protection on state-changing POST")
        return ("general_form", focus)

    def _extract_forms_and_uploads(
        self,
        html: str,
        page_url: str,
        origin: str,
        js_upload_routes: Optional[list[str]] = None,
    ) -> tuple[list[InspectionEndpoint], list[UploadEndpoint]]:
        """Extract all HTML forms as InspectionEndpoints plus file-upload forms as UploadEndpoints."""
        if not _BS4_OK:
            return [], []
        all_eps: list[InspectionEndpoint] = []
        upload_eps: list[UploadEndpoint] = []
        csrf_tokens = ("csrf", "xsrf", "_token", "authenticity_token", "nonce", "requestverificationtoken")
        try:
            soup = BeautifulSoup(html, "html.parser")
            for form in soup.find_all("form"):
                action = (form.get("action", "") or "").strip()
                file_inputs = form.find_all("input", {"type": "file"})
                resolved_from_js = False
                if action:
                    action_url = urljoin(page_url, action)
                elif file_inputs and js_upload_routes:
                    action_url = urljoin(page_url, js_upload_routes[0])
                    resolved_from_js = True
                else:
                    action_url = page_url

                method = (form.get("method", "get") or "get").upper()
                enctype = form.get("enctype", "application/x-www-form-urlencoded")

                inputs_meta: list[dict[str, str]] = []
                has_csrf = False
                extra: dict[str, str] = {}
                for inp in form.find_all(["input", "textarea", "select"]):
                    tag_name = inp.name.lower()
                    t = (inp.get("type", "text") or "text").lower() if tag_name == "input" else tag_name
                    nm = (inp.get("name") or inp.get("id") or "").strip()
                    val = inp.get("value", "")
                    if t in ("submit", "button", "reset", "image"):
                        continue
                    if nm:
                        inputs_meta.append({"name": nm, "type": t})
                        if t == "hidden" and any(ctok in nm.lower() for ctok in csrf_tokens):
                            has_csrf = True
                        if tag_name == "input" and t in ("hidden", "text", "email"):
                            extra[nm] = val

                category, focus = self._classify_form_endpoint(
                    action_url, page_url, method, inputs_meta, bool(file_inputs)
                )
                note_parts = [f"{method} form ({len(inputs_meta)} input(s))"]
                if method == "POST" and not has_csrf:
                    note_parts.append("No anti-CSRF hidden token detected")
                    if not any("csrf" in f.lower() for f in focus):
                        focus.append("Anti-CSRF token validation on POST")

                all_eps.append(InspectionEndpoint(
                    url=action_url,
                    category=category,
                    method=method,
                    source_page=page_url,
                    inputs=inputs_meta,
                    has_csrf_token=(has_csrf if method == "POST" else None),
                    enumeration_focus=focus,
                    notes="; ".join(note_parts),
                ))

                if file_inputs:
                    accept_vals: list[str] = []
                    field_name = "file"
                    for fi in file_inputs:
                        acc = fi.get("accept", "")
                        if acc:
                            accept_vals.extend(a.strip() for a in acc.split(","))
                        nm = fi.get("name", "")
                        if nm:
                            field_name = nm
                    note = f"Form with {len(file_inputs)} file input(s)"
                    if resolved_from_js:
                        note += "; JS submission target resolved from script"
                    upload_eps.append(UploadEndpoint(
                        url=action_url,
                        method=method,
                        enctype=enctype,
                        accept=accept_vals,
                        field_name=field_name,
                        extra_inputs=extra,
                        source_page=page_url,
                        notes=note,
                    ))
        except Exception:
            pass
        return all_eps, upload_eps

    def _extract_upload_forms(
        self,
        html: str,
        page_url: str,
        origin: str,
        js_upload_routes: Optional[list[str]] = None,
    ) -> list[UploadEndpoint]:
        """Extract all multipart file-upload forms from HTML."""
        _, upload_eps = self._extract_forms_and_uploads(
            html, page_url, origin, js_upload_routes=js_upload_routes
        )
        return upload_eps

    @staticmethod
    def _build_param_inspection_endpoint(full_url: str, source_page: str) -> Optional[InspectionEndpoint]:
        """Create an InspectionEndpoint for a URL carrying query parameters."""
        parsed = urlparse(full_url)
        qs = parse_qs(parsed.query, keep_blank_values=True)
        if not qs:
            return None
        # Ignore Apache mod_autoindex sorting links (?C=N;O=D, ?C=M;O=A, etc.)
        if re.match(r"^C=[NMSD][;&]O=[AD]$", parsed.query, re.IGNORECASE) or (
            set(qs.keys()) <= {"C", "O"} and all(len("".join(v)) <= 5 for v in qs.values())
        ):
            return None
        param_names = list(qs.keys())
        base_url = f"{parsed.scheme}://{parsed.netloc}{parsed.path}"
        lower_names = " ".join(p.lower() for p in param_names)
        focus = [
            "Query parameter reflection / HTML encoding",
            "Backend lookup / SQL or NoSQL query parameterization",
        ]
        if any(k in lower_names for k in ("id", "account", "user", "uid", "profile", "doc", "file", "order", "page", "list")):
            focus.insert(0, "Object-level authorization / IDOR enumeration on identifier parameter")
        return InspectionEndpoint(
            url=base_url,
            category="parameterized",
            method="GET",
            source_page=source_page,
            query_params=param_names,
            enumeration_focus=focus,
            notes=f"Observed query parameter(s): {', '.join(param_names)}",
        )

    def _extract_links_and_params(
        self, html: str, page_url: str, origin: str
    ) -> tuple[list[str], list[InspectionEndpoint]]:
        """Extract same-origin crawl links and parameterized endpoints from HTML."""
        if not _BS4_OK:
            return [], []
        links: list[str] = []
        param_eps: list[InspectionEndpoint] = []
        try:
            soup = BeautifulSoup(html, "html.parser")
            for tag in soup.find_all("a", href=True):
                href = tag["href"].strip()
                if not href or href.startswith("#") or href.startswith("javascript:"):
                    continue
                abs_full = urljoin(page_url, href).split("#")[0]
                if self._origin(abs_full) != origin:
                    continue
                if "?" in abs_full:
                    p_ep = self._build_param_inspection_endpoint(abs_full, source_page=page_url)
                    if p_ep:
                        param_eps.append(p_ep)
                links.append(abs_full.split("?")[0])
        except Exception:
            pass
        return links, param_eps

    def _extract_links(
        self, html: str, page_url: str, origin: str
    ) -> list[str]:
        """Extract same-origin href links from HTML."""
        links, _ = self._extract_links_and_params(html, page_url, origin)
        return links

    def _extract_swagger_spec_urls(
        self, html: str, page_url: str, origin: str
    ) -> list[str]:
        """Extract same-origin Swagger/OpenAPI JSON spec URLs referenced in Swagger UI pages."""
        if "swagger" not in page_url.lower() and "swagger" not in html.lower() and "openapi" not in html.lower():
            return []
        found: list[str] = []
        for pat in (
            r"""\burl\s*:\s*['"]([^'"]+\.(?:json|yaml|yml))['"]""",
            r"""['"]([^'"]*(?:swagger|openapi|api-docs|properties)[^'"]*\.json)['"]""",
        ):
            for m in re.finditer(pat, html, re.IGNORECASE):
                cand = urljoin(page_url, m.group(1).strip())
                if self._origin(cand) == origin and cand not in found:
                    found.append(cand)
        return found[:5]

    @staticmethod
    def _extract_same_host_api_origins(html: str, page_url: str) -> list[str]:
        """Extract distinct same-host HTTP(S) base origins referenced in client JS (e.g. :3000 -> :3001)."""
        parsed_page = urlparse(page_url)
        page_host = (parsed_page.hostname or "").lower()
        page_origin = f"{parsed_page.scheme}://{parsed_page.netloc}".lower()
        if not page_host:
            return []
        origins: list[str] = []
        for m in re.finditer(r"https?://[A-Za-z0-9._-]+(?::\d+)?", html):
            cand = m.group(0).rstrip("/")
            pc = urlparse(cand)
            if (pc.hostname or "").lower() == page_host and cand.lower() != page_origin:
                if cand not in origins:
                    origins.append(cand)
        return origins[:3]

    def _ingest_openapi_spec(
        self,
        raw_json: str,
        origin: str,
        discovered_map: dict[str, DiscoveredEndpoint],
        upload_endpoints: list[UploadEndpoint],
        evidence_accumulator: list[TechEvidence],
        inspection_endpoints: Optional[list[InspectionEndpoint]] = None,
    ) -> None:
        """Passively extract endpoints, parameters, and upload routes from an OpenAPI/Swagger JSON document."""
        try:
            spec = json.loads(raw_json)
        except Exception:
            return
        if not isinstance(spec, dict) or not isinstance(spec.get("paths"), dict):
            return
        base_path = str(spec.get("basePath", "") or "").rstrip("/")
        for path, methods in spec["paths"].items():
            if not isinstance(path, str) or not isinstance(methods, dict):
                continue
            full_path = f"{base_path}{path}" if base_path and not path.startswith(base_path) else path
            full_url = f"{origin}{full_path}"
            discovered_map.setdefault(
                full_url,
                DiscoveredEndpoint(url=full_url, status_code=200, content_type="application/json", source="openapi.json", notes="OpenAPI route"),
            )
            evidence_accumulator.extend(self._match_path_signatures(full_url))
            for method_name, op in methods.items():
                if not isinstance(op, dict):
                    continue
                m_up = method_name.upper()
                req_body = json.dumps(op.get("requestBody", {})).lower()
                is_upload = "multipart/form-data" in req_body or "upload" in path.lower()
                if is_upload:
                    if not any(ep.url == full_url for ep in upload_endpoints):
                        upload_endpoints.append(UploadEndpoint(
                            url=full_url,
                            method=m_up,
                            enctype="multipart/form-data" if "multipart" in req_body else "application/json",
                            source_page=f"{origin}/openapi.json",
                            notes="Discovered from OpenAPI specification",
                        ))
                if inspection_endpoints is not None and m_up in ("GET", "POST", "PUT", "PATCH", "DELETE"):
                    param_names = [
                        str(p.get("name", ""))
                        for p in (op.get("parameters") or [])
                        if isinstance(p, dict) and p.get("name")
                    ]
                    cat = "file_upload" if is_upload else (
                        "authentication" if any(k in full_path.lower() for k in ("login", "auth", "token", "signin")) else
                        "state_changing" if m_up in ("POST", "PUT", "PATCH", "DELETE") else "parameterized" if param_names else "api_docs"
                    )
                    inspection_endpoints.append(InspectionEndpoint(
                        url=full_url,
                        category=cat,
                        method=m_up,
                        source_page=f"{origin}/openapi.json",
                        query_params=param_names,
                        enumeration_focus=[
                            "API authentication, authorization & object-level access control",
                            "Input schema validation & backend persistence query handling",
                        ],
                        notes=f"OpenAPI {m_up} route" + (f" (params: {', '.join(param_names)})" if param_names else ""),
                    ))

    @staticmethod
    def _augment_and_dedup_inspection_endpoints(
        inspection_endpoints: list[InspectionEndpoint],
        discovered_map: dict[str, DiscoveredEndpoint],
    ) -> list[InspectionEndpoint]:
        """Include notable admin/API-doc/status/DB endpoints from discovery and deduplicate."""
        for dep_url, dep in discovered_map.items():
            if dep.status_code in (0, 404, 410):
                continue
            p_low = urlparse(dep_url).path.lower()
            if any(k in p_low for k in ("/phpmyadmin", "/adminer")):
                inspection_endpoints.append(InspectionEndpoint(
                    url=dep_url,
                    category="admin_surface",
                    method="GET",
                    source_page=dep_url,
                    enumeration_focus=["Database administration interface exposed — check access controls & authentication"],
                    notes=f"HTTP {dep.status_code} ({dep.source})",
                ))
            elif any(k in p_low for k in ("/swagger", "/openapi", "/api-docs", "/graphql", "/redoc")):
                inspection_endpoints.append(InspectionEndpoint(
                    url=dep_url,
                    category="api_docs",
                    method="GET",
                    source_page=dep_url,
                    enumeration_focus=["Inspect documented REST/GraphQL endpoints, auth requirements, and parameters"],
                    notes=f"HTTP {dep.status_code} API documentation / schema ({dep.source})",
                ))
            elif any(k in p_low for k in ("/status_check", "/actuator", "/health", "/status")):
                inspection_endpoints.append(InspectionEndpoint(
                    url=dep_url,
                    category="status_health",
                    method="GET",
                    source_page=dep_url,
                    enumeration_focus=["Check for backend service, database connectivity, or version disclosures"],
                    notes=f"HTTP {dep.status_code} status/health endpoint ({dep.source})",
                ))
            elif any(k in p_low for k in ("/admin", "/administrator", "/panel", "/dashboard", "/console")):
                inspection_endpoints.append(InspectionEndpoint(
                    url=dep_url,
                    category="admin_surface",
                    method="GET",
                    source_page=dep_url,
                    enumeration_focus=["Verify authentication/authorization enforcement on admin route"],
                    notes=f"HTTP {dep.status_code} administrative path ({dep.source})",
                ))

        deduped: dict[tuple[str, str, str], InspectionEndpoint] = {}
        for ep in inspection_endpoints:
            key = (ep.url, ep.method.upper(), ep.category)
            if key not in deduped:
                deduped[key] = ep
            else:
                existing = deduped[key]
                for qp in ep.query_params:
                    if qp not in existing.query_params:
                        existing.query_params.append(qp)
                existing_inputs = {(i.get("name"), i.get("type")) for i in existing.inputs}
                for inp in ep.inputs:
                    if (inp.get("name"), inp.get("type")) not in existing_inputs:
                        existing.inputs.append(inp)
                        existing_inputs.add((inp.get("name"), inp.get("type")))
                for f in ep.enumeration_focus:
                    if f not in existing.enumeration_focus:
                        existing.enumeration_focus.append(f)
        return list(deduped.values())

    @staticmethod
    def _analyze_session_cookies(
        crawled_pages: list[PageInfo],
        inspection_endpoints: list[InspectionEndpoint],
        extra_cookie_events: Optional[list[tuple[str, list[str], bool]]] = None,
        auth_summary: Optional[dict] = None,
        session_cookies_jar: Optional[object] = None,
    ) -> list[dict]:
        """Inspect Set-Cookie headers across crawled pages and auth phases for session tracking and security flags."""
        auth_pages = {ep.source_page for ep in inspection_endpoints if ep.category == "authentication"}
        seen: dict[str, dict] = {}
        session_tokens = ("jsessionid", "phpsessid", "asp.net_sessionid", "session", "sid", "auth", "token")
        auth_rotated = (auth_summary or {}).get("session_rotated")

        events: list[tuple[str, list[str], Optional[bool]]] = []
        for ev_url, ev_cookies, ev_pre in (extra_cookie_events or []):
            if ev_cookies:
                events.append((ev_url, ev_cookies, ev_pre))
        for page in crawled_pages:
            raw_list = page.set_cookies or (
                [page.response_headers["set-cookie"]] if page.response_headers.get("set-cookie") else []
            )
            if raw_list:
                events.append((page.url, raw_list, None))

        for src_url, raw_list, force_pre_auth in events:
            for raw_sc in raw_list:
                parts = [p.strip() for p in raw_sc.split(";") if p.strip()]
                if not parts or "=" not in parts[0]:
                    continue
                name = parts[0].split("=", 1)[0].strip()
                attrs_lower = {p.lower().split("=", 1)[0].strip(): (p.split("=", 1)[1].strip() if "=" in p else "") for p in parts[1:]}
                is_sess = any(tok in name.lower() for tok in session_tokens)
                http_only = "httponly" in attrs_lower
                secure = "secure" in attrs_lower
                same_site = attrs_lower.get("samesite", "")
                path_val = attrs_lower.get("path", "/")
                is_pre = bool(force_pre_auth) if force_pre_auth is not None else ((src_url in auth_pages) or is_sess)

                notes: list[str] = []
                if is_sess:
                    if auth_rotated is True:
                        notes.append("Session ID rotated on login (Session Fixation mitigated)")
                    elif auth_rotated is False:
                        notes.append("Session ID NOT rotated on login — Session Fixation risk!")
                    else:
                        notes.append("Issued prior to authentication — verify session ID rotation on login (Session Fixation check)")
                if not http_only:
                    notes.append("Missing HttpOnly flag (readable via document.cookie)")
                if not secure:
                    notes.append("Missing Secure flag")
                if not same_site:
                    notes.append("Missing SameSite attribute (relevant for CSRF)")

                if name not in seen:
                    entry = {
                        "name": name,
                        "is_session_cookie": is_sess,
                        "http_only": http_only,
                        "secure": secure,
                        "same_site": same_site or "unset",
                        "path": path_val,
                        "issued_on": src_url,
                        "issued_pre_auth": is_pre,
                        "notes": notes,
                    }
                    if is_sess and auth_rotated is not None:
                        entry["rotated_on_login"] = auth_rotated
                    seen[name] = entry
                elif force_pre_auth:
                    seen[name]["issued_pre_auth"] = True

        # Fallback: include active jar cookies not observed directly in headers
        try:
            for c in session_cookies_jar or []:
                cname = getattr(c, "name", None)
                if not cname or cname in seen:
                    continue
                is_sess = any(tok in str(cname).lower() for tok in session_tokens)
                rest = {str(k).lower(): str(v) for k, v in (getattr(c, "_rest", None) or {}).items()}
                http_only = "httponly" in rest
                secure = bool(getattr(c, "secure", False))
                same_site = rest.get("samesite", "")
                notes: list[str] = []
                if is_sess:
                    if auth_rotated is True:
                        notes.append("Session ID rotated on login (Session Fixation mitigated)")
                    elif auth_rotated is False:
                        notes.append("Session ID NOT rotated on login — Session Fixation risk!")
                    else:
                        notes.append("Active session cookie in jar")
                if not http_only:
                    notes.append("Missing HttpOnly flag (readable via document.cookie)")
                if not secure:
                    notes.append("Missing Secure flag")
                if not same_site:
                    notes.append("Missing SameSite attribute (relevant for CSRF)")
                entry = {
                    "name": str(cname),
                    "is_session_cookie": is_sess,
                    "http_only": http_only,
                    "secure": secure,
                    "same_site": same_site or "unset",
                    "path": str(getattr(c, "path", "/") or "/"),
                    "issued_on": (auth_summary or {}).get("login_url") or "session_jar",
                    "issued_pre_auth": is_sess,
                    "notes": notes,
                }
                if is_sess and auth_rotated is not None:
                    entry["rotated_on_login"] = auth_rotated
                seen[str(cname)] = entry
        except Exception:
            pass

        return list(seen.values())

    @staticmethod
    def _build_infrastructure_assessment(
        database_signals: list[DatabaseSignal],
        tech_summary: dict[str, int],
        server_info: dict[str, str],
        inspection_endpoints: list[InspectionEndpoint],
        discovered_endpoints: list[DiscoveredEndpoint],
    ) -> tuple[list[DatabaseSignal], dict]:
        """Combine observed DB evidence with stack & stateful-endpoint inference."""
        # Deduplicate observed DB signals
        dedup_obs: dict[tuple[str, str], DatabaseSignal] = {}
        for sig in database_signals:
            k = (sig.engine, sig.confidence)
            if k not in dedup_obs:
                dedup_obs[k] = sig
        observed_list = [s for s in dedup_obs.values() if s.confidence == "observed"]

        # Collect stateful persistence drivers
        driver_labels = {
            "authentication": "Authentication / User Store",
            "registration": "Registration / Subscriber Persistence",
            "search_query": "Search / Query Lookup",
            "feedback_contact": "Feedback / Contact Persistence",
            "state_changing": "Transactional / State-Changing Operation",
            "parameterized": "Parameterized Record / Account Lookup",
            "api_docs": "REST / API Backend",
            "file_upload": "File Ingestion / Storage",
        }
        persistence_drivers: list[str] = []
        for ep in inspection_endpoints:
            if ep.category in driver_labels:
                label = f"{driver_labels[ep.category]} ({ep.url})"
                if label not in persistence_drivers:
                    persistence_drivers.append(label)

        # Identify backend stack tokens
        stack_keys = list(tech_summary.keys())
        srv_str = " ".join(f"{k}:{v}" for k, v in server_info.items()).lower()
        stack_blob = (" ".join(stack_keys) + " " + srv_str).lower()

        inferred_candidates: list[str] = []
        if any(k in stack_blob for k in ("java", "tomcat", "coyote", "jsp", "struts", "spring")):
            inferred_candidates.append("JDBC-backed SQL (Apache Derby / MySQL / PostgreSQL / MSSQL / Oracle)")
        if any(k in stack_blob for k in ("php", "laravel", "symfony", "wordpress", "drupal")):
            inferred_candidates.append("MySQL / MariaDB / PostgreSQL")
        if any(k in stack_blob for k in ("node.js", "express", "next.js", "nuxt")):
            inferred_candidates.append("MongoDB / PostgreSQL / MySQL")
        if any(k in stack_blob for k in ("python", "django", "flask", "fastapi")):
            inferred_candidates.append("PostgreSQL / SQLite / MySQL")
        if any(k in stack_blob for k in ("asp.net", "iis", ".net")):
            inferred_candidates.append("Microsoft SQL Server (MSSQL) / PostgreSQL")

        if observed_list:
            persistence_status = "observed"
        elif persistence_drivers:
            persistence_status = "inferred"
            if not inferred_candidates:
                inferred_candidates.append("Relational SQL (MySQL / PostgreSQL / SQLite / MSSQL) or NoSQL Store")
        else:
            persistence_status = "none_detected"

        # Add inferred DatabaseSignal entries when DB presence is inferred without explicit vendor leak
        all_signals = list(observed_list)
        if persistence_status == "inferred" and inferred_candidates:
            all_signals.append(DatabaseSignal(
                engine=inferred_candidates[0],
                confidence="inferred",
                source="stack+endpoint_inference",
                evidence="; ".join(persistence_drivers[:4]),
            ))

        if persistence_status == "observed":
            guidance = (
                "Explicit database/persistence indicator(s) observed in passive responses. "
                "Enumerate interactive forms, query parameters, and API routes listed below."
            )
        elif persistence_status == "inferred":
            guidance = (
                "Database/persistence presence inferred from stateful application workflows "
                f"({len(persistence_drivers)} driver(s)), though exact DB vendor is not disclosed passively. "
                "Enumerate authentication, registration, search, and parameterized endpoints for backend data handling."
            )
        else:
            guidance = "No explicit database signatures or stateful persistence endpoints observed."

        summary = {
            "persistence_status": persistence_status,
            "observed_databases": [
                {"engine": s.engine, "source": s.source, "evidence": s.evidence}
                for s in observed_list
            ],
            "inferred_databases": inferred_candidates,
            "persistence_drivers": persistence_drivers,
            "backend_stack": [
                k for k in stack_keys
                if k not in ("MIME-Sniff Protection", "CSP", "HSTS", "Clickjacking Protection", "X-XSS-Protection")
            ],
            "enumeration_guidance": guidance,
        }
        return all_signals, summary

    # ── Internal: Security / exposure analysis ────────────────────────────────

    def _check_security_gaps(self, headers: dict[str, str]) -> list[SecurityGap]:
        gaps: list[SecurityGap] = []
        severity_map = {
            "x-content-type-options":    "medium",
            "content-security-policy":    "high",
            "x-frame-options":            "medium",
            "strict-transport-security":  "medium",
            "referrer-policy":            "low",
            "permissions-policy":         "low",
            "x-xss-protection":           "low",
        }
        for check in self._sigs.get("security_checks", []):
            hdr       = check["header"]
            expected  = check["expected"]
            gap_text  = check["gap"]
            val = headers.get(hdr, "")
            if expected == "nosniff":
                if "nosniff" not in val.lower():
                    gaps.append(SecurityGap(
                        header=hdr, gap=gap_text,
                        severity=severity_map.get(hdr, "medium")
                    ))
            elif expected == "any":
                if not val:
                    gaps.append(SecurityGap(
                        header=hdr, gap=gap_text,
                        severity=severity_map.get(hdr, "medium")
                    ))
        return gaps

    def _is_exposure_path(self, url: str) -> bool:
        path = urlparse(url).path.lower()
        exposure_patterns = [
            "/.env", "/.git", "/phpinfo", "/.htaccess", "/__pycache__",
            "/phpMyAdmin", "/phpmyadmin", "/adminer", "/debug", "/console",
            "/_debug_toolbar", "/server-status", "/config.php", "/web.config",
            "/settings.py", "/actuator",
        ]
        return any(p.lower() in path for p in exposure_patterns)

    def _extract_server_info(self, headers: dict[str, str]) -> dict[str, str]:
        interesting = [
            "server", "x-powered-by", "x-aspnet-version",
            "x-aspnetmvc-version", "x-generator", "via",
            "x-runtime", "x-frame-options",
            "x-content-type-options", "content-security-policy",
            "strict-transport-security",
        ]
        return {h: headers[h] for h in interesting if h in headers}

    # ── Internal: Tech aggregation ────────────────────────────────────────────

    def _aggregate_tech(self, evidence: list[TechEvidence]) -> dict[str, int]:
        """Aggregate evidence weights by technology label."""
        totals: dict[str, int] = defaultdict(int)
        for ev in evidence:
            totals[ev.tech] += ev.weight
        return dict(totals)

    # ── Internal: Recommendation engine ───────────────────────────────────────

    def _generate_recommendations(
        self,
        tech_summary:     dict[str, int],
        security_gaps:    list[SecurityGap],
        upload_endpoints: list[UploadEndpoint],
        content_surfaces: Optional[list["ContentSurface"]] = None,
        target_url:       str = "",
        tech_evidence:    Optional[list[TechEvidence]] = None,
        has_ingress:      bool = True,
        include_latent:   bool = False,
        has_archive_signals: bool = False,
    ) -> list[PolyglotRecommendation]:
        """
        Map discovered evidence to polyglot strategy recommendations.
        Driven by fingerprint_signatures.json[polyglot_strategy_map] and
        enriched by content surface detections with Source-Sink exploitability correlation.
        Speculative latent (supply-chain/Git poisoning) items are omitted by default
        unless include_latent=True.
        """
        recs: list[PolyglotRecommendation] = []
        seen: set[str] = set()
        strategy_map = self._sigs.get("polyglot_strategy_map", {})

        def _add(
            trigger: str,
            mapping: dict,
            endpoints: Optional[list[str]] = None,
            exploitability: str = "active",
        ) -> None:
            if exploitability == "latent" and not include_latent:
                return
            key = trigger + mapping.get("strategy", "")
            if key in seen:
                existing = next(r for r in recs if (r.trigger + r.strategy) == key)
                for ep in (endpoints or []):
                    if ep and ep not in existing.endpoints:
                        existing.endpoints.append(ep)
                return
            seen.add(key)

            p_fmt = mapping.get("payload_format")
            if not p_fmt:
                t_lower = trigger.lower() + " " + mapping.get("payload_note", "").lower()
                if "php" in t_lower:
                    p_fmt = "php"
                elif "html" in t_lower or "xss" in t_lower or "mime-sniff" in t_lower or "csp" in t_lower:
                    p_fmt = "html"
                elif "zip" in t_lower or "archive" in t_lower:
                    p_fmt = "zip"
                else:
                    p_fmt = "zip"

            rec_eps = list(dict.fromkeys([ep for ep in (endpoints or []) if ep]))
            if not rec_eps and target_url:
                rec_eps = [target_url]

            payload_note = mapping.get("payload_note", "")
            risk_label = mapping.get("risk", "")
            if exploitability == "latent":
                payload_note = (
                    f"[LATENT / SUPPLY-CHAIN VECTOR — 0 upload endpoints]: {payload_note} "
                    "Direct web delivery is blocked. Demonstration requires asset supply-chain "
                    "poisoning (Git/CDN) or client-side URL reflection."
                )
                if "Latent" not in risk_label:
                    risk_label = f"{risk_label} (Latent / Supply-Chain)"

            recs.append(PolyglotRecommendation(
                trigger=trigger,
                strategy=mapping["strategy"],
                host_formats=mapping["host_formats"],
                payload_note=payload_note,
                risk=risk_label,
                payload_format=p_fmt,
                endpoints=rec_eps,
                exploitability=exploitability,
            ))

        # From detected techs
        for tech in tech_summary:
            if tech in strategy_map:
                tech_eps = []
                if tech_evidence:
                    for ev in tech_evidence:
                        if ev.tech.lower() == tech.lower():
                            if ev.source.startswith("path:"):
                                tech_eps.append(urljoin(target_url, ev.source.split("path:", 1)[1].strip()))
                            elif ev.source.startswith("html:"):
                                tech_eps.append(ev.source.split("html:", 1)[1].strip())
                            elif ev.source.startswith("html_script:"):
                                tech_eps.append(ev.source.split("html_script:", 1)[1].strip())
                if upload_endpoints:
                    tech_eps.extend([ep.url for ep in upload_endpoints])
                if not tech_eps and target_url:
                    tech_eps = [target_url]
                _add(
                    tech,
                    strategy_map[tech],
                    endpoints=tech_eps,
                    exploitability="active" if has_ingress else "latent",
                )

        # From security gaps
        for gap in security_gaps:
            gap_eps = []
            is_latent_gap = False
            if "mime-sniff" in gap.gap.lower():
                for s in (content_surfaces or []):
                    if s.category in ("media_serving", "download_serve", "param_reflection") and s.exploitability == "active":
                        gap_eps.extend(s.endpoints or [s.url])
                if upload_endpoints:
                    gap_eps.extend([ep.url for ep in upload_endpoints])
                if not gap_eps:
                    is_latent_gap = True
            elif "csp" in gap.gap.lower():
                for s in (content_surfaces or []):
                    if s.category in ("content_embed", "media_serving", "svg_serving", "param_reflection") and s.exploitability == "active":
                        gap_eps.extend(s.endpoints or [s.url])
                if not gap_eps and not upload_endpoints:
                    is_latent_gap = True
            if not gap_eps and target_url:
                gap_eps = [target_url]

            exploit_mode = "latent" if (is_latent_gap or not has_ingress) else "active"
            if gap.gap in strategy_map:
                _add(gap.gap, strategy_map[gap.gap], endpoints=gap_eps, exploitability=exploit_mode)
            else:
                for k, v in strategy_map.items():
                    if k.lower() in gap.gap.lower():
                        _add(gap.gap, v, endpoints=gap_eps, exploitability=exploit_mode)
                        break

        # Only flag archive-worker vector when archive/extraction indicators are observed
        archive_accept = any(
            any(ext in " ".join(ep.accept).lower() for ext in ("zip", "archive", "tar", "gz"))
            for ep in upload_endpoints
        )
        has_doc_surface = any(s.category == "doc_processing" for s in (content_surfaces or []))
        if upload_endpoints and (has_archive_signals or archive_accept or has_doc_surface) and "Archive worker detected" in strategy_map:
            _add(
                "Archive worker detected",
                strategy_map["Archive worker detected"],
                endpoints=[ep.url for ep in upload_endpoints],
                exploitability="active",
            )

        # From content processing surfaces (the key addition)
        surface_strategy_map = self._sigs.get("surface_strategy_map", {})
        for surface in (content_surfaces or []):
            if surface.category in surface_strategy_map:
                mapping = surface_strategy_map[surface.category]
                surf_eps = (
                    surface.endpoints
                    if surface.endpoints
                    else ([surface.url] if surface.url else ([target_url] if target_url else []))
                )
                _add(
                    f"{surface.label} [{surface.category}]",
                    mapping,
                    endpoints=surf_eps,
                    exploitability=surface.exploitability,
                )

        return recs

    # ── Internal: Asset classification & source-sink correlation ──────────────

    _USER_STORAGE_SEGMENTS = (
        "/upload/", "/uploads/", "/hackable/uploads/", "/user_uploads/",
        "/user-uploads/", "/usercontent/", "/user-content/", "/avatars/",
        "/avatar/", "/attachments/", "/userfiles/", "/files/",
    )
    _STATIC_UI_SEGMENTS = (
        "/images/", "/img/", "/imgs/", "/icon/", "/icons/", "/ico/",
        "/themes/", "/theme/", "/skins/", "/skin/", "/css/", "/fonts/",
        "/font/", "/static/", "/assets/", "/wp-includes/", "/dist/",
        "/build/", "/vendor/",
    )
    _STATIC_BUNDLE_EXTS = (".css", ".js", ".mjs", ".map", ".woff", ".woff2", ".ttf", ".eot", ".ico")

    @classmethod
    def _is_user_storage_path(cls, url: str) -> bool:
        """Return True when URL path points to user-upload / dynamic file storage."""
        path = urlparse(url).path.lower()
        if any(b in path for b in ("/static/media/", "/assets/media/")):
            return False
        if path.endswith(("/upload", "/uploads", "/files", "/media")) or "/media/" in path:
            return True
        return any(seg in path for seg in cls._USER_STORAGE_SEGMENTS)

    @classmethod
    def _is_static_ui_asset_url(cls, url: str) -> bool:
        """
        Return True for bundled static UI chrome (e.g. /dvwa/images/*.png,
        /static/img/*, /assets/images/*, /icons/*, /themes/*, favicon.ico)
        that cannot be overwritten by user upload endpoints.
        """
        parsed = urlparse(url)
        if parsed.query:
            return False
        path = parsed.path.lower()
        if cls._is_user_storage_path(url) or any(s in path for s in ("/download/", "/export/")):
            return False
        if any(seg in path for seg in cls._STATIC_UI_SEGMENTS):
            return True
        base = path.rsplit("/", 1)[-1]
        if base.startswith(("favicon.", "apple-touch-icon")) or base == "robots.txt":
            return True
        return False

    def _is_endpoint_upload_correlated(
        self,
        ep_url: str,
        upload_endpoints: list[UploadEndpoint],
        upload_api_routes: set[str],
        has_server_ingress: bool,
    ) -> bool:
        """
        Verify whether a candidate sink endpoint plausibly receives content from
        an observed upload or binary API ingestion source.
        """
        if not has_server_ingress:
            return False
        ep_origin = self._origin(ep_url)
        ep_host = (urlparse(ep_url).hostname or "").lower()
        ep_path = urlparse(ep_url).path.rstrip("/").lower() or "/"

        if self._is_user_storage_path(ep_url):
            return True

        for up in upload_endpoints:
            if self._origin(up.url) != ep_origin and self._origin(up.source_page) != ep_origin:
                continue
            up_path = urlparse(up.url).path.rstrip("/").lower() or "/"
            if up_path != "/" and (ep_path == up_path or ep_path.startswith(up_path + "/")):
                return True
        return False

    def _inspect_asset_headers(
        self,
        url: str,
        crawled_by_url: dict[str, "PageInfo"],
    ) -> Optional[tuple[int, dict[str, str]]]:
        """Return (status_code, headers_lc) from crawl cache or a lightweight HEAD probe."""
        cached = crawled_by_url.get(url)
        if cached is not None:
            return cached.status_code, cached.response_headers
        if not self.opts.probe_common_paths:
            return None
        try:
            r = self._session.head(
                url,
                timeout=self.opts.probe_timeout,
                allow_redirects=True,
                verify=self._get_verify_target(),
            )
            return int(r.status_code), {k.lower(): v for k, v in r.headers.items()}
        except Exception:
            return None

    def _refine_surface_with_correlation(
        self,
        surface: ContentSurface,
        page_url: str,
        upload_endpoints: list[UploadEndpoint],
        api_ingestion_pages: set[str],
        upload_api_routes: set[str],
        has_server_ingress: bool,
        crawled_by_url: dict[str, "PageInfo"],
    ) -> Optional[ContentSurface]:
        """
        Verify endpoint response headers and per-surface source-sink correlation
        so unrelated static assets are never labeled as active delivery chains.
        """
        eps = list(surface.endpoints or ([surface.url] if surface.url else []))

        # Verify actual headers for media_serving / download_serve when available
        if surface.category in ("media_serving", "download_serve") and eps:
            kept: list[str] = []
            for idx, ep in enumerate(eps):
                info = self._inspect_asset_headers(ep, crawled_by_url) if idx < 5 else (
                    (crawled_by_url[ep].status_code, crawled_by_url[ep].response_headers)
                    if ep in crawled_by_url else None
                )
                if info is not None:
                    st, hdrs = info
                    if st in (404, 410) and ep in crawled_by_url:
                        continue
                    if st in (200, 201):
                        ct = hdrs.get("content-type", "").lower()
                        cd = hdrs.get("content-disposition", "").lower()
                        ep_nosniff = "nosniff" in hdrs.get("x-content-type-options", "").lower()
                        if surface.category == "download_serve":
                            if "attachment" in cd:
                                continue
                            if "text/html" in ct and not self._is_user_storage_path(ep):
                                continue
                        if surface.category == "media_serving" and ep_nosniff and "image/" in ct and "svg" not in ct:
                            continue
                kept.append(ep)
            if not kept:
                return None
            surface.endpoints = kept
            surface.url = kept[0]

        if surface.exploitability != "active":
            return surface

        if surface.category in ("api_ingestion", "param_reflection", "doc_processing"):
            return surface

        if surface.category == "svg_serving":
            ev_low = surface.evidence.lower()
            if "upload" in ev_low:
                return surface

        if surface.category not in ("media_serving", "download_serve", "content_embed", "svg_serving"):
            return surface

        upload_pages = {up.source_page for up in upload_endpoints if up.source_page} | {up.url for up in upload_endpoints}
        same_page_ingress = (page_url in upload_pages) or (page_url in api_ingestion_pages)
        if same_page_ingress:
            return surface

        correlated_eps = [
            ep for ep in (surface.endpoints or [surface.url])
            if self._is_endpoint_upload_correlated(ep, upload_endpoints, upload_api_routes, has_server_ingress)
        ]
        if correlated_eps:
            surface.endpoints = correlated_eps
            surface.url = correlated_eps[0]
            return surface

        # No correlated upload path -> downgrade to latent instead of false Active Delivery
        surface.exploitability = "latent"
        if surface.category == "media_serving":
            surface.label = "Inline Media Serving (Latent Supply-Chain Vector)"
            surface.severity = "medium"
            surface.risk_note = (
                "Same-origin media served without X-Content-Type-Options: nosniff, but no upload or "
                "ingestion endpoint maps to this asset path. Delivery requires supply-chain poisoning."
            )
            surface.delivery_chain = "Git Commit / Asset Supply Chain → CDN Build Deploy → Media Direct URL Access → Browser MIME Confusion XSS"
        elif surface.category == "download_serve":
            surface.label = "File Download / Serve Endpoint (Latent Supply-Chain)"
            surface.severity = "medium"
            surface.risk_note = (
                "File download/serve endpoint lacks attachment disposition, but no correlated upload "
                "source maps to this path."
            )
            surface.delivery_chain = "Asset Bundled in Repository → Served via Download Route without C-D: attachment → Inline Browser Rendering"
        elif surface.category == "content_embed":
            surface.label = "Same-Origin Content Embedding (Latent Supply-Chain)"
            surface.severity = "low"
            surface.delivery_chain = "Asset Repository Injection → Unsandboxed Embedding → Same-Origin Execution"
        elif surface.category == "svg_serving":
            surface.label = "SVG Vector Asset Endpoint (Latent Supply-Chain)"
            if surface.severity == "high":
                surface.severity = "medium"
        return surface

    # ── Internal: Content surface analysis ────────────────────────────────────

    def _detect_content_surfaces(
        self,
        html: str,
        page_url: str,
        headers: dict[str, str],
        origin: str,
        has_ingress: bool = True,
    ) -> list[ContentSurface]:
        """
        Analyse an HTML page body for content processing surfaces that
        represent polyglot attack vectors beyond traditional upload forms.
        Applies Source-Sink correlation to differentiate Active exploit chains
        from Latent / Supply-Chain pre-conditions.
        """
        if not _BS4_OK:
            return []

        surfaces: list[ContentSurface] = []
        nosniff = "nosniff" in headers.get("x-content-type-options", "").lower()

        try:
            soup = BeautifulSoup(html, "html.parser")
            html_lower = html.lower()

            # ── 1. Media serving (img / video / audio) without nosniff ────────
            media_tags = soup.find_all(["img", "video", "audio", "source", "picture"])
            same_origin_media = []
            media_endpoints = []
            for tag in media_tags:
                src = tag.get("src") or tag.get("srcset") or ""
                if src:
                    abs_src = urljoin(page_url, str(src).split(",")[0].strip().split(" ")[0])
                    if self._origin(abs_src) == origin and not self._is_static_ui_asset_url(abs_src):
                        same_origin_media.append(tag.name + ": " + str(src)[:60])
                        if abs_src not in media_endpoints:
                            media_endpoints.append(abs_src)
            if same_origin_media and not nosniff:
                if has_ingress:
                    surfaces.append(ContentSurface(
                        category="media_serving",
                        label="Inline Media Serving (Active Delivery Chain)",
                        url=media_endpoints[0] if media_endpoints else page_url,
                        evidence=f"{len(media_endpoints)} media item(s) without nosniff: {same_origin_media[0]}",
                        risk_note=(
                            "Same-origin images/media served without X-Content-Type-Options: nosniff. "
                            "ACTIVE VECTOR: Target has verified upload/ingestion endpoint(s) — an uploaded polyglot "
                            "image (PNG/JPEG+HTML) is served with image Content-Type, triggering browser "
                            "MIME-sniffing to execute embedded JavaScript within the origin."
                        ),
                        severity="high",
                        cve_ref="CWE-430 (MIME Confusion / XSS)",
                        endpoints=media_endpoints,
                        exploitability="active",
                        delivery_chain="Direct HTTP Upload / API → Server Storage → Media Served without nosniff → Browser MIME Confusion XSS",
                    ))
                else:
                    surfaces.append(ContentSurface(
                        category="media_serving",
                        label="Inline Media Serving (Latent Supply-Chain Vector)",
                        url=media_endpoints[0] if media_endpoints else page_url,
                        evidence=f"{len(media_endpoints)} media item(s) without nosniff: {same_origin_media[0]}",
                        risk_note=(
                            "Same-origin images/media served without X-Content-Type-Options: nosniff. "
                            "LATENT VECTOR: Target is an immutable static site with 0 upload or API ingestion endpoints. "
                            "Direct external HTTP upload is blocked. Delivery requires: (1) Asset Supply-Chain Poisoning "
                            "(committing a polyglot asset into the Git repository or CDN build pipeline), or (2) Client-Side "
                            "Reflection if user-controlled parameters dynamically load media."
                        ),
                        severity="medium",
                        cve_ref="CWE-430 (MIME Confusion / XSS)",
                        endpoints=media_endpoints,
                        exploitability="latent",
                        delivery_chain="Git Commit / Asset Supply Chain → CDN Build Deploy → Media Direct URL Access → Browser MIME Confusion XSS",
                    ))

            # ── 2. Document processing indicators (script/meta context only) ──
            doc_indicators = {
                "pdf.js":          ("PDF.js client-side renderer", "pdfminer / pdf.js"),
                "pdf.worker":      ("PDF.js worker pipeline", "pdf.js"),
                "pdfminer":        ("pdfminer.six server-side PDF parser", "pdfminer.six"),
                "pdfplumber":      ("pdfplumber PDF parser", "pdfplumber"),
                "markitdown":      ("MarkItDown document converter", "markitdown"),
                "ghostscript":     ("Ghostscript PDF/PS processor", "Ghostscript"),
                "libreoffice":     ("LibreOffice document converter", "LibreOffice"),
                "pandoc":          ("Pandoc document converter", "Pandoc"),
                "python-docx":     ("DOCX/Office document processing", "python-docx"),
                "mammoth":         ("Mammoth DOCX converter", "mammoth"),
                "textract":        ("AWS Textract document AI", "Textract"),
                "apache tika":     ("Apache Tika document parser", "Apache Tika"),
                "pdfkit":          ("pdfkit/wkhtmltopdf renderer", "pdfkit"),
                "weasyprint":      ("WeasyPrint HTML→PDF renderer", "WeasyPrint"),
                "html2pdf":        ("html2pdf renderer", "html2pdf"),
                "jspdf":           ("jsPDF client-side PDF", "jsPDF"),
                "pdfmake":         ("pdfmake client-side PDF", "pdfmake"),
            }
            script_src_corpus = " ".join(
                str(s_tag.get("src", "")) for s_tag in soup.find_all("script", src=True)
            ).lower()
            meta_corpus = " ".join(
                str(m_tag.get("content", "")) for m_tag in soup.find_all("meta")
            ).lower()
            sig_info = self._analyze_script_signals(html, page_url)
            doc_search_corpus = f"{script_src_corpus} {sig_info['script_lower']} {meta_corpus}"
            for token, (desc, lib_name) in doc_indicators.items():
                if token in doc_search_corpus:
                    cve = "CVE-2025-64512" if any(p in token for p in ("pdfminer", "pdf")) else "CWE-434 (Parser Differential)"
                    doc_endpoints = [page_url]
                    for s_tag in soup.find_all("script", src=True):
                        s_src = s_tag["src"]
                        if token in s_src.lower():
                            doc_endpoints.append(urljoin(page_url, s_src))
                    doc_endpoints = list(dict.fromkeys(doc_endpoints))
                    if has_ingress:
                        surfaces.append(ContentSurface(
                            category="doc_processing",
                            label=f"Document Processing Pipeline ({lib_name}) [Active]",
                            url=page_url,
                            evidence=f"Library indicator: '{token}' found in page source",
                            risk_note=(
                                f"{desc} detected. Applications using {lib_name} to parse "
                                "user-supplied files are vulnerable to polyglot-based parser "
                                "differential attacks — a file valid as GZIP+PDF can embed "
                                "malicious pickled payloads (ref: CVE-2025-64512 pattern). "
                                "Active ingress routes allow direct document submission."
                            ),
                            severity="high",
                            cve_ref=cve,
                            endpoints=doc_endpoints,
                            exploitability="active",
                            delivery_chain="Document Ingestion (Upload/API) → Parser Pipeline (pdfminer/etc.) → GZIP/Pickle Deserialization RCE",
                        ))
                    else:
                        surfaces.append(ContentSurface(
                            category="doc_processing",
                            label=f"Document Processing Pipeline ({lib_name}) [Supply-Chain]",
                            url=page_url,
                            evidence=f"Library indicator: '{token}' found in page source",
                            risk_note=(
                                f"{desc} detected on static target without upload forms. "
                                "LATENT VECTOR: Direct document upload is unavailable. Exploitation requires "
                                "pre-packaged document ingestion via asset repository, build artifacts, or "
                                "client-side document loading."
                            ),
                            severity="medium",
                            cve_ref=cve,
                            endpoints=doc_endpoints,
                            exploitability="latent",
                            delivery_chain="Static Document / Asset Bundled in Repository → Client/Build Pipeline Parser Differential",
                        ))
                    break  # one doc_processing surface per page

            # ── 3. Content embedding (iframe / object / embed) ────────────────
            embed_tags = soup.find_all(["iframe", "object", "embed"])
            same_origin_embeds = []
            embed_endpoints = []
            for tag in embed_tags:
                if tag.name == "iframe" and tag.has_attr("sandbox"):
                    sb_val = str(tag.get("sandbox") or "").lower()
                    if not ("allow-scripts" in sb_val and "allow-same-origin" in sb_val):
                        continue
                src = tag.get("src") or tag.get("data") or ""
                if src:
                    abs_src = urljoin(page_url, str(src))
                    if self._origin(abs_src) == origin and not self._is_static_ui_asset_url(abs_src):
                        same_origin_embeds.append(tag.name + ": " + str(src)[:60])
                        if abs_src not in embed_endpoints:
                            embed_endpoints.append(abs_src)
            if same_origin_embeds:
                if has_ingress:
                    surfaces.append(ContentSurface(
                        category="content_embed",
                        label="Same-Origin Content Embedding (Active)",
                        url=embed_endpoints[0] if embed_endpoints else page_url,
                        evidence=f"{len(embed_endpoints)} embedded resource(s): {same_origin_embeds[0]}",
                        risk_note=(
                            "Same-origin <iframe>, <object> or <embed> tag found loading content "
                            "without sandboxing. A polyglot file (e.g. PDF+HTML) served through this "
                            "embedding point executes its HTML/JS payload within the page origin, "
                            "bypassing same-origin restrictions."
                        ),
                        severity="medium",
                        cve_ref="CWE-1021 / CWE-79",
                        endpoints=embed_endpoints,
                        exploitability="active",
                        delivery_chain="User Content Upload → iframe/object/embed Rendering → Same-Origin Script Execution",
                    ))
                else:
                    surfaces.append(ContentSurface(
                        category="content_embed",
                        label="Same-Origin Content Embedding (Latent Supply-Chain)",
                        url=embed_endpoints[0] if embed_endpoints else page_url,
                        evidence=f"{len(embed_endpoints)} embedded resource(s): {same_origin_embeds[0]}",
                        risk_note=(
                            "Same-origin embedding tag without sandboxing. LATENT VECTOR: No upload endpoints "
                            "exist to inject dynamic files. Delivery relies on repository asset replacement "
                            "or external cross-origin embedding."
                        ),
                        severity="low",
                        cve_ref="CWE-1021 / CWE-79",
                        endpoints=embed_endpoints,
                        exploitability="latent",
                        delivery_chain="Asset Repository Injection → Unsandboxed Embedding → Same-Origin Execution",
                    ))

            # ── 4. API ingestion (verified JS binary/file upload, never plain HTML forms) ─
            matched_api = sig_info["matched_api"]
            if matched_api:
                raw_api_routes = sig_info.get("upload_api_routes") or sig_info["explicit_api_routes"]
                api_endpoints = [
                    urljoin(page_url, r_path) for r_path in raw_api_routes
                ]
                if not api_endpoints:
                    api_endpoints = [page_url]
                first_pat, first_desc = matched_api[0]
                surfaces.append(ContentSurface(
                    category="api_ingestion",
                    label="API Binary Ingestion Endpoint",
                    url=api_endpoints[0],
                    evidence=f"{first_desc} (pattern: '{first_pat}')",
                    risk_note=(
                        "JavaScript source indicates binary file ingestion through a "
                        "non-form API path. These endpoints often lack the MIME validation "
                        "applied to traditional form uploads — polyglot payloads submitted "
                        "as raw binary or base64 bypass file-type checks applied only "
                        "at the HTML form layer."
                    ),
                    severity="medium",
                    cve_ref="CWE-434 (Unrestricted Ingestion)",
                    endpoints=api_endpoints,
                    exploitability="active",
                    delivery_chain="Direct HTTP API Request (JSON/FormData/Binary) → Direct Payload Ingestion",
                ))

            # ── 5. Cloud storage references ───────────────────────────────────
            cloud_patterns = [
                ("s3.amazonaws.com",       "AWS S3 bucket URL"),
                ("storage.googleapis.com", "Google Cloud Storage URL"),
                ("blob.core.windows.net",  "Azure Blob Storage URL"),
                ("cloudfront.net",         "AWS CloudFront CDN"),
                ("r2.dev",                 "Cloudflare R2 storage"),
                ("cdn.jsdelivr.net",       "jsDelivr CDN"),
                ("digitaloceanspaces.com", "DigitalOcean Spaces"),
                ("backblazeb2.com",        "Backblaze B2 storage"),
            ]
            for pattern, desc in cloud_patterns:
                if pattern in html_lower:
                    cloud_endpoints = []
                    urls_found = re.findall(rf"https?://[^\s'\"<>()]*{re.escape(pattern)}[^\s'\"<>()]*", html, re.IGNORECASE)
                    for u in urls_found:
                        # Ignore standard frontend CSS library stylesheet CDN links (e.g. Bootstrap CSS on jsDelivr)
                        if pattern == "cdn.jsdelivr.net" and re.search(r"/npm/(?:bootstrap|tailwindcss|@fortawesome|font-awesome)[^'\"]*\.css", u, re.IGNORECASE):
                            continue
                        if u not in cloud_endpoints:
                            cloud_endpoints.append(u)
                    if not cloud_endpoints:
                        continue
                    surfaces.append(ContentSurface(
                        category="cloud_storage",
                        label=f"Cloud Storage Content ({desc})",
                        url=cloud_endpoints[0],
                        evidence=f"{desc} URL referenced in page source",
                        risk_note=(
                            f"{desc} detected. Files stored in cloud buckets and served "
                            "via CDN typically bypass server-side content validation — the "
                            "cloud storage layer stores objects verbatim. A polyglot uploaded "
                            "to the bucket is served as-is; if the CDN does not enforce "
                            "Content-Type or Content-Disposition headers, browsers will "
                            "execute the embedded payload."
                        ),
                        severity="medium",
                        cve_ref="CWE-829 (Cloud/CDN Ingestion)",
                        endpoints=cloud_endpoints,
                        exploitability="latent",
                        delivery_chain="Direct S3/GCS Upload or Bucket Write Access → CDN Distribution → Unvalidated Asset Ingestion",
                    ))
                    break  # one cloud_storage surface per page

            # ── 6. Download/serve routes without Content-Disposition: attachment ─
            download_links = []
            for tag in soup.find_all("a", href=True):
                href = str(tag.get("href", "")).lower()
                if any(p in href for p in ["/download", "/export", "/files/", "/media/", "/uploads/", "/attachments/"]):
                    abs_href = urljoin(page_url, tag["href"])
                    href_path = urlparse(abs_href).path.lower()
                    if (
                        self._origin(abs_href) == origin
                        and not self._is_static_ui_asset_url(abs_href)
                        and not href_path.endswith(self._STATIC_BUNDLE_EXTS)
                        and abs_href not in download_links
                    ):
                        download_links.append(abs_href)
            if download_links:
                if has_ingress:
                    surfaces.append(ContentSurface(
                        category="download_serve",
                        label="File Download / Serve Endpoint (Active Delivery)",
                        url=download_links[0],
                        evidence=f"{len(download_links)} download link(s): {download_links[0][:80]}",
                        risk_note=(
                            "File download/serve endpoints detected. If responses lack "
                            "'Content-Disposition: attachment', the browser renders the file "
                            "inline. ACTIVE: Combined with upload endpoints, a polyglot uploaded "
                            "and served here executes its embedded script payload within the site's origin."
                        ),
                        severity="high",
                        cve_ref="CWE-430 (Inline File Execution)",
                        endpoints=download_links,
                        exploitability="active",
                        delivery_chain="File Upload → File Served via /download without C-D: attachment → Inline Browser Rendering",
                    ))
                else:
                    surfaces.append(ContentSurface(
                        category="download_serve",
                        label="File Download / Serve Endpoint (Latent Supply-Chain)",
                        url=download_links[0],
                        evidence=f"{len(download_links)} download link(s): {download_links[0][:80]}",
                        risk_note=(
                            "File download/serve endpoints detected without attachment disposition. "
                            "LATENT: In the absence of upload forms, exploitation requires asset "
                            "substitution in the repository/CDN."
                        ),
                        severity="medium",
                        cve_ref="CWE-430 (Inline File Execution)",
                        endpoints=download_links,
                        exploitability="latent",
                        delivery_chain="Asset Bundled in Repository → Served via Download Route without C-D: attachment → Inline Browser Rendering",
                    ))


            # ── 7. SVG upload / active browsing-context serving surfaces ──────
            # Note: <img> tags suppress SVG scripts by browser design; only
            # <object>, <embed>, <iframe>, or SVG upload inputs create CWE-506/XSS risk.
            active_svg_embeds = []
            for _tag in soup.find_all(["object", "embed", "iframe"]):
                _src = str(_tag.get("src", "") or _tag.get("data", ""))
                if _src.lower().endswith(".svg") or "image/svg" in _src.lower():
                    _abs_src = urljoin(page_url, _src)
                    if _abs_src not in active_svg_embeds:
                        active_svg_embeds.append(_abs_src)
            svg_upload_forms = [
                _f for _f in soup.find_all("form")
                if any(
                    "svg" in str(_inp.get("accept", "")).lower() or
                    "image" in str(_inp.get("accept", "")).lower()
                    for _inp in _f.find_all("input", {"type": "file"})
                )
            ]
            has_svg_upload = len(svg_upload_forms) > 0
            _avatar_pats = ["avatar", "logo", "icon", "profile", "picture", "photo"]
            has_avatar_upload = any(
                any(_ap in str(_inp.get("name", "")).lower() or _ap in str(_inp.get("id", "")).lower()
                    for _ap in _avatar_pats)
                for _f in soup.find_all("form")
                for _inp in _f.find_all("input", {"type": "file"})
            )
            if active_svg_embeds or has_svg_upload or has_avatar_upload:
                _csp_header = headers.get("content-security-policy", "")
                _script_blocked = "script-src" in _csp_header.lower() and "'none'" in _csp_header
                _svg_severity = "medium" if _script_blocked else "high"
                _svg_evidence = []
                if active_svg_embeds:
                    _svg_evidence.append(f"{len(active_svg_embeds)} SVG browsing-context embed(s) (<object>/<embed>/<iframe>)")
                if has_svg_upload:
                    _svg_evidence.append("file upload form accepting images (SVG capable)")
                if has_avatar_upload:
                    _svg_evidence.append("avatar/profile image upload field detected")
                if active_svg_embeds:
                    _svg_eps = active_svg_embeds
                else:
                    js_up = sig_info.get("upload_api_routes") or []
                    candidate_forms = svg_upload_forms or [
                        _f for _f in soup.find_all("form")
                        if any(
                            any(_ap in str(_inp.get("name", "")).lower() or _ap in str(_inp.get("id", "")).lower()
                                for _ap in _avatar_pats)
                            for _inp in _f.find_all("input", {"type": "file"})
                        )
                    ]
                    form_eps = []
                    for _f in candidate_forms:
                        _act = (_f.get("action", "") or "").strip()
                        if _act:
                            form_eps.append(urljoin(page_url, _act))
                        elif js_up:
                            form_eps.append(urljoin(page_url, js_up[0]))
                    _svg_eps = list(dict.fromkeys(form_eps)) if form_eps else [page_url]
                _is_active_svg = has_svg_upload or has_avatar_upload or (len(active_svg_embeds) > 0 and has_ingress)
                surfaces.append(ContentSurface(
                    category="svg_serving",
                    label="SVG Vector Asset Endpoint (CWE-506 Embedded Script Surface)",
                    url=_svg_eps[0],
                    evidence="; ".join(_svg_evidence),
                    risk_note=(
                        "SVG (Scalable Vector Graphics) is an XML-based vector format that natively "
                        "supports <script> elements and event-handler attributes (onload, onerror) "
                        "per the W3C SVG specification (CWE-506: Embedded Malicious Code). CRITICAL DISTINCTION "
                        "from raster images: PNG/JPEG/GIF are binary pixel matrices decoded in an isolated "
                        "image pipeline where scripting is impossible. When an untrusted SVG is served via "
                        "<object>, <embed>, <iframe>, or direct URL navigation without CSP (script-src 'none'), "
                        "embedded <script> and onload= handlers execute in the serving origin (Stored/Reflected XSS)."
                    ),
                    severity=_svg_severity,
                    cve_ref="CWE-506 / CWE-79 (SVG Embedded Scripting XSS)",
                    endpoints=_svg_eps,
                    exploitability="active" if _is_active_svg else "latent",
                    delivery_chain=(
                        "SVG with Embedded <script>/onload= (CWE-506, bypasses binary magic-byte filter) "
                        "-> Served via <object>/<embed>/<iframe> or direct URL "
                        "-> Browser builds SVG DOM -> Script executes in origin (Stored/Reflected XSS)"
                    ),
                ))


            # ── 8. Client-side parameter reflection (URLSearchParams -> DOM Sink) ─
            if sig_info["has_param_reflection"]:
                script_l = sig_info["script_lower"]
                param_names = []
                for m in re.finditer(r"params\.get\(['\"]([a-zA-Z0-9_\-]+)['\"]\)", script_l):
                    param_names.append(m.group(1))
                if not param_names:
                    for m in re.finditer(r"searchparams\.get\(['\"]([a-zA-Z0-9_\-]+)['\"]\)", script_l):
                        param_names.append(m.group(1))
                if not param_names:
                    param_names = ["preview"]

                unique_params = list(dict.fromkeys(param_names))
                param_eps = [f"{page_url}?{p}=" for p in unique_params]
                surfaces.append(ContentSurface(
                    category="param_reflection",
                    label="Client-Side Parameter Reflection (DOM Media/Object Viewer)",
                    url=param_eps[0],
                    evidence=f"URL query parameters ({', '.join(unique_params)}) dynamically loaded into DOM browsing sink (<object>/<embed>/<iframe>)",
                    risk_note=(
                        f"Client-side script parses query parameter(s) (?{', '.join(unique_params)}=) "
                        "and renders the target resource into a DOM browsing context (<object>, <embed>, or <iframe>). "
                        "ACTIVE EXPLOIT VECTOR: Without restrictive CSP or origin sandboxing, passing a weaponized SVG "
                        "(CWE-506) or inline document via ?{unique_params[0]}= executes embedded JavaScript in the origin."
                    ),
                    severity="high" if not nosniff else "medium",
                    cve_ref="CWE-506 / CWE-79 (DOM Object Reflection XSS)",
                    endpoints=param_eps,
                    exploitability="active",
                    delivery_chain=f"Malicious Link (?{unique_params[0]}=payload.svg) → Client DOM Parsing (URLSearchParams) → <object> Embedding → Embedded Script XSS",
                ))

        except Exception:
            pass

        return surfaces

    def _detect_content_surfaces_from_headers(
        self, url: str, headers: dict[str, str], has_ingress: bool = True
    ) -> list[ContentSurface]:
        """
        Detect content processing surfaces from HTTP response headers alone
        (used for non-HTML endpoints such as file serving routes, APIs).
        """
        surfaces: list[ContentSurface] = []
        path = urlparse(url).path.lower()
        ct = headers.get("content-type", "").lower()
        cd = headers.get("content-disposition", "").lower()

        # File served inline (no Content-Disposition: attachment) with a parseable MIME
        inline_mimes = ["image/", "application/pdf", "application/zip",
                        "application/octet-stream", "application/x-php"]
        nosniff = "nosniff" in headers.get("x-content-type-options", "").lower()
        if any(m in ct for m in inline_mimes) and "attachment" not in cd:
            if "image/" in ct and "svg" not in ct and nosniff:
                return surfaces
            user_paths = ["/upload", "/uploads", "/hackable/uploads", "/files", "/media",
                          "/download", "/export", "/content", "/storage", "/attachments", "/user"]
            if any(p in path for p in user_paths) and not self._is_static_ui_asset_url(url):
                if has_ingress:
                    surfaces.append(ContentSurface(
                        category="download_serve",
                        label="Inline File Serving (Active Delivery)",
                        url=url,
                        evidence=f"Content-Type: {ct} served without attachment disposition",
                        risk_note=(
                            "A file endpoint serves content inline without forcing browser download. "
                            "If a polyglot file (e.g. PNG+HTML) reaches this endpoint, the browser "
                            "may render it as HTML, executing the embedded payload within the origin."
                        ),
                        severity="high",
                        cve_ref="CWE-430 (Inline Execution)",
                        endpoints=[url],
                        exploitability="active",
                        delivery_chain="File Upload → Direct File URL Access → Browser Inline Execution",
                    ))
                else:
                    surfaces.append(ContentSurface(
                        category="download_serve",
                        label="Inline File Serving (Latent Supply-Chain)",
                        url=url,
                        evidence=f"Content-Type: {ct} served without attachment disposition",
                        risk_note=(
                            "A file endpoint serves content inline without forcing browser download. "
                            "LATENT: In the absence of upload endpoints, exploitation requires asset "
                            "poisoning in repository or CDN."
                        ),
                        severity="medium",
                        cve_ref="CWE-430 (Inline Execution)",
                        endpoints=[url],
                        exploitability="latent",
                        delivery_chain="Pre-existing Static Asset on Host → Direct File URL Access → Browser Inline Execution",
                    ))

        # API endpoint accepting or returning binary
        api_paths = ["/api/", "/v1/", "/v2/", "/graphql", "/rpc"]
        if any(p in path for p in api_paths) and "json" not in ct:
            if "multipart" in ct or "octet-stream" in ct or "form" in ct:
                surfaces.append(ContentSurface(
                    category="api_ingestion",
                    label="API Endpoint Accepting Binary Data",
                    url=url,
                    evidence=f"Content-Type: {ct} on API path {path}",
                    risk_note=(
                        "An API endpoint handles binary/multipart content. API-layer "
                        "file ingestion often skips the MIME validation applied at the "
                        "HTML form level — polyglots submitted as raw binary or in a "
                        "multipart field may bypass content-type checks entirely."
                    ),
                    severity="medium",
                    cve_ref="CWE-434 (API Binary Bypass)",
                    endpoints=[url],
                    exploitability="active",
                    delivery_chain="Direct API Call → Binary Ingestion Bypass",
                ))

        return surfaces

    # ── Helpers ────────────────────────────────────────────────────────────────

    @staticmethod
    def _origin(url: str) -> str:
        p = urlparse(url)
        return f"{p.scheme}://{p.netloc}"

    def _load_signatures(self) -> dict:
        try:
            return json.loads(self._SIGNATURES_PATH.read_text(encoding="utf-8"))
        except Exception as exc:
            raise RuntimeError(
                f"Cannot load fingerprint signatures: {self._SIGNATURES_PATH}\n{exc}"
            ) from exc
