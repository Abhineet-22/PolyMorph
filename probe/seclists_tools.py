"""
seclists_tools.py
=================
Unfiltered SecLists browser, DNS subdomain fuzzer, soft-404-calibrated directory
fuzzer, raw HTTP inspector, and post-fuzzing deep recon (banner grabbing, TLS
certificate inspection, and OS detection).

Designed to be called directly as tools by a local Ollama ReAct agent (without
pre-filtering facts) or by deterministic fallback orchestration.
"""

from __future__ import annotations

import ipaddress
import re
import socket
import ssl
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
import difflib
from pathlib import Path
from typing import Any, Optional
from urllib.parse import urljoin, urlparse

try:
    import requests
    _REQUESTS_OK = True
except ImportError:
    _REQUESTS_OK = False

try:
    from bs4 import BeautifulSoup
    _BS4_OK = True
except ImportError:
    _BS4_OK = False


# ─────────────────────────────────────────────────────────────────────────────
# SecLists workspace locator & raw directory browser
# ─────────────────────────────────────────────────────────────────────────────

def find_seclists_root(custom_root: Optional[str | Path] = None) -> Optional[Path]:
    """Locate SecLists-master directory inside PolyMorph/ or project root."""
    if custom_root:
        p = Path(custom_root)
        if p.is_dir():
            return p.resolve()

    probe_dir = Path(__file__).resolve().parent
    polymorph_dir = probe_dir.parent
    project_root = polymorph_dir.parent

    candidates = [
        polymorph_dir / "SecLists-master",
        polymorph_dir / "SecLists-Master",
        project_root / "SecLists-master",
        project_root / "SecLists-Master",
    ]
    for cand in candidates:
        if cand.is_dir():
            return cand.resolve()
    return None


class SecListsWorkspace:
    """Safe, unfiltered directory browser and reader for local SecLists-master."""

    def __init__(self, root: Optional[str | Path] = None) -> None:
        self.root = find_seclists_root(root)

    @property
    def available(self) -> bool:
        return self.root is not None and self.root.is_dir()

    def resolve_wordlist(self, wordlist_path: str) -> Path:
        """
        Resolve a relative SecLists path safely (blocks path traversal outside root).
        Accepts paths with or without leading 'SecLists-master/' or 'Discovery/'.
        """
        if not self.available or self.root is None:
            raise FileNotFoundError("SecLists-master directory not found.")

        rel = wordlist_path.replace("\\", "/").strip().lstrip("/")
        for prefix in ("SecLists-master/", "SecLists-Master/", "PolyMorph/SecLists-master/"):
            if rel.startswith(prefix):
                rel = rel[len(prefix):]

        candidates = [
            (self.root / rel).resolve(),
            (self.root / "Discovery" / rel).resolve(),
            (self.root / "Discovery" / "Web-Content" / rel).resolve(),
            (self.root / "Discovery" / "DNS" / rel).resolve(),
        ]
        root_resolved = self.root.resolve()
        for cand in candidates:
            try:
                cand.relative_to(root_resolved)
            except ValueError:
                continue
            if cand.is_file():
                return cand

        raise FileNotFoundError(f"Wordlist not found inside SecLists-master: {wordlist_path}")

    def list_seclists(self, subpath: str = "Discovery", max_items: int = 120) -> dict[str, Any]:
        """
        List subdirectories and .txt wordlists inside SecLists-master/<subpath>
        with exact relative paths, byte sizes, and fast line counts.
        """
        if not self.available or self.root is None:
            return {
                "available": False,
                "error": "SecLists-master directory not found in project.",
                "directories": [],
                "files": [],
            }

        clean = subpath.replace("\\", "/").strip().strip("/")
        for prefix in ("SecLists-master/", "SecLists-Master/"):
            if clean.startswith(prefix):
                clean = clean[len(prefix):]

        target_dir = (self.root / clean).resolve() if clean else self.root.resolve()
        try:
            target_dir.relative_to(self.root.resolve())
        except ValueError:
            return {"available": True, "error": "Invalid subpath outside SecLists-master."}

        if not target_dir.is_dir():
            return {
                "available": True,
                "subpath": clean,
                "error": f"Directory not found: {clean}",
                "directories": [],
                "files": [],
            }

        dirs: list[str] = []
        files: list[dict[str, Any]] = []
        for entry in sorted(target_dir.iterdir(), key=lambda p: (not p.is_dir(), p.name.lower())):
            rel = entry.relative_to(self.root).as_posix()
            if entry.is_dir():
                if not entry.name.startswith("."):
                    dirs.append(rel)
            elif entry.is_file() and entry.suffix.lower() in (".txt", ".lst"):
                size_bytes = entry.stat().st_size
                line_count = _fast_line_count(entry) if size_bytes <= 25_000_000 else None
                files.append({
                    "path": rel,
                    "size_bytes": size_bytes,
                    "lines": line_count,
                })
                if len(files) >= max_items:
                    break

        return {
            "available": True,
            "subpath": clean or ".",
            "directories": dirs[:60],
            "files": files,
            "truncated": len(files) >= max_items,
        }

    def read_wordlist_entries(self, wordlist_path: str, max_entries: int = 1500) -> tuple[Path, list[str]]:
        """Stream up to `max_entries` clean, unique entries from a SecLists wordlist."""
        wl_file = self.resolve_wordlist(wordlist_path)
        entries: list[str] = []
        seen: set[str] = set()
        limit = max(1, min(int(max_entries), 25000))
        with wl_file.open("r", encoding="utf-8", errors="ignore") as fh:
            for raw in fh:
                line = raw.strip()
                if not line or line.startswith("#"):
                    continue
                if line not in seen:
                    seen.add(line)
                    entries.append(line)
                if len(entries) >= limit:
                    break
        return wl_file, entries

    def discover_wordlists(self, category_subdir: str = "Discovery/Web-Content") -> list[dict[str, Any]]:
        """Return a flat list of available wordlists under a Discovery subtree."""
        if not self.available or self.root is None:
            return []
        base = (self.root / category_subdir).resolve()
        if not base.is_dir():
            return []
        items: list[dict[str, Any]] = []
        for p in sorted(base.rglob("*.txt")):
            if any(part.startswith(".") for part in p.parts):
                continue
            items.append({
                "path": p.relative_to(self.root).as_posix(),
                "name": p.name.lower(),
                "size_bytes": p.stat().st_size,
            })
        return items


def _fast_line_count(path: Path) -> int:
    count = 0
    with path.open("rb") as fh:
        while chunk := fh.read(65536):
            count += chunk.count(b"\n")
    return count


# ─────────────────────────────────────────────────────────────────────────────
# Raw target inspector (unfiltered headers, robots, sitemap, raw HTML snippets)
# ─────────────────────────────────────────────────────────────────────────────

def inspect_target_raw(
    url: str,
    session: Any = None,
    verify_tls: bool | str = True,
    timeout: int = 8,
    html_char_limit: int = 12000,
) -> dict[str, Any]:
    """
    Perform raw HTTP inspection on a URL, returning unfiltered HTTP headers,
    cookies, /robots.txt, /sitemap.xml (if present), and raw HTML up to a safe cap.
    """
    if not _REQUESTS_OK:
        return {"error": "requests library not installed"}
    sess = session or requests.Session()
    clean_url = url.rstrip("/")
    parsed = urlparse(clean_url)
    origin = f"{parsed.scheme}://{parsed.netloc}"

    out: dict[str, Any] = {
        "requested_url": url,
        "origin": origin,
        "hostname": parsed.hostname or "",
    }
    try:
        r = sess.get(clean_url, timeout=timeout, allow_redirects=True, verify=verify_tls)
        out["status_code"] = r.status_code
        out["final_url"] = r.url
        out["headers"] = dict(r.headers)
        out["cookies"] = [{"name": c.name, "domain": c.domain, "path": c.path} for c in r.cookies]
        body = r.content[:262144].decode("utf-8", errors="replace")
        out["body_length"] = len(r.content)
        out["raw_html_excerpt"] = body[:html_char_limit]
        if _BS4_OK and "html" in r.headers.get("content-type", "").lower():
            soup = BeautifulSoup(body, "html.parser")
            out["title"] = soup.title.get_text(strip=True) if soup.title else ""
            out["forms_raw"] = [str(f)[:1000] for f in soup.find_all("form")[:10]]
            out["scripts_src"] = [str(s.get("src", "")) for s in soup.find_all("script", src=True)[:30]]
            out["links_sample"] = [str(a.get("href", "")) for a in soup.find_all("a", href=True)[:40]]
    except Exception as exc:
        out["error"] = str(exc)
        return out

    # Also grab raw /robots.txt and /sitemap.xml for root inspection
    try:
        r_rob = sess.get(f"{origin}/robots.txt", timeout=min(timeout, 4), verify=verify_tls)
        if r_rob.status_code == 200 and "html" not in r_rob.headers.get("content-type", "").lower():
            out["robots_txt"] = r_rob.text[:4000]
    except Exception:
        pass
    try:
        r_sm = sess.get(f"{origin}/sitemap.xml", timeout=min(timeout, 4), verify=verify_tls)
        if r_sm.status_code == 200 and "xml" in r_sm.headers.get("content-type", "").lower():
            out["sitemap_xml_excerpt"] = r_sm.text[:4000]
    except Exception:
        pass

    return out


# ─────────────────────────────────────────────────────────────────────────────
# DNS subdomain fuzzer (with wildcard calibration)
# ─────────────────────────────────────────────────────────────────────────────

def _is_ip_or_local(host: str) -> bool:
    host_l = (host or "").lower().strip()
    if not host_l or host_l in ("localhost", "127.0.0.1", "::1") or host_l.endswith(".local"):
        return True
    try:
        ipaddress.ip_address(host_l)
        return True
    except ValueError:
        return False


def fuzz_subdomains(
    domain_or_url: str,
    wordlist_path: str,
    workspace: Optional[SecListsWorkspace] = None,
    max_entries: int = 1000,
    workers: int = 30,
    scheme: str = "https",
    cancel_event: Any = None,
) -> dict[str, Any]:
    """
    Enumerate subdomains of a domain via concurrent DNS resolution using a
    SecLists DNS wordlist, calibrated against wildcard DNS records.
    """
    ws = workspace or SecListsWorkspace()
    raw = domain_or_url.strip()
    if "://" in raw:
        parsed = urlparse(raw)
        host = parsed.hostname or ""
        scheme = parsed.scheme or scheme
    else:
        host = raw.split("/")[0].split(":")[0]

    if _is_ip_or_local(host) or "." not in host:
        return {
            "domain": host,
            "skipped": True,
            "reason": f"Subdomain DNS fuzzing skipped for local/IP target '{host}'.",
            "subdomains": [],
        }

    try:
        wl_file, prefixes = ws.read_wordlist_entries(wordlist_path, max_entries=max_entries)
    except FileNotFoundError as exc:
        dns_files = [w["path"] for w in ws.discover_wordlists("Discovery/DNS")[:25]]
        return {
            "domain": host,
            "error": str(exc),
            "available_dns_wordlists": dns_files,
            "subdomains": [],
        }

    # Wildcard DNS calibration
    wildcard_ips: set[str] = set()
    try:
        wc_infos = socket.getaddrinfo(f"__polymorph_wc_{int(time.time())}.{host}", None)
        wildcard_ips = {info[4][0] for info in wc_infos if info[4]}
    except socket.gaierror:
        pass

    found: list[dict[str, Any]] = []

    def _resolve_one(prefix: str) -> Optional[dict[str, Any]]:
        if cancel_event is not None and cancel_event.is_set():
            return None
        clean = prefix.strip().lstrip(".").lower()
        if not clean or " " in clean:
            return None
        fqdn = f"{clean}.{host}"
        try:
            infos = socket.getaddrinfo(fqdn, None)
            ips = sorted({info[4][0] for info in infos if info[4]})
            if not ips:
                return None
            if wildcard_ips and set(ips).issubset(wildcard_ips):
                return None
            return {
                "subdomain": fqdn,
                "url": f"{scheme}://{fqdn}",
                "ips": ips,
                "source": f"seclists:{wl_file.name}",
            }
        except (socket.gaierror, UnicodeError):
            return None

    with ThreadPoolExecutor(max_workers=workers) as pool:
        futures = [pool.submit(_resolve_one, p) for p in prefixes]
        for fut in as_completed(futures):
            try:
                res = fut.result()
                if res:
                    found.append(res)
            except Exception:
                pass

    found.sort(key=lambda x: x["subdomain"])
    return {
        "domain": host,
        "wordlist": wl_file.relative_to(ws.root).as_posix() if ws.root else wordlist_path,
        "tested_count": len(prefixes),
        "wildcard_filtered": bool(wildcard_ips),
        "found_count": len(found),
        "subdomains": found,
    }


# ─────────────────────────────────────────────────────────────────────────────
# HTTP directory / endpoint fuzzer (SecLists-backed + soft-404 calibrated)
# ─────────────────────────────────────────────────────────────────────────────

def fuzz_directories(
    base_url: str,
    wordlist_path: str,
    workspace: Optional[SecListsWorkspace] = None,
    max_entries: int = 1200,
    workers: int = 25,
    extensions: Optional[list[str]] = None,
    session: Any = None,
    verify_tls: bool | str = True,
    timeout: int = 3,
    cancel_event: Any = None,
) -> dict[str, Any]:
    """
    Fuzz directories/endpoints on `base_url` using any chosen SecLists wordlist,
    with soft-404 calibration to suppress catch-all SPA/redirect false positives.
    """
    if not _REQUESTS_OK:
        return {"error": "requests library not installed", "hits": []}

    ws = workspace or SecListsWorkspace()
    sess = session or requests.Session()
    base = base_url.rstrip("/")

    try:
        wl_file, raw_words = ws.read_wordlist_entries(wordlist_path, max_entries=max_entries)
    except FileNotFoundError as exc:
        web_files = [w["path"] for w in ws.discover_wordlists("Discovery/Web-Content")]
        closest = difflib.get_close_matches(wordlist_path, web_files, n=8, cutoff=0.3)
        top_level = [f["path"] for f in ws.list_seclists("Discovery/Web-Content", max_items=30).get("files", [])]
        return {
            "base_url": base,
            "error": str(exc),
            "closest_matches": closest,
            "sample_valid_wordlists": top_level[:15],
            "hits": [],
        }

    # Expand optional extensions (capped so total paths stays bounded)
    paths: list[str] = []
    seen_p: set[str] = set()
    ext_list = [e if e.startswith(".") else f".{e}" for e in (extensions or []) if e]
    for w in raw_words:
        p = w if w.startswith("/") else f"/{w}"
        if p not in seen_p:
            seen_p.add(p)
            paths.append(p)
        if ext_list and "." not in p.rsplit("/", 1)[-1]:
            for ext in ext_list[:4]:
                pe = f"{p}{ext}"
                if pe not in seen_p:
                    seen_p.add(pe)
                    paths.append(pe)
        if len(paths) >= max_entries * 2:
            break

    # Soft-404 calibration
    soft_status, soft_len, soft_final = _calibrate_soft_404(base, sess, verify_tls, timeout)

    hits: list[dict[str, Any]] = []

    def _probe(path: str) -> Optional[dict[str, Any]]:
        if cancel_event is not None and cancel_event.is_set():
            return None
        probe_url = base + path
        try:
            r = sess.head(probe_url, timeout=timeout, allow_redirects=True, verify=verify_tls)
            if r.status_code == 405:
                r = sess.get(probe_url, timeout=timeout, allow_redirects=True, verify=verify_tls, stream=True)
            if r.status_code in (404, 410):
                return None

            headers_lc = {k.lower(): v for k, v in r.headers.items()}
            cl_hdr = headers_lc.get("content-length")
            cl = int(cl_hdr) if (cl_hdr and cl_hdr.isdigit()) else None
            final_path = urlparse(r.url).path.rstrip("/") or "/"

            if soft_status == r.status_code and r.status_code == 200:
                if soft_len and cl and abs(cl - soft_len) <= 32:
                    return None
                if r.history and soft_final and final_path == soft_final:
                    return None

            req_path = urlparse(probe_url).path.rstrip("/") or "/"
            login_exact = (
                "/login", "/login.php", "/login.jsp", "/signin", "/sign-in",
                "/auth", "/auth/login", "/rest/user/login", "/api/auth/login", "/wp-login.php",
            )
            fin_low = final_path.lower()
            req_low = req_path.lower()
            redirected_to_login = bool(
                r.history
                and (fin_low in login_exact or fin_low.endswith(login_exact))
                and not (req_low in login_exact or req_low.endswith(login_exact))
            )
            rep_status = int(getattr(r.history[0], "status_code", 302) or 302) if redirected_to_login else r.status_code

            if rep_status in (200, 201, 204, 301, 302, 307, 308, 401, 403, 500):
                return {
                    "url": probe_url,
                    "status_code": rep_status,
                    "content_type": headers_lc.get("content-type", "").split(";")[0].strip(),
                    "content_length": cl,
                    "final_url": r.url,
                    "auth_gated": redirected_to_login,
                    "source": f"dir_fuzz:{wl_file.name}",
                }
        except Exception:
            return None
        return None

    with ThreadPoolExecutor(max_workers=workers) as pool:
        futures = [pool.submit(_probe, p) for p in paths]
        for fut in as_completed(futures):
            try:
                res = fut.result()
                if res:
                    hits.append(res)
            except Exception:
                pass

    hits.sort(key=lambda h: (h["status_code"], h["url"]))
    return {
        "base_url": base,
        "wordlist": wl_file.relative_to(ws.root).as_posix() if ws.root else wordlist_path,
        "tested_count": len(paths),
        "found_count": len(hits),
        "hits": hits,
    }


def _calibrate_soft_404(
    base: str, session: Any, verify_tls: bool | str, timeout: int
) -> tuple[Optional[int], Optional[int], str]:
    sentinel = f"{base}/__polymorph_nonexistent_probe_9f8a7b__"
    try:
        r = session.get(sentinel, timeout=timeout, allow_redirects=True, verify=verify_tls, stream=True)
        cl_hdr = r.headers.get("content-length")
        cl = int(cl_hdr) if (cl_hdr and cl_hdr.isdigit()) else len(r.content[:131072])
        final_path = urlparse(r.url).path.rstrip("/") or "/"
        return (r.status_code, cl, final_path)
    except Exception:
        return (None, None, "")


# ─────────────────────────────────────────────────────────────────────────────
# Post-Fuzzing Deep Recon: Banner Grabbing, TLS Certs & OS Detection
# ─────────────────────────────────────────────────────────────────────────────

def grab_banner_and_os(
    target_url: str,
    session: Any = None,
    verify_tls: bool | str = True,
    timeout: int = 5,
) -> dict[str, Any]:
    """
    Deep host/endpoint profiling executed AFTER discovery/fuzzing:
      1. HTTP banner grabbing (Server, X-Powered-By, Via, Set-Cookie signatures)
      2. TLS certificate inspection (Issuer, Subject CN, SANs, expiry)
      3. Evidence-based OS & edge/CDN inference
    """
    if not _REQUESTS_OK:
        return {"url": target_url, "error": "requests not installed"}

    sess = session or requests.Session()
    parsed = urlparse(target_url)
    host = parsed.hostname or ""
    port = parsed.port or (443 if parsed.scheme == "https" else 80)

    profile: dict[str, Any] = {
        "url": target_url,
        "host": host,
        "port": port,
        "ips": [],
        "http_status": 0,
        "banners": {},
        "tls": {},
        "os_guess": "Unknown",
        "os_confidence": "low",
        "os_evidence": [],
        "is_cdn_edge": False,
        "cdn_provider": "",
    }

    # Resolve IPs
    if host:
        try:
            infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
            profile["ips"] = sorted({info[4][0] for info in infos if info[4]})
        except Exception:
            pass

    # HTTP banner grab
    headers_lc: dict[str, str] = {}
    body_sample = ""
    try:
        r = sess.get(target_url, timeout=timeout, allow_redirects=True, verify=verify_tls)
        profile["http_status"] = r.status_code
        headers_lc = {k.lower(): v for k, v in r.headers.items()}
        body_sample = r.text[:8192]
        for h in (
            "server", "x-powered-by", "via", "x-aspnet-version",
            "x-aspnetmvc-version", "x-generator", "x-served-by",
            "cf-ray", "x-nf-request-id", "x-vercel-id", "x-amz-cf-id",
        ):
            if h in headers_lc:
                profile["banners"][h] = headers_lc[h]
    except Exception as exc:
        profile["http_error"] = str(exc)

    # TLS certificate grab (on HTTPS)
    if parsed.scheme == "https" and host:
        profile["tls"] = _inspect_tls_cert(host, port, timeout=timeout)

    # OS & CDN edge inference
    _infer_os_and_edge(profile, headers_lc, body_sample)
    return profile


def _inspect_tls_cert(host: str, port: int = 443, timeout: int = 5) -> dict[str, Any]:
    """Retrieve TLS subject, issuer, SANs, and TLS version using stdlib ssl."""
    ctx = ssl.create_default_context()
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                cert = ssock.getpeercert() or {}
                subj = dict(x[0] for x in cert.get("subject", ()))
                issuer = dict(x[0] for x in cert.get("issuer", ()))
                sans = [val for kind, val in cert.get("subjectAltName", ()) if kind == "DNS"]
                return {
                    "tls_version": ssock.version() or "",
                    "cipher": (ssock.cipher() or ("",))[0],
                    "subject_cn": subj.get("commonName", ""),
                    "issuer_org": issuer.get("organizationName", "") or issuer.get("commonName", ""),
                    "not_after": cert.get("notAfter", ""),
                    "san_domains": sans[:25],
                }
    except Exception as exc:
        return {"error": str(exc)}


def _infer_os_and_edge(
    profile: dict[str, Any], headers_lc: dict[str, str], body_sample: str
) -> None:
    """Infer host OS or CDN edge strictly from observed HTTP/TLS signals."""
    server_val = headers_lc.get("server", "").lower()
    powered_val = headers_lc.get("x-powered-by", "").lower()
    all_hdr_text = " ".join(f"{k}:{v}" for k, v in headers_lc.items()).lower()
    combined = f"{all_hdr_text} {body_sample[:2048].lower()}"

    evidence: list[str] = []

    # Check CDN / Serverless Edge first so we never misattribute CDN Linux to origin
    cdn_markers = [
        ("netlify", "Netlify CDN"),
        ("x-nf-request-id", "Netlify CDN"),
        ("cloudflare", "Cloudflare Edge"),
        ("cf-ray", "Cloudflare Edge"),
        ("x-vercel-id", "Vercel Edge"),
        ("cloudfront", "AWS CloudFront"),
        ("x-amz-cf-id", "AWS CloudFront"),
        ("akamaighost", "Akamai CDN"),
        ("fastly", "Fastly CDN"),
    ]
    for token, provider in cdn_markers:
        if token in all_hdr_text:
            profile["is_cdn_edge"] = True
            profile["cdn_provider"] = provider
            evidence.append(f"CDN edge detected ({provider} via '{token}')")
            break

    # Explicit OS markers in Server / X-Powered-By
    os_tokens = [
        ("(ubuntu)", "Linux (Ubuntu)", "high"),
        ("ubuntu", "Linux (Ubuntu)", "medium"),
        ("(debian)", "Linux (Debian)", "high"),
        ("debian", "Linux (Debian)", "medium"),
        ("(alpine)", "Linux (Alpine Container)", "high"),
        ("alpine", "Linux (Alpine Container)", "medium"),
        ("(centos)", "Linux (CentOS)", "high"),
        ("(red hat)", "Linux (RHEL)", "high"),
        ("freebsd", "FreeBSD", "high"),
        ("win32", "Windows Server (Win32)", "high"),
        ("win64", "Windows Server (Win64)", "high"),
        ("microsoft-iis", "Windows Server (IIS)", "high"),
        ("asp.net", "Windows / .NET", "medium"),
        ("microsoft-httpapi", "Windows Server", "high"),
    ]
    for tok, os_name, conf in os_tokens:
        if tok in server_val or tok in powered_val or tok in combined:
            evidence.append(f"Header/body token '{tok}'")
            profile["os_guess"] = os_name
            profile["os_confidence"] = conf
            profile["os_evidence"] = evidence
            return

    # Unix-origin webservers / runtimes
    unix_hints = [
        ("openresty", "Linux / Unix (OpenResty)", "medium"),
        ("nginx", "Linux / Unix (nginx)", "medium"),
        ("apache", "Linux / Unix (Apache)", "medium"),
        ("gunicorn", "Linux / Unix (Gunicorn/Python)", "medium"),
        ("uvicorn", "Linux / Unix (Uvicorn/Python)", "medium"),
        ("phpsessid", "Linux / Unix (PHP)", "low"),
        ("express", "Linux / Unix (Node.js/Express)", "low"),
    ]
    for tok, os_name, conf in unix_hints:
        if tok in all_hdr_text:
            evidence.append(f"Stack indicator '{tok}'")
            if profile["is_cdn_edge"]:
                profile["os_guess"] = f"{os_name} [Edge Proxy: {profile['cdn_provider']}]"
                profile["os_confidence"] = "low"
            else:
                profile["os_guess"] = os_name
                profile["os_confidence"] = conf
            profile["os_evidence"] = evidence
            return

    if profile["is_cdn_edge"]:
        profile["os_guess"] = f"Linux CDN Edge ({profile['cdn_provider']})"
        profile["os_confidence"] = "low"
    profile["os_evidence"] = evidence
