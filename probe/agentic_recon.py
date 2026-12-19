"""
agentic_recon.py
================
Autonomous Ollama tool-calling orchestration loop for PolyMorph Recon.

Instead of pre-filtering target data or maintaining brittle regex/dictionary
wordlist mappings, this agent gives a local Ollama LLM direct, unfiltered access
to SecLists browsing, raw HTTP target inspection, DNS subdomain fuzzing,
soft-404-calibrated directory fuzzing, and deep host profiling (banner grabbing,
TLS inspection, OS inference).

If Ollama is not running locally, gracefully degrades to dynamic SecLists
token-matching orchestration so recon remains 100% functional offline.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from typing import Any, Optional
from urllib.parse import urlparse

try:
    import requests
    _REQUESTS_OK = True
except ImportError:
    _REQUESTS_OK = False

from .seclists_tools import (
    SecListsWorkspace,
    inspect_target_raw,
    fuzz_subdomains,
    fuzz_directories,
    grab_banner_and_os,
    _is_ip_or_local,
)


DEFAULT_OLLAMA_URL = "http://localhost:11434"

# Tool-calling capable models prioritized first
PREFERRED_OLLAMA_MODELS = [
    "qwen2.5:7b",
    "qwen2.5:14b",
    "qwen3:8b",
    "llama3.1:8b",
    "llama3.2:3b",
    "qwen2.5:3b",
    "mistral-nemo",
    "mistral:7b",
    "qwen-red:latest"
]


_SYSTEM_PROMPT = """\
You are PolyMorph's autonomous security reconnaissance agent.
You receive raw HTTP inspection data and real SecLists-master directory listings.
Your job is to select real SecLists wordlists, execute fuzzing tools, and run deep
host profiling on discovered subdomains and endpoints.

Strict Rules:
1. NEVER invent or guess wordlist filenames (e.g. never invent '1000words.txt').
   ONLY pass exact file paths observed in `list_seclists` (for example:
   'Discovery/Web-Content/common.txt').
2. Inspect subfolders via `list_seclists` if specialized stacks appear in raw headers
   (e.g. 'Discovery/Web-Content/Programming-Language-Specific' for PHP/JSP/ASP,
   'Discovery/Web-Content/CMS' for WordPress/Drupal/Django,
   'Discovery/Web-Content/api' for REST APIs).
3. Run `fuzz_directories` (and `fuzz_subdomains` if the target is a public domain, NOT an IP/localhost).
4. After fuzzing returns live endpoints/subdomains, call `deep_recon_target` on newly
   discovered endpoints/subdomains to grab banners, TLS info, and OS signals.
5. Stop calling tools and return a concise JSON summary once fuzzing + deep recon are complete.
"""


def _build_ollama_tools() -> list[dict[str, Any]]:
    """OpenAI/Ollama compatible JSON tool schemas for /api/chat."""
    return [
        {
            "type": "function",
            "function": {
                "name": "list_seclists",
                "description": (
                    "Browse folders and .txt wordlists inside local SecLists-master. "
                    "Returns exact relative paths, byte sizes, and line counts."
                ),
                "parameters": {
                    "type": "object",
                    "properties": {
                        "subpath": {
                            "type": "string",
                            "description": "Relative directory inside SecLists-master (e.g. 'Discovery', 'Discovery/Web-Content', 'Discovery/Web-Content/CMS', 'Discovery/DNS').",
                        },
                    },
                    "required": ["subpath"],
                },
            },
        },
        {
            "type": "function",
            "function": {
                "name": "inspect_target_raw",
                "description": (
                    "Fetch raw HTTP status, unfiltered response headers, cookies, "
                    "robots.txt, sitemap.xml, and raw HTML forms/scripts for a URL."
                ),
                "parameters": {
                    "type": "object",
                    "properties": {
                        "url": {"type": "string", "description": "Full HTTP/HTTPS URL to inspect."},
                    },
                    "required": ["url"],
                },
            },
        },
        {
            "type": "function",
            "function": {
                "name": "fuzz_subdomains",
                "description": (
                    "Run DNS subdomain fuzzing on a domain using a chosen SecLists DNS wordlist "
                    "(e.g. 'Discovery/DNS/deepmagic.com-prefixes-top500.txt'). Automatically filters wildcard DNS."
                ),
                "parameters": {
                    "type": "object",
                    "properties": {
                        "domain": {"type": "string", "description": "Base domain or URL."},
                        "wordlist_path": {"type": "string", "description": "Exact relative path from list_seclists."},
                        "max_entries": {"type": "integer", "description": "Maximum prefixes to test (default 500, max 5000)."},
                    },
                    "required": ["domain", "wordlist_path"],
                },
            },
        },
        {
            "type": "function",
            "function": {
                "name": "fuzz_directories",
                "description": (
                    "Run soft-404-calibrated HTTP directory/endpoint fuzzing on a base URL using a chosen "
                    "SecLists Web-Content wordlist."
                ),
                "parameters": {
                    "type": "object",
                    "properties": {
                        "base_url": {"type": "string", "description": "Target base URL."},
                        "wordlist_path": {"type": "string", "description": "Exact relative path from list_seclists."},
                        "max_entries": {"type": "integer", "description": "Max entries to fuzz from this list (default 1000, max 5000)."},
                        "extensions": {
                            "type": "array",
                            "items": {"type": "string"},
                            "description": "Optional extensions to append (e.g. ['.php', '.html']).",
                        },
                    },
                    "required": ["base_url", "wordlist_path"],
                },
            },
        },
        {
            "type": "function",
            "function": {
                "name": "deep_recon_target",
                "description": (
                    "Run deep host recon on a URL or discovered subdomain: HTTP banner grabbing, "
                    "TLS certificate inspection (SANs/issuer), IP resolution, and OS inference."
                ),
                "parameters": {
                    "type": "object",
                    "properties": {
                        "url": {"type": "string", "description": "Target URL or discovered subdomain URL."},
                    },
                    "required": ["url"],
                },
            },
        },
    ]


@dataclass
class AgenticReconResult:
    """Outputs produced by AgenticReconOrchestrator for TargetScanner integration."""
    mode: str = "ollama_agent"           # ollama_agent | deterministic_seclists_fallback
    model: str = ""
    seclists_available: bool = False
    wordlists_used: list[str] = field(default_factory=list)
    discovered_subdomains: list[dict[str, Any]] = field(default_factory=list)
    fuzzed_hits: list[dict[str, Any]] = field(default_factory=list)
    host_profiles: list[dict[str, Any]] = field(default_factory=list)
    agent_trace: list[dict[str, Any]] = field(default_factory=list)
    summary: str = ""
    error: str = ""


class OllamaToolClient:
    """Minimal HTTP client for local Ollama /api/tags and /api/chat tool calling."""

    chat_options = {"temperature": 0.1, "num_ctx": 8192}

    def __init__(self, base_url: str = DEFAULT_OLLAMA_URL) -> None:
        self.base_url = base_url.rstrip("/")
        self.model_digests = {}

    def get_available_model(self, preferred_model: Optional[str] = None) -> Optional[str]:
        self.model_digests.clear()
        if not _REQUESTS_OK:
            return None
        try:
            r = requests.get(f"{self.base_url}/api/tags", timeout=2.5)
            if r.status_code != 200:
                return None
            self.model_digests = {m["name"]: m.get("digest") for m in r.json().get("models", []) if m.get("name")}
            models = list(self.model_digests)
            if not models:
                return None
            if preferred_model and preferred_model in models:
                return preferred_model
            for cand in PREFERRED_OLLAMA_MODELS:
                if cand in models:
                    return cand
            return models[0]
        except Exception:
            return None

    def chat(
        self,
        model: str,
        messages: list[dict[str, Any]],
        tools: list[dict[str, Any]],
        timeout: int = 90,
    ) -> dict[str, Any]:
        payload = {
            "model": model,
            "messages": messages,
            "tools": tools,
            "stream": False,
            "options": dict(self.chat_options),
        }
        r = requests.post(f"{self.base_url}/api/chat", json=payload, timeout=timeout)
        r.raise_for_status()
        return r.json()


class AgenticReconOrchestrator:
    """
    Coordinates local Ollama agentic fuzzing (using SecLists-master) followed by
    post-fuzzing deep recon (banner grabbing, TLS inspection, OS detection).
    """

    def __init__(
        self,
        ollama_url: str = DEFAULT_OLLAMA_URL,
        preferred_model: Optional[str] = None,
        seclists_root: Optional[str] = None,
        max_turns: int = 8,
        max_entries_per_list: int = 1000,
        session: Any = None,
        verify_tls: bool | str = True,
        timeout: int = 5,
        cancel_event: Any = None,
    ) -> None:
        self.client = OllamaToolClient(ollama_url)
        self.preferred_model = preferred_model
        self.workspace = SecListsWorkspace(seclists_root)
        self.max_turns = max_turns
        self.max_entries_per_list = max_entries_per_list
        self.session = session
        self.verify_tls = verify_tls
        self.timeout = timeout
        self.cancel_event = cancel_event

    def _is_cancelled(self) -> bool:
        return bool(self.cancel_event is not None and self.cancel_event.is_set())

    def run(self, target_url: str, probe_workers: int = 20) -> AgenticReconResult:
        """Run Ollama tool-calling orchestration if available, else SecLists fallback."""
        if self._is_cancelled():
            return AgenticReconResult(mode="cancelled", seclists_available=self.workspace.available, error="Cancelled")
        model = self.client.get_available_model(self.preferred_model)
        if model and _REQUESTS_OK:
            try:
                return self._run_ollama_loop(target_url, model, probe_workers)
            except Exception as exc:
                if self._is_cancelled():
                    return AgenticReconResult(mode="cancelled", model=model, seclists_available=self.workspace.available, error="Cancelled")
                res = self._run_deterministic_seclists(target_url, probe_workers)
                res.error = f"Ollama loop failed ({exc}); used deterministic SecLists fallback."
                return res

        return self._run_deterministic_seclists(target_url, probe_workers)

    # ── Ollama native tool-calling loop ───────────────────────────────────────

    def _run_ollama_loop(
        self, target_url: str, model: str, probe_workers: int
    ) -> AgenticReconResult:
        res = AgenticReconResult(
            mode="ollama_agent",
            model=model,
            seclists_available=self.workspace.available,
        )

        # Seed Turn 1 with exact unfiltered target data & real SecLists listings
        # so the model never guesses blind filenames before seeing SecLists-master.
        initial_raw = inspect_target_raw(
            target_url, session=self.session, verify_tls=self.verify_tls, timeout=max(self.timeout, 6)
        )
        initial_web_lists = self.workspace.list_seclists("Discovery/Web-Content", max_items=100) if self.workspace.available else {}
        host = urlparse(target_url).hostname or ""
        is_local = _is_ip_or_local(host)
        initial_dns_lists = (
            self.workspace.list_seclists("Discovery/DNS", max_items=40)
            if (self.workspace.available and not is_local)
            else {"skipped": f"Local/IP host '{host}' — skip subdomain fuzzing."}
        )

        tools = _build_ollama_tools()
        messages: list[dict[str, Any]] = [
            {"role": "system", "content": _SYSTEM_PROMPT},
            {
                "role": "user",
                "content": (
                    f"Run SecLists-driven recon on target: {target_url}\n"
                    f"Recommended max_entries per fuzz call: {self.max_entries_per_list}.\n\n"
                    f"=== RAW INITIAL TARGET INSPECTION (unfiltered) ===\n"
                    f"{json.dumps(initial_raw, default=str)[:6000]}\n\n"
                    f"=== SECLISTS Discovery/Web-Content LISTING ===\n"
                    f"{json.dumps(initial_web_lists, default=str)[:4500]}\n\n"
                    f"=== SECLISTS Discovery/DNS LISTING ===\n"
                    f"{json.dumps(initial_dns_lists, default=str)[:2000]}\n\n"
                    f"Now pick real SecLists wordlist path(s) from the listings above (or browse subfolders "
                    f"via list_seclists) and invoke fuzz_directories (plus fuzz_subdomains if public domain), "
                    f"then deep_recon_target on live targets."
                ),
            },
        ]

        seen_subdomains: dict[str, dict[str, Any]] = {}
        seen_hits: dict[str, dict[str, Any]] = {}
        seen_profiles: dict[str, dict[str, Any]] = {}
        failed_calls: set[str] = set()

        for turn in range(1, self.max_turns + 1):
            if self._is_cancelled():
                res.error = "Scan cancelled by user."
                break
            resp = self.client.chat(model=model, messages=messages, tools=tools)
            if self._is_cancelled():
                res.error = "Scan cancelled by user."
                break
            msg = resp.get("message", {})
            messages.append(msg)

            content_text = (msg.get("content") or "").strip()
            tool_calls = msg.get("tool_calls") or []

            if not tool_calls:
                res.summary = content_text
                res.agent_trace.append({
                    "turn": turn,
                    "thought": content_text[:500],
                    "tool": "FINAL_SUMMARY",
                    "args": {},
                    "result": "Agent finished discovery.",
                })
                break

            for tc in tool_calls:
                if self._is_cancelled():
                    res.error = "Scan cancelled by user."
                    break
                fn = tc.get("function", {})
                name = fn.get("name", "")
                raw_args = fn.get("arguments", {})
                if isinstance(raw_args, str):
                    try:
                        args = json.loads(raw_args)
                    except Exception:
                        args = {}
                else:
                    args = dict(raw_args or {})

                call_sig = f"{name}:{json.dumps(args, sort_keys=True)}"
                if call_sig in failed_calls:
                    tool_out = {
                        "error": (
                            f"Duplicate failed call '{name}' with identical args skipped. "
                            "Choose a DIFFERENT valid path from the listing or sample_valid_wordlists."
                        )
                    }
                else:
                    tool_out = self._dispatch_tool(
                        name, args, target_url, probe_workers, res, seen_subdomains, seen_hits, seen_profiles
                    )
                    if tool_out.get("error"):
                        failed_calls.add(call_sig)

                res.agent_trace.append({
                    "turn": turn,
                    "thought": content_text[:300] if content_text else "",
                    "tool": name,
                    "args": args,
                    "result": _summarize_tool_output(name, tool_out),
                })

                messages.append({
                    "role": "tool",
                    "name": name,
                    "content": json.dumps(tool_out, default=str)[:14000],
                })

        # Post-fuzzing deep recon guarantee across base URL + all discovered subdomains
        if not self._is_cancelled():
            self._ensure_deep_recon_on_discovered(target_url, seen_subdomains, seen_profiles)

        res.discovered_subdomains = list(seen_subdomains.values())
        res.fuzzed_hits = list(seen_hits.values())
        res.host_profiles = list(seen_profiles.values())
        res.wordlists_used = list(dict.fromkeys(res.wordlists_used))
        return res

    def _dispatch_tool(
        self,
        name: str,
        args: dict[str, Any],
        default_url: str,
        probe_workers: int,
        res: AgenticReconResult,
        seen_subdomains: dict[str, dict[str, Any]],
        seen_hits: dict[str, dict[str, Any]],
        seen_profiles: dict[str, dict[str, Any]],
    ) -> dict[str, Any]:
        if name == "list_seclists":
            return self.workspace.list_seclists(str(args.get("subpath") or "Discovery"))

        if name == "inspect_target_raw":
            target = str(args.get("url") or "").strip() or default_url
            return inspect_target_raw(
                target,
                session=self.session,
                verify_tls=self.verify_tls,
                timeout=max(self.timeout, 6),
            )

        if name == "fuzz_subdomains":
            wl = str(args.get("wordlist_path") or "")
            dom = str(args.get("domain") or "").strip() or default_url
            max_e = min(int(args.get("max_entries") or self.max_entries_per_list), 5000)
            out = fuzz_subdomains(
                dom,
                wl,
                workspace=self.workspace,
                max_entries=max_e,
                workers=max(probe_workers, 20),
                cancel_event=self.cancel_event,
            )
            if not out.get("error") and not out.get("skipped"):
                res.wordlists_used.append(out.get("wordlist", wl))
            for sd in out.get("subdomains", []):
                seen_subdomains[sd["subdomain"]] = sd
            return out

        if name == "fuzz_directories":
            wl = str(args.get("wordlist_path") or "")
            base = str(args.get("base_url") or "").strip() or default_url
            max_e = min(int(args.get("max_entries") or self.max_entries_per_list), 5000)
            exts = args.get("extensions")
            out = fuzz_directories(
                base,
                wl,
                workspace=self.workspace,
                max_entries=max_e,
                workers=probe_workers,
                extensions=exts if isinstance(exts, list) else None,
                session=self.session,
                verify_tls=self.verify_tls,
                timeout=min(self.timeout, 4),
                cancel_event=self.cancel_event,
            )
            if not out.get("error"):
                res.wordlists_used.append(out.get("wordlist", wl))
            for hit in out.get("hits", []):
                seen_hits[hit["url"]] = hit
            return out

        if name == "deep_recon_target":
            u = str(args.get("url") or "").strip() or default_url
            prof = grab_banner_and_os(
                u, session=self.session, verify_tls=self.verify_tls, timeout=self.timeout
            )
            seen_profiles[u.rstrip("/")] = prof
            return prof

        return {"error": f"Unknown tool: {name}"}

    # ── Deterministic SecLists fallback (when Ollama is offline) ──────────────

    def _run_deterministic_seclists(
        self, target_url: str, probe_workers: int
    ) -> AgenticReconResult:
        res = AgenticReconResult(
            mode="deterministic_seclists_fallback",
            model="",
            seclists_available=self.workspace.available,
        )

        seen_subdomains: dict[str, dict[str, Any]] = {}
        seen_hits: dict[str, dict[str, Any]] = {}
        seen_profiles: dict[str, dict[str, Any]] = {}

        raw_info = inspect_target_raw(
            target_url, session=self.session, verify_tls=self.verify_tls, timeout=max(self.timeout, 6)
        )
        res.agent_trace.append({
            "turn": 1,
            "thought": "Ollama offline — inspecting raw HTTP headers & HTML to select SecLists wordlists dynamically.",
            "tool": "inspect_target_raw",
            "args": {"url": target_url},
            "result": _summarize_tool_output("inspect_target_raw", raw_info),
        })

        if self.workspace.available:
            # 1. Dynamic DNS subdomain fuzzing on non-local domains
            hostname = urlparse(target_url).hostname or ""
            if hostname and not _is_ip_or_local(hostname) and "." in hostname:
                dns_lists = self.workspace.discover_wordlists("Discovery/DNS")
                preferred_dns = next(
                    (w["path"] for w in dns_lists if "top500" in w["name"] or "subdomains-top1million-5000" in w["name"]),
                    dns_lists[0]["path"] if dns_lists else None,
                )
                if preferred_dns and not self._is_cancelled():
                    dns_out = fuzz_subdomains(
                        target_url,
                        preferred_dns,
                        workspace=self.workspace,
                        max_entries=min(self.max_entries_per_list, 500),
                        workers=max(probe_workers, 20),
                        scheme=urlparse(target_url).scheme or "https",
                        cancel_event=self.cancel_event,
                    )
                    if not dns_out.get("error") and not dns_out.get("skipped"):
                        res.wordlists_used.append(dns_out.get("wordlist", preferred_dns))
                    for sd in dns_out.get("subdomains", []):
                        seen_subdomains[sd["subdomain"]] = sd
                    res.agent_trace.append({
                        "turn": 2,
                        "thought": f"Selected DNS wordlist from SecLists for domain '{hostname}'.",
                        "tool": "fuzz_subdomains",
                        "args": {"domain": hostname, "wordlist_path": preferred_dns},
                        "result": _summarize_tool_output("fuzz_subdomains", dns_out),
                    })

            # 2. Dynamic Web-Content wordlist selection via token overlap on raw response
            selected_web = self._select_web_wordlists_from_raw(raw_info)
            for wl_path in selected_web:
                if self._is_cancelled():
                    res.error = "Scan cancelled by user."
                    break
                fuzz_out = fuzz_directories(
                    target_url,
                    wl_path,
                    workspace=self.workspace,
                    max_entries=self.max_entries_per_list,
                    workers=probe_workers,
                    session=self.session,
                    verify_tls=self.verify_tls,
                    timeout=min(self.timeout, 4),
                    cancel_event=self.cancel_event,
                )
                if not fuzz_out.get("error"):
                    res.wordlists_used.append(fuzz_out.get("wordlist", wl_path))
                for hit in fuzz_out.get("hits", []):
                    seen_hits[hit["url"]] = hit
                res.agent_trace.append({
                    "turn": 3,
                    "thought": f"Fuzzing directories using SecLists '{wl_path}'.",
                    "tool": "fuzz_directories",
                    "args": {"base_url": target_url, "wordlist_path": wl_path},
                    "result": _summarize_tool_output("fuzz_directories", fuzz_out),
                })

        # 3. Post-fuzzing deep recon on root + discovered subdomains
        if not self._is_cancelled():
            self._ensure_deep_recon_on_discovered(target_url, seen_subdomains, seen_profiles)
        res.agent_trace.append({
            "turn": 4,
            "thought": "Running post-fuzzing banner grabbing, TLS cert check, and OS inference across discovered hosts.",
            "tool": "deep_recon_target",
            "args": {"hosts_count": len(seen_profiles)},
            "result": f"Profiled {len(seen_profiles)} host(s).",
        })

        res.discovered_subdomains = list(seen_subdomains.values())
        res.fuzzed_hits = list(seen_hits.values())
        res.host_profiles = list(seen_profiles.values())
        res.wordlists_used = list(dict.fromkeys(res.wordlists_used))
        res.summary = (
            f"SecLists deterministic recon used {len(res.wordlists_used)} wordlist(s), "
            f"discovered {len(res.discovered_subdomains)} subdomain(s) and "
            f"{len(res.fuzzed_hits)} live endpoint(s)."
        )
        return res

    def _select_web_wordlists_from_raw(self, raw_info: dict[str, Any]) -> list[str]:
        """Select SecLists Web-Content lists dynamically from raw headers/HTML tokens."""
        all_lists = self.workspace.discover_wordlists("Discovery/Web-Content")
        if not all_lists:
            return []

        corpus = " ".join([
            json.dumps(raw_info.get("headers", {})),
            str(raw_info.get("raw_html_excerpt", ""))[:4000],
            " ".join(raw_info.get("scripts_src", [])),
        ]).lower()

        selected: list[str] = []
        # Always include SecLists common.txt if present
        common = next((w["path"] for w in all_lists if w["path"].endswith("Web-Content/common.txt")), None)
        if common:
            selected.append(common)

        # Dynamic token match between raw target signals and real SecLists filenames
        tokens = set(re.findall(r"[a-z0-9]{3,}", corpus))
        stop = {"http", "https", "html", "text", "content", "type", "server", "header", "utf", "script", "form"}
        tokens -= stop

        scored: list[tuple[int, str]] = []
        for w in all_lists:
            if w["path"] == common or w["size_bytes"] > 1_500_000:
                continue
            name_tokens = set(re.findall(r"[a-z0-9]{3,}", w["path"].lower()))
            overlap = len(tokens & name_tokens)
            if overlap > 0 and any(folder in w["path"] for folder in ("CMS/", "Programming-Language-Specific/", "api/", "Web-Servers/")):
                scored.append((overlap, w["path"]))

        scored.sort(key=lambda x: (-x[0], x[1]))
        for _, path in scored[:2]:
            if path not in selected:
                selected.append(path)

        return selected[:3]

    def _ensure_deep_recon_on_discovered(
        self,
        target_url: str,
        seen_subdomains: dict[str, dict[str, Any]],
        seen_profiles: dict[str, dict[str, Any]],
    ) -> None:
        targets = [target_url.rstrip("/")]
        for sd in list(seen_subdomains.values())[:10]:
            u = sd["url"].rstrip("/")
            if u not in targets:
                targets.append(u)

        for u in targets:
            if u not in seen_profiles:
                seen_profiles[u] = grab_banner_and_os(
                    u, session=self.session, verify_tls=self.verify_tls, timeout=self.timeout
                )


def _summarize_tool_output(name: str, out: dict[str, Any]) -> str:
    if out.get("error"):
        return f"error: {out['error']}"
    if name == "list_seclists":
        return f"{len(out.get('directories', []))} dirs, {len(out.get('files', []))} files in {out.get('subpath', '')}"
    if name == "inspect_target_raw":
        return f"HTTP {out.get('status_code', 0)} ({len(out.get('forms_raw', []))} forms, {len(out.get('scripts_src', []))} scripts)"
    if name == "fuzz_subdomains":
        if out.get("skipped"):
            return out.get("reason", "skipped")
        return f"{out.get('found_count', 0)}/{out.get('tested_count', 0)} subdomains resolved"
    if name == "fuzz_directories":
        return f"{out.get('found_count', 0)}/{out.get('tested_count', 0)} live endpoints found"
    if name == "deep_recon_target":
        return f"HTTP {out.get('http_status', 0)} | OS: {out.get('os_guess', 'Unknown')}"
    return "ok"
