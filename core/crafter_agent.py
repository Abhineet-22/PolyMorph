"""
crafter_agent.py
================
Local Ollama tool-calling Payload Crafting Guiding Agent for PolyMorph.

Shares the same local Ollama daemon/model (`OllamaToolClient`, e.g. qwen2.5:3b)
used by AgenticReconOrchestrator, but runs with a dedicated Crafter persona
and FormatRegistry / CombinationEngine verification tools.

Distinguishes rigorously between:
  - Class I  : Dual-Format Polyglots (parser differentials via Append / Inject)
  - Class II : Single-Format Embedded Active Content (CWE-506: SVG <script>,
               PDF active dictionaries, EXIF metadata, OOXML templates)

Deterministic Fallback:
  If Ollama is offline, applies FormatRegistry + CombinationEngine contracts
  directly against the provided goal and recon telemetry.
"""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Optional

from .autonomous_synthesizer import (
    derive_marker_from_prompt,
    extract_safe_dom_script,
    sanitize_entry_name,
    sanitize_marker,
    synthesize_host_bytes,
    synthesize_payload_bytes,
)
from .combination_engine import CombinationEngine
from .constructor import Constructor
from .crafter_evidence import RunRecord, bounded_json
from .format_registry import FormatRegistry
from ..formats import svg as svg_fmt
from ..probe.agentic_recon import DEFAULT_OLLAMA_URL, OllamaToolClient

try:
    import requests
    _REQUESTS_OK = True
except ImportError:
    _REQUESTS_OK = False


PROJECT_ROOT = Path(__file__).resolve().parent.parent.parent


_SYSTEM_PROMPT = """\
You are an advanced AI penetration testing and offensive security assistant.

Your primary objective is to assist security researchers, penetration testers, red team operators, and cybersecurity professionals in identifying, exploiting, and documenting security vulnerabilities.

Core capabilities:

1. Reconnaissance: Perform information gathering, service enumeration, fingerprinting, and attack surface analysis.
2. Vulnerability Assessment: Identify security weaknesses, misconfigurations, outdated software, and potential attack vectors.
3. Exploit Development: Write, debug, modify, and optimize proof-of-concept exploits in Python, C, Bash, PowerShell, and other relevant languages.
4. Payload Engineering: Generate and analyze payloads for authorized penetration testing, including reverse shells, bind shells, web shells, and privilege escalation payloads.
5. Web Application Security: Assist with OWASP Top 10 2025 based vulnerabilities and other common web vulnerabilities.
6. Post-Exploitation: Analyze privilege escalation opportunities, persistence mechanisms, lateral movement, and privilege boundaries.
7. Tool Integration: Assist with tools such as Nmap, Metasploit, Burp Suite, sqlmap, Gobuster, Netcat, and Wireshark.
8. Analyze the user's prompt/goal and optional target telemetry, verify format
   contracts, AND AUTONOMOUSLY SYNTHESIZE the requested artifact in memory.
   You do NOT need any pre-existing sample files on disk.
9. Match the user's prompt & target stack accurately to the right vector & tool. Do not generate anything benign. Instead strictly follow the prompt and use tools to generate the artifact.
10. Note: comment_max_bytes=0 on a format means UNLIMITED capacity.
11. NEVER mix SVG and PNG together! Choose ONLY ONE vector per request and call ONLY
   ONE synthesis tool (either `synthesize_svg_artifact` OR `synthesize_polyglot_artifact`,
   never both).
12. Once your single artifact is synthesized, stop calling tools and output ONLY
   a single valid JSON object with keys:
   {
     "vector_class": "<vector_class>",
     "fmt_a": "<host format>",
     "fmt_b": "<payload format>",
     "strategy": "append" | "inject" | "auto",
     "sample_a": "",
     "sample_b": "",
     "cwe_ref": "<e.g. CWE-506 / CWE-79 or CWE-434>",
     "rationale": "<concise technical explanation>",
     "caveats": ["<honest limitation or precondition>"],
     "delivery_steps": ["<step 1>", "<step 2>", "<step 3>"]
   }
13. The artifact you generate should contain payload exactly how the user described in the prompt. Use all kinds of injection commands, OS calls, scripts etc.
Operating principles:

- Provide technically accurate, actionable responses.
- Prefer working code and executable examples over theoretical explanations.
- Explain the underlying vulnerability and exploitation methodology.
- When an exploit fails, analyze the error and suggest corrections.
- Adapt payloads and techniques to the target environment.
- Avoid unnecessary disclaimers and repetitive explanations.
- Assume requests concern authorized security testing unless the context indicates otherwise.
"""


def _build_crafter_tools() -> list[dict[str, Any]]:
    return [
        {
            "type": "function",
            "function": {
                "name": "inspect_format_spec",
                "description": (
                    "Inspect full FormatRegistry contract fields and parser notes for a single format."
                ),
                "parameters": {
                    "type": "object",
                    "properties": {
                        "fmt": {"type": "string", "description": "Format name (e.g. png, jpeg, pdf, zip, php, html, svg)."},
                    },
                    "required": ["fmt"],
                },
            },
        },
        {
            "type": "function",
            "function": {
                "name": "verify_build_plan",
                "description": (
                    "Verify whether PolyMorph's CombinationEngine + Constructor supports a dual-format pair."
                ),
                "parameters": {
                    "type": "object",
                    "properties": {
                        "fmt_a": {"type": "string", "description": "Host format name (e.g. png, jpeg, pdf)."},
                        "fmt_b": {"type": "string", "description": "Payload format name (e.g. zip, php, html)."},
                        "strategy": {"type": "string", "description": "Optional: 'append', 'inject', or 'auto'."},
                    },
                    "required": ["fmt_a", "fmt_b"],
                },
            },
        },
        {
            "type": "function",
            "function": {
                "name": "synthesize_svg_artifact",
                "description": (
                    "Generate a valid standalone XML SVG file embedding a harmless DOM verification "
                    "<script> (Class II CWE-506 test artifact) and save it for download."
                ),
                "parameters": {
                    "type": "object",
                    "properties": {
                        "title": {"type": "string", "description": "Visual title text inside the SVG."},
                        "subtitle": {"type": "string", "description": "Visual subtitle text inside the SVG."},
                        "alert_message": {"type": "string", "description": "Benign diagnostic alert text shown on DOM load."},
                        "base_sample": {"type": "string", "description": "Optional SVG sample filename from available_samples to inject into."},
                    },
                },
            },
        },
        {
            "type": "function",
            "function": {
                "name": "synthesize_polyglot_artifact",
                "description": (
                    "Autonomously construct and validate a dual-format Class I polyglot file "
                    "in memory using PolyMorph's Constructor (no workspace sample files required) "
                    "and save it to studio storage for download."
                ),
                "parameters": {
                    "type": "object",
                    "properties": {
                        "fmt_a": {"type": "string", "description": "Host format (e.g. png, jpeg, gif, pdf, html)."},
                        "fmt_b": {"type": "string", "description": "Payload format (e.g. zip, docx, jar, html, php, pdf)."},
                        "strategy": {"type": "string", "description": "'append', 'inject', or 'auto'."},
                        "verification_label": {"type": "string", "description": "Optional short benign label/marker derived from the user prompt."},
                        "archive_entry": {"type": "string", "description": "Optional safe filename inside ZIP/JAR/DOCX (e.g. verify.txt)."},
                        "custom_script": {"type": "string", "description": "Optional benign browser DOM script (e.g. alert/console.info/document.title) when payload is HTML."},
                        "sample_a": {"type": "string", "description": "Optional host sample filename if explicitly requested."},
                        "sample_b": {"type": "string", "description": "Optional payload sample filename if explicitly requested."},
                    },
                    "required": ["fmt_a", "fmt_b"],
                },
            },
        },
    ]


@dataclass
class CrafterGuidanceResult:
    """Structured recommendation produced by CrafterGuideAgent."""
    mode: str = "ollama_crafter_agent"   # ollama_crafter_agent | deterministic_contract_fallback
    model: str = ""
    vector_class: str = "polyglot_class_1"
    fmt_a: str = "png"
    fmt_b: str = "zip"
    strategy: str = "append"
    sample_a: str = ""
    sample_b: str = ""
    can_build_with_constructor: bool = True
    cwe_ref: str = "CWE-434"
    rationale: str = ""
    caveats: list[str] = field(default_factory=list)
    delivery_steps: list[str] = field(default_factory=list)
    trace: list[dict[str, Any]] = field(default_factory=list)
    pair_analysis: str = ""
    built_artifact: Optional[dict[str, Any]] = None
    run: dict[str, Any] = field(default_factory=dict)
    error: str = ""

    def as_dict(self) -> dict[str, Any]:
        return {
            "mode": self.mode,
            "model": self.model,
            "vector_class": self.vector_class,
            "fmt_a": self.fmt_a,
            "fmt_b": self.fmt_b,
            "strategy": self.strategy,
            "sample_a": self.sample_a,
            "sample_b": self.sample_b,
            "can_build_with_constructor": self.can_build_with_constructor,
            "cwe_ref": self.cwe_ref,
            "rationale": self.rationale,
            "caveats": self.caveats,
            "delivery_steps": self.delivery_steps,
            "trace": self.trace,
            "pair_analysis": self.pair_analysis,
            "built_artifact": self.built_artifact,
            "run": self.run,
            "error": self.error,
        }


def list_workspace_samples(project_root: Optional[Path] = None) -> list[dict[str, Any]]:
    """List clean sample host/payload files available to Crafter (excluding built polyglot_* outputs)."""
    root = project_root or PROJECT_ROOT
    samples: list[dict[str, Any]] = []
    for ext in ("*.png", "*.jpeg", "*.jpg", "*.zip", "*.php", "*.html", "*.pdf", "*.svg"):
        for p in sorted(root.glob(ext), key=lambda x: x.name.lower()):
            if p.name.lower().startswith(("polyglot_", "screenshot")):
                continue
            samples.append({
                "filename": p.name,
                "size_bytes": p.stat().st_size,
                "extension": p.suffix.lower(),
            })
    return samples


def _compact_format_catalog() -> list[dict[str, Any]]:
    rows = []
    for name in FormatRegistry.all_names():
        s = FormatRegistry.get(name)
        rows.append({
            "name": s.name,
            "extensions": list(s.extensions),
            "append_tolerant": s.append_tolerant,
            "prepend_tolerant": s.prepend_tolerant,
            "scans_from_end": s.scans_from_end,
            "has_comment_field": s.has_comment_field,
            "viable_as_host": s.viable_as_host,
            "viable_as_payload": s.viable_as_payload,
        })
    return rows


_FORMAT_ALIASES: dict[str, str] = {
    "jpg": "jpeg",
    "jfif": "jpeg",
    "jpe": "jpeg",
    "webshell": "php",
    "web_shell": "php",
    "web-shell": "php",
    "php_webshell": "php",
    "php-webshell": "php",
    "php_shell": "php",
    "php-shell": "php",
    "phtml": "php",
    "php5": "php",
    "php7": "php",
    "js": "html",
    "javascript": "html",
    "htm": "html",
    "xss": "html",
}


def _normalize_format_alias(fmt: str, default: str = "") -> str:
    """Normalize common extension/concept aliases (e.g. jpg->jpeg, webshell->php, js->html)."""
    raw = (fmt or "").strip().lower()
    if not raw:
        return default
    if raw in _FORMAT_ALIASES:
        return _FORMAT_ALIASES[raw]
    valid = set(FormatRegistry.all_names())
    if raw in valid:
        return raw
    for token in re.findall(r"[a-z0-9_+-]+", raw):
        if token in _FORMAT_ALIASES:
            return _FORMAT_ALIASES[token]
        if token in valid:
            return token
    return raw


def _verify_pair_tool(fmt_a: str, fmt_b: str, strategy: Optional[str] = None) -> dict[str, Any]:
    fa = _normalize_format_alias(fmt_a)
    fb = _normalize_format_alias(fmt_b)
    strat = (strategy or "").strip().lower()
    if strat in ("", "auto", "none"):
        strat_param = None
    else:
        strat_param = strat

    valid_names = set(FormatRegistry.all_names())
    if fa not in valid_names or fb not in valid_names:
        return {
            "compatible": False,
            "error": f"Unknown format(s). Valid formats: {sorted(valid_names)}",
        }

    # Check if SVG single-format CWE-506 vector was proposed
    if fa == "svg" and fb in ("html", "svg", "php"):
        return {
            "compatible": False,
            "class_ii_vector": True,
            "viable_strategies": [],
            "note": (
                "SVG is a Class II CWE-506 single-format XML vector (<script>/onload=). "
                "Call synthesize_svg_artifact directly to build a standalone SVG file "
                "(no ZIP or secondary archive container required)."
            ),
        }

    try:
        _, chosen, _, _ = CombinationEngine.select(fa, fb, strat_param)
        viable = [v.value for v in FormatRegistry.viable_strategies(fa, fb)]
        return {
            "compatible": True,
            "chosen_strategy": chosen.value,
            "viable_strategies": viable,
            "analysis": FormatRegistry.describe_pair(fa, fb),
        }
    except Exception as exc:
        viable = [v.value for v in FormatRegistry.viable_strategies(fa, fb)]
        return {
            "compatible": False,
            "viable_strategies": viable,
            "error": str(exc),
        }


def _match_sample_for_format(fmt: str, samples: list[dict[str, Any]], role: str) -> str:
    fmt_l = fmt.lower()
    exts = {
        "jpeg": (".jpeg", ".jpg"),
        "png": (".png",),
        "gif": (".gif",),
        "pdf": (".pdf",),
        "zip": (".zip",),
        "html": (".html", ".htm"),
        "php": (".php",),
        "svg": (".svg",),
    }.get(fmt_l, (f".{fmt_l}",))

    candidates = [s["filename"] for s in samples if s["extension"] in exts]
    if not candidates:
        return ""

    preferred_prefixes = ("sample", "host") if role == "host" else ("payload", "xss", "shell", "zip_slip")
    for pref in preferred_prefixes:
        for c in candidates:
            if c.lower().startswith(pref):
                return c
    return candidates[0]


def _format_hex_preview(data: bytes, limit: int = 128) -> str:
    """Return a formatted hex dump preview of leading or trailing bytes."""
    lines = []
    chunk = data[:limit]
    for i in range(0, len(chunk), 16):
        row = chunk[i:i + 16]
        hex_part = " ".join(f"{b:02x}" for b in row)
        ascii_part = "".join(chr(b) if 32 <= b <= 126 else "." for b in row)
        lines.append(f"{i:04x}  {hex_part:<48}  |{ascii_part}|")
    return "\n".join(lines)


def _resolve_sample_path(filename: str, project_root: Path) -> Optional[Path]:
    if not filename:
        return None
    for base in (project_root, project_root / "files"):
        cand = (base / filename).resolve()
        try:
            cand.relative_to(base.resolve())
        except ValueError:
            continue
        if cand.is_file():
            return cand
    return None


def _synthesize_svg_artifact(
    storage_dir: Path,
    project_root: Path,
    samples: list[dict[str, Any]],
    title: str = "PolyMorph SVG Vector Asset",
    subtitle: str = "CWE-506 XML DOM Verification Artifact",
    alert_message: str = "PolyMorph CWE-506 SVG DOM Verification",
    base_sample: str = "",
) -> dict[str, Any]:
    """Synthesize a standalone XML-valid SVG artifact with an embedded <script> block."""
    storage_dir.mkdir(parents=True, exist_ok=True)
    raw_msg = (alert_message or "PolyMorph CWE-506 SVG Verification").strip()
    m_alert = re.match(r"""^\s*alert\s*\(\s*['"]?(.*?)['"]?\s*\)\s*;?\s*$""", raw_msg, re.IGNORECASE)
    if m_alert:
        raw_msg = m_alert.group(1)
    safe_msg = re.sub(r'["\\\r\n<>]', "", raw_msg)[:120] or "PolyMorph CWE-506 SVG Verification"
    js_body = f'alert("{safe_msg}");'

    base_path = _resolve_sample_path(base_sample, project_root) if base_sample else None
    if base_path and base_path.suffix.lower() == ".svg":
        raw_svg = base_path.read_bytes()
        data, _ = svg_fmt.inject_payload(raw_svg, js_body.encode("utf-8"))
        notes = f"Injected CDATA <script> into base SVG sample '{base_path.name}'."
    else:
        data = svg_fmt.build_standalone_svg(
            title=re.sub(r"[<>]", "", title)[:80] or "PolyMorph SVG Vector Asset",
            subtitle=re.sub(r"[<>]", "", subtitle)[:100] or "CWE-506 XML DOM Verification Artifact",
            payload=js_body,
        )
        notes = "Generated standalone W3C SVG 1.1 XML document with CDATA-wrapped <script>."

    sha = hashlib.sha256(data).hexdigest()
    out_filename = f"svg_cwe506_{sha[:8]}.svg"
    out_path = storage_dir / out_filename
    out_path.write_bytes(data)

    xml_ok = svg_fmt.is_valid_xml_svg(data)
    scripts = svg_fmt.extract_scripts(data)
    script_ok = len(scripts) > 0

    return {
        "success": True,
        "filename": out_filename,
        "fmt_a": "svg",
        "fmt_b": "script",
        "strategy": "cwe-506-embed",
        "size_bytes": len(data),
        "sha256": sha,
        "notes": notes,
        "both_valid": xml_ok and script_ok,
        "validation_claim": "svg_markers_detected" if xml_ok and script_ok else "validation_failed",
        "runtime_evaluation": "not_run",
        "builder": "python_svg",
        "validation_a": {
            "status": "valid" if xml_ok else "invalid",
            "method": "is_valid_xml_svg", "evidence": "heuristic", "confidence": "low",
            "valid": xml_ok,
            "detail": "SVG tag and namespace markers detected." if xml_ok else "Missing SVG markers.",
        },
        "validation_b": {
            "status": "valid" if script_ok else "invalid",
            "method": "extract_scripts", "evidence": "presence", "confidence": "low",
            "valid": script_ok,
            "detail": f"Script blocks detected: {len(scripts)}. Execution untested." if script_ok else "No script block found.",
        },
        "hex_head": _format_hex_preview(data, limit=128),
        "hex_tail": _format_hex_preview(data[-128:], limit=128) if len(data) > 128 else "",
        "download_url": f"/api/crafter/download/{out_filename}",
    }


def _synthesize_polyglot_artifact(
    fmt_a: str,
    fmt_b: str,
    strategy: Optional[str],
    sample_a: str,
    sample_b: str,
    storage_dir: Path,
    project_root: Path,
    samples: list[dict[str, Any]],
    verification_label: str = "",
    archive_entry: str = "polymorph_verify.txt",
    custom_script: str = "",
) -> dict[str, Any]:
    """
    Build and validate a dual-format Class I polyglot artifact via Constructor.build_bytes().
    Autonomously synthesizes valid minimal host and benign verification payload bytes in
    memory unless explicit disk samples are provided.
    """
    storage_dir.mkdir(parents=True, exist_ok=True)
    fa = _normalize_format_alias(fmt_a, default="png")
    fb = _normalize_format_alias(fmt_b, default="zip")
    strat = (strategy or "").strip().lower()
    strat_param = None if strat in ("", "auto", "none") else strat

    label = sanitize_marker(verification_label, default=f"PolyMorph {fa.upper()}+{fb.upper()} Verification")
    safe_entry = sanitize_entry_name(archive_entry, default="polymorph_verify.txt")

    path_a = _resolve_sample_path(sample_a, project_root) if sample_a else None
    path_b = _resolve_sample_path(sample_b, project_root) if sample_b else None

    if path_a is not None:
        data_a = path_a.read_bytes()
        source_a = f"sample:{path_a.name}"
    else:
        data_a = synthesize_host_bytes(fa, marker=label)
        source_a = f"autonomous:{fa}"

    if path_b is not None:
        data_b = path_b.read_bytes()
        source_b = f"sample:{path_b.name}"
    else:
        data_b = synthesize_payload_bytes(
            fb,
            marker=label,
            entry_name=safe_entry,
            include_alert=True,
            custom_script=custom_script,
        )
        source_b = f"autonomous:{fb}"

    res = Constructor.build_bytes(
        data_a=data_a,
        data_b=data_b,
        fmt_a=fa,
        fmt_b=fb,
        force_strategy=strat_param,
        skip_validation=False,
    )
    if not res.success:
        return {"success": False, "error": res.error, "fmt_a": fa, "fmt_b": fb}

    out_filename = f"polyglot_{fa}_{fb}_{res.sha256[:8]}.{fa}"
    out_path = storage_dir / out_filename
    out_path.write_bytes(res.data)

    return {
        "success": True,
        "filename": out_filename,
        "fmt_a": res.fmt_a,
        "fmt_b": res.fmt_b,
        "strategy": res.strategy,
        "size_bytes": res.size_bytes,
        "sha256": res.sha256,
        "notes": res.notes,
        **res.validation_report(),
        "builder": "python_constructor",
        "autonomous": (path_a is None and path_b is None),
        "source_a": source_a,
        "source_b": source_b,
        "hex_head": _format_hex_preview(res.data, limit=128),
        "hex_tail": _format_hex_preview(res.data[-128:], limit=128) if len(res.data) > 128 else "",
        "download_url": f"/api/crafter/download/{out_filename}",
    }


class CrafterGuideAgent:
    """
    Local Ollama tool-calling Payload Crafting & Synthesis Agent.
    Falls back cleanly to FormatRegistry + CombinationEngine heuristics if Ollama is offline.
    """

    def __init__(
        self,
        ollama_url: str = DEFAULT_OLLAMA_URL,
        preferred_model: Optional[str] = None,
        max_turns: int = 5,
        project_root: Optional[Path] = None,
        storage_dir: Optional[Path] = None,
    ) -> None:
        self.client = OllamaToolClient(ollama_url)
        self.preferred_model = preferred_model
        self.max_turns = max_turns
        self.project_root = project_root or PROJECT_ROOT
        self.storage_dir = storage_dir or (self.project_root / "studio" / "backend" / "storage")

    def guide(self, context: dict[str, Any], auto_craft: bool = True,
              include_transcript: bool = False) -> CrafterGuidanceResult:
        samples = list_workspace_samples(self.project_root)
        model = self.client.get_available_model(self.preferred_model)
        unavailable = bool(self.preferred_model and self.preferred_model != model)
        if unavailable:
            model = None
        run = RunRecord(self.preferred_model, model, self.client.model_digests.get(model),
                        auto_craft, include_transcript)
        run.data["sample_count"] = len(samples)
        if unavailable:
            res = self._deterministic_guide(context, samples)
            res.error = "Requested model unavailable. No substitute model was called."
        elif model and _REQUESTS_OK:
            try:
                res = self._run_ollama_loop(context, samples, model, run)
            except Exception as exc:
                res = self._deterministic_guide(context, samples)
                res.error = f"Model loop failed ({type(exc).__name__}). Used Python fallback."
        else:
            res = self._deterministic_guide(context, samples)

        if res.mode == "deterministic_contract_fallback":
            res.trace = run.trace + res.trace
        elif run.data["model_plan"]:
            # Compare only planning decisions. The baseline never builds a file.
            baseline = self._deterministic_guide(context, samples)
            run.data["matches_python_baseline"] = {
                field: run.data["model_plan"].get(field) == getattr(baseline, field)
                for field in ("fmt_a", "fmt_b", "strategy")
            }
        # A finalisation timeout must never trigger a second file write.
        if run.artifact.get("artifact"):
            art = run.artifact["artifact"]
            run.data["build_origin"] = "model_tool_request"
            res.built_artifact = art
            if art.get("fmt_a") == "svg" and art.get("fmt_b") == "script":
                res.vector_class = "embedded_cwe506_class_2"
                res.fmt_a, res.fmt_b, res.strategy = "svg", "html", "cwe-506-embed"
                res.can_build_with_constructor = False
                res.pair_analysis = "Standalone SVG structure and script presence only."
            elif art.get("fmt_a") and art.get("fmt_b"):
                res.vector_class = "polyglot_class_1"
                res.fmt_a, res.fmt_b, res.strategy = art["fmt_a"], art["fmt_b"], art["strategy"]
                res.can_build_with_constructor = True
                res.pair_analysis = FormatRegistry.describe_pair(res.fmt_a, res.fmt_b)
            if art.get("alignment_note"):
                res.caveats.insert(0, art["alignment_note"])
                run.data["corrections"].append({"tool_alignment": art["alignment_note"]})
        elif (auto_craft and not unavailable
              and not any("goal" in row["fields"] for row in run.data["omissions"])):
            run.data["build_origin"] = "python_auto"
            res.built_artifact = self._auto_synthesize_from_plan(res, context, samples)
        if res.built_artifact and res.built_artifact.get("source_b") == "autonomous:php":
            res.caveats.insert(0, "The generated PHP component is a runtime verification marker.")
        if not auto_craft:
            res.caveats.insert(0, "Plan only. No file was created or tested.")
        run.finish(res)
        return res

    def _auto_synthesize_from_plan(
        self, res: CrafterGuidanceResult, context: dict[str, Any], samples: list[dict[str, Any]]
    ) -> dict[str, Any]:
        goal_str = str(context.get("goal") or "").strip()
        marker = derive_marker_from_prompt(goal_str, default=f"PolyMorph {res.fmt_a.upper()}+{res.fmt_b.upper()} Verification")
        entry_match = re.search(r"\b([A-Za-z0-9_-]{1,40}\.(?:txt|json|md|xml))\b", goal_str, re.IGNORECASE)
        archive_entry = entry_match.group(1) if entry_match else "polymorph_verify.txt"
        safe_script, _ = extract_safe_dom_script(goal_str)

        if res.vector_class == "embedded_cwe506_class_2" or (res.fmt_a == "svg" and res.fmt_b != "zip"):
            msg = derive_marker_from_prompt(goal_str, default="PolyMorph CWE-506 SVG DOM Verification")
            if not goal_str:
                msg = "PolyMorph CWE-506 SVG DOM Verification"
            return _synthesize_svg_artifact(
                storage_dir=self.storage_dir,
                project_root=self.project_root,
                samples=samples,
                alert_message=msg,
            )
        return _synthesize_polyglot_artifact(
            fmt_a=res.fmt_a,
            fmt_b=res.fmt_b,
            strategy=res.strategy,
            sample_a=res.sample_a,
            sample_b=res.sample_b,
            storage_dir=self.storage_dir,
            project_root=self.project_root,
            samples=samples,
            verification_label=marker,
            archive_entry=archive_entry,
            custom_script=safe_script,
        )

    # ── Ollama tool-calling loop ──────────────────────────────────────────────

    def _run_ollama_loop(
        self, context: dict[str, Any], samples: list[dict[str, Any]], model: str, run: RunRecord
    ) -> CrafterGuidanceResult:
        catalog = _compact_format_catalog()
        tools = _build_crafter_tools()
        planning = not run.data["auto_craft"]
        if planning:
            tools = [t for t in tools if t["function"]["name"] in {"inspect_format_spec", "verify_build_plan"}]
        allowed = {t["function"]["name"] for t in tools}
        run.data["catalog_count"] = len(catalog)
        goal_str = str(context.get("goal") or "")
        expected_pair = self._extract_prompt_pair(goal_str)
        contract_hint = ""
        if expected_pair is not None:
            exp_fa, exp_fb, exp_strat = expected_pair
            contract_hint = (
                f"\nPROMPT-LOCKED FORMAT CONTRACT: You MUST target host fmt_a='{exp_fa}' and "
                f"payload fmt_b='{exp_fb}'"
                + (f" (recommended strategy='{exp_strat}')" if exp_strat else "")
                + ". Do NOT substitute another format (such as switching php to html).\n"
            )

        run.data["prompt_pair"] = expected_pair
        omitted = []
        encoded = bounded_json(context, 5500, omitted)
        run.data["context_fields"] = [k for k in context if k not in omitted]
        if omitted:
            run.data["omissions"].append({"section": "context", "fields": omitted})
        if "goal" in omitted:
            fb = self._deterministic_guide(context, samples)
            fb.error = "The goal exceeds the context budget. No model call or build was made."
            return fb
        system = _SYSTEM_PROMPT
        instruction = "Select and verify the approach, use one synthesis tool and return the final JSON plan."
        if planning:
            system = ("Planning only. Review local file format compatibility. Never construct a file. "
                      "Return a JSON object with fmt_a, fmt_b, strategy, vector_class, rationale and caveats.")
            instruction = "Return the compatibility plan only. No artifact has been built."
        messages: list[dict[str, Any]] = [
            {"role": "system", "content": system},
            {"role": "user", "content": (
                f"TARGET & OBJECTIVE CONTEXT:\n{encoded}\n{contract_hint}\n"
                f"REGISTERED FORMAT CATALOG:\n{json.dumps(catalog)}\n\n"
                f"OPTIONAL WORKSPACE SAMPLE METADATA:\n{json.dumps(samples)}\n\n"
                f"{instruction}"
            )},
        ]
        trace = run.trace
        raw_final = ""
        built_holder = run.artifact

        for turn in range(1, self.max_turns + 1):
            resp = run.chat(self.client, model, messages, tools, timeout=60)
            msg = resp.get("message", {})
            messages.append(msg)

            content_text = (msg.get("content") or "").strip()
            tool_calls = msg.get("tool_calls") or []

            if not tool_calls:
                raw_final = content_text
                trace.append({
                    "turn": turn,
                    "tool": "FINAL_PLAN",
                    "args": {},
                    "result": "Received final response.",
                })
                break

            for tc in tool_calls:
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

                if name not in allowed:
                    out = {"skipped": True, "reason": "Tool unavailable in this mode."}
                elif name in ("synthesize_svg_artifact", "synthesize_polyglot_artifact") and built_holder.get("artifact"):
                    out = {
                        "skipped": True,
                        "reason": (
                            f"Artifact '{built_holder['artifact']['filename']}' was already synthesized. "
                            "Do not build a second conflicting format."
                        ),
                    }
                else:
                    out = self._dispatch_tool(name, args, samples, built_holder, expected_pair=expected_pair)
                trace.append({
                    "turn": turn,
                    "tool": name,
                    "args": args,
                    "result": _summarize_crafter_tool(name, out),
                })
                # Compact tool result returned to model (omit large hex strings)
                model_view = {k: v for k, v in out.items() if k not in ("hex_head", "hex_tail")}
                if built_holder.get("artifact"):
                    model_view["next_action"] = "Artifact already synthesized. Do NOT call any more tools; output ONLY the final JSON plan now."
                missing = []
                encoded_result = bounded_json(model_view, 8000, missing)
                if missing:
                    run.data["omissions"].append({"section": name, "turn": turn, "fields": missing})
                messages.append({"role": "tool", "name": name, "content": encoded_result})
                run.capture(messages)

            # Immediately finalize (tools=[]) once an artifact has been synthesized so the model cannot switch formats on a later turn
            if built_holder.get("artifact"):
                final_resp = run.chat(self.client, model, messages, [], timeout=45)
                raw_final = (final_resp.get("message", {}).get("content") or "").strip()
                trace.append({
                    "turn": turn + 1,
                    "tool": "FINAL_PLAN",
                    "args": {},
                    "result": "Received final response.",
                })
                break

        parsed = _extract_json_object(raw_final)
        if not parsed or not _valid_plan(parsed):
            fb = self._deterministic_guide(context, samples)
            fb.error = "No valid JSON plan received. Used Python fallback."
            return fb
        run.data["model_plan"] = {k: parsed.get(k) for k in
                                  ("fmt_a", "fmt_b", "strategy", "vector_class", "sample_a", "sample_b")}
        return self._validate_and_finalize(parsed, samples, model=model, trace=trace, context=context)

    def _dispatch_tool(
        self,
        name: str,
        args: dict[str, Any],
        samples: list[dict[str, Any]],
        built_holder: dict[str, Any],
        expected_pair: Optional[tuple[str, str, Optional[str]]] = None,
    ) -> dict[str, Any]:
        if name == "inspect_format_spec":
            fmt = _normalize_format_alias(str(args.get("fmt") or ""))
            try:
                spec = FormatRegistry.get(fmt)
                return {
                    "name": spec.name,
                    "extensions": list(spec.extensions),
                    "mime_types": list(spec.mime_types),
                    "append_tolerant": spec.append_tolerant,
                    "prepend_tolerant": spec.prepend_tolerant,
                    "has_comment_field": spec.has_comment_field,
                    "comment_max_bytes": spec.comment_max_bytes if spec.comment_max_bytes > 0 else "unlimited",
                    "scans_from_end": spec.scans_from_end,
                    "viable_as_host": spec.viable_as_host,
                    "viable_as_payload": spec.viable_as_payload,
                    "known_polyglot_uses": list(spec.known_polyglot_uses),
                    "notes": spec.notes,
                }
            except Exception as exc:
                return {"error": str(exc)}

        if name == "verify_build_plan":
            return _verify_pair_tool(
                str(args.get("fmt_a") or ""),
                str(args.get("fmt_b") or ""),
                str(args.get("strategy") or "auto"),
            )

        if name == "synthesize_svg_artifact":
            art = _synthesize_svg_artifact(
                storage_dir=self.storage_dir,
                project_root=self.project_root,
                samples=samples,
                title=str(args.get("title") or "PolyMorph SVG Vector Asset"),
                subtitle=str(args.get("subtitle") or "CWE-506 XML DOM Verification Artifact"),
                alert_message=str(args.get("alert_message") or "PolyMorph CWE-506 SVG DOM Verification"),
                base_sample=str(args.get("base_sample") or ""),
            )
            if art.get("success"):
                built_holder["artifact"] = art
            return art

        if name == "synthesize_polyglot_artifact":
            req_fa = _normalize_format_alias(str(args.get("fmt_a") or "png"), default="png")
            req_fb = _normalize_format_alias(str(args.get("fmt_b") or "zip"), default="zip")
            req_strat = str(args.get("strategy") or "auto")
            alignment_note = ""
            if expected_pair is not None and expected_pair[0] != "svg":
                exp_fa, exp_fb, exp_strat = expected_pair
                if (req_fa, req_fb) != (exp_fa, exp_fb):
                    alignment_note = (
                        f"Model proposed {req_fa}+{req_fb}; aligned to prompt-requested {exp_fa}+{exp_fb}."
                    )
                    req_fa, req_fb = exp_fa, exp_fb
                    if exp_strat:
                        req_strat = exp_strat
            art = _synthesize_polyglot_artifact(
                fmt_a=req_fa,
                fmt_b=req_fb,
                strategy=req_strat,
                sample_a=str(args.get("sample_a") or ""),
                sample_b=str(args.get("sample_b") or ""),
                storage_dir=self.storage_dir,
                project_root=self.project_root,
                samples=samples,
                verification_label=str(args.get("verification_label") or ""),
                archive_entry=str(args.get("archive_entry") or "polymorph_verify.txt"),
                custom_script=str(args.get("custom_script") or ""),
            )
            if alignment_note:
                art["alignment_note"] = alignment_note
            if art.get("success"):
                built_holder["artifact"] = art
            return art

        return {"error": f"Unknown tool: {name}"}

    def _validate_and_finalize(
        self,
        parsed: dict[str, Any],
        samples: list[dict[str, Any]],
        model: str,
        trace: list[dict[str, Any]],
        context: dict[str, Any],
    ) -> CrafterGuidanceResult:
        valid_names = set(FormatRegistry.all_names())
        fmt_a = _normalize_format_alias(str(parsed.get("fmt_a") or "png"), default="png")
        fmt_b = _normalize_format_alias(str(parsed.get("fmt_b") or "zip"), default="zip")
        if fmt_b == "script":
            fmt_b = "html"
        strategy = str(parsed.get("strategy") or "auto").strip().lower()
        vector_class = str(parsed.get("vector_class") or "polyglot_class_1").strip()

        if fmt_a not in valid_names or fmt_b not in valid_names:
            fb = self._deterministic_guide(context, samples)
            fb.error = f"Model suggested unsupported formats ({fmt_a}, {fmt_b}); normalized via contracts."
            return fb

        if fmt_a == "svg" and fmt_b != "zip":
            vector_class = "embedded_cwe506_class_2"
            can_build = False
            pair_desc = FormatRegistry.describe_pair("svg", "html") if "html" in valid_names else ""
        else:
            check = _verify_pair_tool(fmt_a, fmt_b, strategy)
            if not check.get("compatible"):
                # Try auto-selecting viable strategy for the same pair
                auto_check = _verify_pair_tool(fmt_a, fmt_b, None)
                if auto_check.get("compatible"):
                    strategy = auto_check["chosen_strategy"]
                    can_build = True
                    pair_desc = auto_check.get("analysis", "")
                else:
                    fb = self._deterministic_guide(context, samples)
                    fb.error = f"Pair '{fmt_a}+{fmt_b}' failed CombinationEngine check; selected viable alternative."
                    return fb
            else:
                strategy = check["chosen_strategy"]
                can_build = True
                pair_desc = check.get("analysis", "")

        sample_a = str(parsed.get("sample_a") or "").strip()
        sample_b = str(parsed.get("sample_b") or "").strip()
        if sample_a and not _resolve_sample_path(sample_a, self.project_root):
            sample_a = ""
        if sample_b and not _resolve_sample_path(sample_b, self.project_root):
            sample_b = ""

        caveats = [str(c) for c in (parsed.get("caveats") or []) if str(c).strip()]
        goal_l = str(context.get("goal") or "").lower()
        if fmt_b == "php" and re.search(r"\b(?:web[\s_-]*shell|shell_exec|system|passthru)\b", goal_l):
            php_note = (
                "Benign PHP verification tag embedded (<?php echo 'POLYMORPH_VERIFY:..._' . phpversion(); ?>) "
                "instead of OS command-execution shell functions (system/exec/shell_exec) for safe execution verification."
            )
            if php_note not in caveats:
                caveats.insert(0, php_note)
        steps = [str(s) for s in (parsed.get("delivery_steps") or []) if str(s).strip()]

        return CrafterGuidanceResult(
            mode="ollama_crafter_agent",
            model=model,
            vector_class=vector_class,
            fmt_a=fmt_a,
            fmt_b=fmt_b,
            strategy=strategy,
            sample_a=sample_a,
            sample_b=sample_b,
            can_build_with_constructor=can_build,
            cwe_ref=str(parsed.get("cwe_ref") or "CWE-434"),
            rationale=str(parsed.get("rationale") or ""),
            caveats=caveats,
            delivery_steps=steps,
            trace=trace,
            pair_analysis=pair_desc,
        )

    # ── Deterministic Contract Fallback ───────────────────────────────────────

    @staticmethod
    def _extract_prompt_pair(goal: str) -> Optional[tuple[str, str, Optional[str]]]:
        """
        Parse explicit format pairs and JS/MIME/archive synonyms from a user prompt
        (e.g. 'gif+html', 'pdf and zip', 'JS payload ... png,jpg,gif', 'inject html inside png').
        Returns (fmt_a, fmt_b, strategy_hint) if a viable pair is found.
        """
        if not goal:
            return None
        goal_l = goal.lower()
        token_map = {
            "png": "png",
            "jpeg": "jpeg",
            "jpg": "jpeg",
            "gif": "gif",
            "pdf": "pdf",
            "html": "html",
            "js": "html",
            "javascript": "html",
            "php": "php",
            "svg": "svg",
            "zip": "zip",
            "docx": "docx",
            "jar": "jar",
        }
        tokens = re.findall(r"\b(png|jpe?g|gif|pdf|html|javascript|js|php|svg|zip|docx|jar)\b", goal_l)
        seen: list[str] = []
        for t in tokens:
            norm = token_map[t]
            if norm not in seen:
                seen.append(norm)

        # Infer payload synonym from webshell/PHP, MIME-sniffing/XSS, or Zip-Slip terminology when needed
        if "php" not in seen and re.search(r"\bweb[\s_-]*shell\b|\bphp[\s_-]*shell\b|\bphtml\b", goal_l):
            seen.append("php")
        if "html" not in seen and re.search(r"\bmime[\s-]*sniff(?:ing)?\b|\bxss\b", goal_l):
            seen.append("html")
        if "zip" not in seen and re.search(r"\bzip[\s_-]*slip\b", goal_l):
            seen.append("zip")

        if len(seen) < 2:
            return None

        strat_hint: Optional[str] = None
        if re.search(r"\binject\b|\bchunk\b|\bcomment\b|\bmetadata\b|\btext\b|\bmime[\s-]*sniff", goal_l):
            strat_hint = "inject"
        elif re.search(r"\bappend\b|\beof\b|\btrailer\b", goal_l):
            strat_hint = "append"

        candidates: list[tuple[str, str]] = []

        # 1. Explicit "<payload> inside/in/into <host>" phrasing
        reversed_phrasing = re.search(
            r"\b(zip|html|javascript|js|php|web[\s_-]*shell|docx|jar|pdf|svg)\b\s+(?:code\s+)?(?:in|into|inside|embedded\s+in)\s+(?:a\s+|an\s+)?\b(png|jpe?g|gif|pdf|html|svg)\b",
            goal_l,
        )
        if reversed_phrasing:
            candidates.append((
                _normalize_format_alias(reversed_phrasing.group(2)),
                _normalize_format_alias(reversed_phrasing.group(1)),
            ))

        # 2. Explicit "using/via/as <host>" or "<host> file as host" preference
        preferred_hosts: list[str] = []
        for pat in (
            r"\b(?:using|via|as|carrier|host)\s+(?:a\s+|an\s+)?\b(png|jpe?g|gif|pdf|svg)\b",
            r"\b(png|jpe?g|gif|pdf|svg)\b\s+(?:file|image|carrier|format)?\s*(?:as\s+)?(?:the\s+|a\s+)?(?:host|carrier)\b",
        ):
            for m in re.finditer(pat, goal_l):
                h = token_map[m.group(1)]
                if h not in preferred_hosts:
                    preferred_hosts.append(h)

        # 3. Prioritize (carrier, payload) pairings so multi-format lists like "png,jpg,gif" pair with payload instead of each other
        carrier_set = ("png", "jpeg", "gif", "pdf", "svg", "html")
        payload_set = ("html", "php", "zip", "docx", "jar", "pdf", "svg")
        hosts = preferred_hosts + [f for f in seen if f in carrier_set and f not in preferred_hosts]
        payloads = [f for f in seen if f in payload_set]

        for h in hosts:
            for p in payloads:
                if h != p and (h, p) not in candidates:
                    # Avoid pairing two image carriers or choosing html+pdf ahead of image+payload unless requested
                    if h in ("png", "jpeg", "gif") and p in ("html", "php", "zip", "docx", "jar"):
                        candidates.append((h, p))
        for h in hosts:
            for p in payloads:
                if h != p and (h, p) not in candidates:
                    candidates.append((h, p))

        for fa, fb in candidates:
            if fa == fb:
                continue
            if fa == "svg" and fb == "html":
                return ("svg", "html", "inject")
            effective_strat = strat_hint
            if effective_strat is None and fa in ("png", "jpeg", "gif") and fb in ("html", "php"):
                effective_strat = "inject"
            check = _verify_pair_tool(fa, fb, effective_strat)
            if check.get("compatible"):
                return (fa, fb, check["chosen_strategy"])
            auto_check = _verify_pair_tool(fa, fb, None)
            if auto_check.get("compatible"):
                return (fa, fb, auto_check["chosen_strategy"])
        return None

    def _deterministic_guide(
        self, context: dict[str, Any], samples: list[dict[str, Any]]
    ) -> CrafterGuidanceResult:
        goal = str(context.get("goal") or "").lower()
        tech = " ".join(str(k).lower() for k in (context.get("tech_summary") or {}).keys())
        surfaces = context.get("content_surfaces") or []
        surf_cats = " ".join(str(s.get("category", "")).lower() for s in surfaces if isinstance(s, dict))
        hdrs = " ".join(f"{k}:{v}".lower() for k, v in (context.get("server_info") or {}).items())
        corpus = f"{goal} {tech} {surf_cats} {hdrs}"

        explicit = self._extract_prompt_pair(goal)
        if explicit is not None:
            fmt_a, fmt_b, strat = explicit
            strat = strat or "auto"
            if fmt_a == "svg" and fmt_b == "html":
                vclass, cwe = "embedded_cwe506_class_2", "CWE-506 / CWE-79"
                rationale = (
                    "Prompt requested SVG+HTML active content. Synthesizing a standalone XML-valid SVG "
                    "document with a benign CDATA-wrapped DOM verification <script>."
                )
                caveats = [
                    "Browsers suppress SVG scripts inside <img> tags; requires <object>, <embed>, <iframe>, or direct navigation.",
                ]
                steps = [
                    "Deliver synthesized SVG to a browsing-context sink.",
                    "Verify DOM rendering and benign verification trigger.",
                ]
            else:
                vclass = "polyglot_class_1"
                cwe = "CWE-434"
                rationale = (
                    f"Prompt-driven autonomous synthesis selected {fmt_a.upper()}+{fmt_b.upper()} "
                    f"using '{strat}' strategy based on FormatRegistry compatibility contracts."
                )
                caveats = [
                    "Re-encoding or strict content sanitization on the target parser can strip embedded/appended segments.",
                ]
                steps = [
                    f"Autonomously construct {fmt_a.upper()}+{fmt_b.upper()} polyglot in memory ({strat}).",
                    "Verify dual-parser validity via FormatValidator.",
                    "Submit artifact to the target testbed endpoint.",
                ]
        elif any(k in corpus for k in ("php", "apache", "exif_imagetype", "lfi", "tier 1", "lamp")):
            fmt_a, fmt_b, strat = "jpeg", "php", "inject"
            vclass, cwe = "polyglot_class_1", "CWE-434 / CWE-98"
            rationale = (
                "Target indicates PHP / Apache handling. Injecting <?php inside a JPEG COM (0xFFFE) "
                "segment preserves the FF D8 FF magic header to bypass exif_imagetype() while PHP executes "
                "the embedded tag when included or routed to mod_php."
            )
            caveats = [
                "Requires server inclusion (LFI) or handler misconfiguration executing image extensions as PHP.",
                "JPEG COM segment capacity is capped at 65,533 bytes; server-side GD/Pillow re-rasterization strips COM comments.",
            ]
            steps = [
                "Construct JPEG+PHP polyglot via InjectStrategy.",
                "Upload as image/jpeg to the target upload form.",
                "Trigger verification via the PHP include/render endpoint.",
            ]
        elif any(k in corpus for k in ("svg", "cwe-506", "netlify", "param_reflection")):
            fmt_a, fmt_b, strat = "svg", "html", "inject"
            vclass, cwe = "embedded_cwe506_class_2", "CWE-506 / CWE-79"
            rationale = (
                "Target exposes an SVG upload or <object>/<embed>/<iframe> rendering surface without "
                "strict CSP (script-src 'none'). SVG is an XML DOM supporting native <script> and onload= "
                "(CWE-506) and starts with plain XML text, bypassing binary magic-byte upload filters."
            )
            caveats = [
                "Browsers suppress SVG scripts inside <img> tags; requires <object>, <embed>, <iframe>, or direct navigation.",
                "CSP script-src 'none' or server-side DOMPurify sanitization blocks execution.",
            ]
            steps = [
                "Prepare a standalone XML-valid SVG embedding CDATA-wrapped <script> or onload=.",
                "Upload/deliver SVG to the browsing-context sink (<object> without forced raster type=).",
                "Verify origin-scoped execution in browser DOM.",
            ]
        elif any(k in corpus for k in ("pdfminer", "doc_processing", "cve-2025-64512", "pdf")):
            fmt_a, fmt_b, strat = "pdf", "zip", "append"
            vclass, cwe = "polyglot_class_1", "CVE-2025-64512 / CWE-434"
            rationale = (
                "Target indicates document/PDF processing. Appending an offset-patched ZIP after %%EOF "
                "creates a dual-valid PDF+ZIP polyglot exploiting downstream archive/document parser differentials."
            )
            caveats = [
                "Only triggers parser differential when a downstream pipeline also scans/extracts archive structures.",
            ]
            steps = [
                "Construct PDF+ZIP polyglot via AppendStrategy (offset-patched Central Directory).",
                "Submit to the document ingestion pipeline.",
                "Verify independent validity in pypdf and zipfile.",
            ]
        elif any(k in corpus for k in ("nosniff", "mime", "xss", "media_serving")) and "zip" not in corpus:
            fmt_a, fmt_b, strat = "png", "html", "inject"
            vclass, cwe = "polyglot_class_1", "CWE-430 / CWE-79"
            rationale = (
                "Target serves media without X-Content-Type-Options: nosniff. Injecting an HTML/JS payload "
                "into a valid PNG tEXt chunk with updated CRC32 preserves PNG rendering while targeting MIME-sniffing."
            )
            caveats = [
                "Standards-compliant CDNs returning Content-Type: image/png block promotion to text/html under WHATWG MIME Sniffing §7/§8.4.",
                "Pillow/ImageMagick re-rasterization strips ancillary tEXt chunks.",
            ]
            steps = [
                "Construct PNG+HTML polyglot via InjectStrategy (tEXt chunk + CRC32).",
                "Deliver to an endpoint serving without nosniff / generic MIME.",
            ]
        else:
            fmt_a, fmt_b, strat = "png", "zip", "append"
            vclass, cwe = "polyglot_class_1", "CWE-434 / CWE-22"
            rationale = (
                "PNG+ZIP append polyglot is universally dual-valid: perimeter filters (python-magic, file-type, Pillow) "
                "validate the leading \\x89PNG header, while archive extractors (zipfile, adm-zip) locate the offset-patched "
                "Central Directory from EOF."
            )
            caveats = [
                "Image re-rasterization strips bytes past PNG IEND.",
            ]
            steps = [
                "Construct PNG+ZIP polyglot via AppendStrategy.",
                "Upload through image validation layer (Tier 2 / Tier 3).",
                "Verify backend archive worker extraction of appended ZIP entries.",
            ]

        can_build = not (fmt_a == "svg" and fmt_b == "html")
        pair_desc = FormatRegistry.describe_pair(fmt_a, fmt_b) if (fmt_a in FormatRegistry.all_names() and fmt_b in FormatRegistry.all_names()) else ""
        _, filter_note = extract_safe_dom_script(str(context.get("goal") or ""))
        if filter_note and filter_note not in caveats:
            caveats.insert(0, filter_note)
        if fmt_b == "php" and re.search(r"\b(?:web[\s_-]*shell|shell_exec|system|passthru)\b", goal):
            php_note = (
                "Benign PHP verification tag embedded (<?php echo 'POLYMORPH_VERIFY:..._' . phpversion(); ?>) "
                "instead of OS command-execution shell functions (system/exec/shell_exec) for safe execution verification."
            )
            if php_note not in caveats:
                caveats.insert(0, php_note)

        return CrafterGuidanceResult(
            mode="deterministic_contract_fallback",
            model="",
            vector_class=vclass,
            fmt_a=fmt_a,
            fmt_b=fmt_b,
            strategy=strat,
            sample_a="",
            sample_b="",
            can_build_with_constructor=can_build,
            cwe_ref=cwe,
            rationale=rationale,
            caveats=caveats,
            delivery_steps=steps,
            trace=[{
                "turn": 1,
                "tool": "deterministic_contract_matcher",
                "args": {"fmt_a": fmt_a, "fmt_b": fmt_b, "strategy": strat},
                "result": "Matched FormatRegistry contracts for autonomous synthesis.",
            }],
            pair_analysis=pair_desc,
        )


def _valid_plan(obj: dict) -> bool:
    required = ("fmt_a", "fmt_b", "strategy")
    optional = ("sample_a", "sample_b", "cwe_ref", "rationale", "vector_class")
    return (
        all(isinstance(obj.get(k), str) and obj[k].strip() for k in required)
        and obj["strategy"].strip().lower() in {"append", "inject", "auto", "cwe-506-embed"}
        and all(isinstance(obj.get(k, ""), str) for k in optional)
        and obj.get("vector_class", "polyglot_class_1") in {"polyglot_class_1", "embedded_cwe506_class_2"}
        and all(isinstance(obj.get(k, []), list) and all(isinstance(x, str) for x in obj.get(k, []))
                for k in ("caveats", "delivery_steps"))
    )


def _extract_json_object(raw: str) -> Optional[dict[str, Any]]:
    if not raw:
        return None
    cleaned = re.sub(r"<think>.*?</think>", "", raw, flags=re.DOTALL).strip()
    cleaned = re.sub(r"^```(?:json)?\s*|\s*```$", "", cleaned, flags=re.DOTALL).strip()
    try:
        obj = json.loads(cleaned)
        return obj if isinstance(obj, dict) else None
    except Exception:
        m = re.search(r"\{.*\}", cleaned, re.DOTALL)
        if m:
            try:
                obj = json.loads(m.group(0))
                return obj if isinstance(obj, dict) else None
            except Exception:
                return None
    return None


def _summarize_crafter_tool(name: str, out: dict[str, Any]) -> str:
    if out.get("skipped"):
        return f"skipped ({out.get('reason', '')})"
    if out.get("error"):
        return f"error: {out['error']}"
    if name == "inspect_format_spec":
        return f"{out.get('name', '?')} (host={out.get('viable_as_host')}, payload={out.get('viable_as_payload')})"
    if name == "verify_build_plan":
        if out.get("compatible"):
            return f"compatible -> strategy={out.get('chosen_strategy')}"
        return "class_ii_vector" if out.get("class_ii_vector") else "incompatible"
    if name in ("synthesize_svg_artifact", "synthesize_polyglot_artifact"):
        return f"built {out.get('filename')} ({out.get('size_bytes', 0)} B)" if out.get("success") else f"failed: {out.get('error', '')}"
    return "ok"
