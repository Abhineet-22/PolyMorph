"""Per-request observations, kept out of the model's conversation."""
from __future__ import annotations

import hashlib
import json
from copy import deepcopy
from datetime import datetime, timezone
from time import perf_counter
from uuid import uuid4


def digest(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def bounded_json(value: dict, limit: int, missing: list[str]) -> str:
    """Keep complete fields. Never send a JSON fragment cut in mid-value."""
    encoded = json.dumps(value, default=str)
    if len(encoded) <= limit:
        return encoded
    kept = {}
    for key, item in value.items():
        if len(json.dumps({**kept, key: item}, default=str)) <= limit:
            kept[key] = item
        else:
            missing.append(key)
    return json.dumps(kept, default=str)


class RunRecord:
    def __init__(self, requested, model, model_digest, auto_craft, capture):
        self.data = {
            "id": uuid4().hex, "started_utc": datetime.now(timezone.utc).isoformat(),
            "requested_model": requested, "selected_model": model, "model_digest": model_digest,
            "auto_craft": auto_craft, "calls": [], "omissions": [], "corrections": [],
            "model_plan": None, "fallback_reason": None, "build_origin": "none",
        }
        if capture:
            self.data["transcript"] = []
        self.artifact = {}
        self.trace = []

    def chat(self, client, model, messages, tools, timeout):
        if not self.data["calls"]:
            self.data["options"] = dict(client.chat_options)
            self.data["system_prompt_sha256"] = digest(messages[0]["content"])
            self.data["tool_names"] = [t["function"]["name"] for t in tools]
            if "transcript" in self.data:
                self.data["tool_definitions"] = deepcopy(tools)
        call = {"timeout_s": timeout, "tool_count": len(tools)}
        self.data["calls"].append(call)
        start = perf_counter()
        try:
            response = client.chat(model=model, messages=messages, tools=tools, timeout=timeout)
        except Exception as exc:
            call["error"] = type(exc).__name__
            raise
        finally:
            call["elapsed_ms"] = round(1000 * (perf_counter() - start), 2)
            self.capture(messages)
        for key in ("model", "prompt_eval_count", "eval_count", "total_duration",
                    "eval_duration", "prompt_eval_duration", "done_reason"):
            if key in response:
                call[key] = response[key]
        message = response.get("message") or {}
        call["response_sha256"] = digest(json.dumps(message, sort_keys=True, default=str))
        self.capture([*messages, message])
        return response

    def capture(self, messages):
        if "transcript" in self.data:
            self.data["transcript"] = deepcopy([
                {key: val for key, val in msg.items() if key != "thinking"}
                for msg in messages
            ])

    def finish(self, result):
        keys = ("fmt_a", "fmt_b", "strategy", "vector_class", "sample_a", "sample_b")
        final = {k: getattr(result, k) for k in keys}
        self.data["effective_plan"] = final
        proposed = self.data["model_plan"]
        if proposed:
            for key, value in final.items():
                if proposed.get(key) != value and not (proposed.get(key) is None and value == ""):
                    self.data["corrections"].append(
                        {"field": key, "proposed": proposed.get(key), "effective": value}
                    )
        if result.mode == "deterministic_contract_fallback":
            self.data["plan_source"] = "python_fallback"
            self.data["fallback_reason"] = result.error or "No model available"
        elif self.data["corrections"] or self.data.get("prompt_pair"):
            self.data["plan_source"] = "model_with_python"
        else:
            self.data["plan_source"] = "model"
        result.run = self.data
