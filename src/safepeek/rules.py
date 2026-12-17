"""Rule loading and matching for safepeek indicators."""
from __future__ import annotations

import json
import os
import re

DEFAULT_RULES_PATH = os.path.join(
    os.path.dirname(os.path.abspath(__file__)), "data", "rules.json"
)


class Rule:
    def __init__(self, spec: dict):
        self.id = spec.get("id", "unnamed")
        self.kind = spec.get("kind", "regex")
        self.score = int(spec.get("score", 1))
        self.description = spec.get("description", "")
        self.pattern = spec.get("pattern")
        self.threshold = float(spec.get("threshold", 7.0))

    def check(self, result: dict):
        """Return (matched, reason). reason is None when not matched."""
        if self.kind == "regex":
            if not self.pattern:
                return False, None
            text = result.get("text", "")
            m = re.search(self.pattern, text)
            if m:
                return True, f"rule '{self.id}' matched: {m.group(0)[:60]!r}"
            return False, None
        if self.kind == "extension":
            if result.get("extension_mismatch"):
                detail = "; ".join(result["extension_mismatch"])[:120]
                return True, f"rule '{self.id}': extension mismatch ({detail})"
            return False, None
        if self.kind == "entropy":
            if result.get("high_entropy"):
                return True, f"rule '{self.id}': entropy {result['entropy']:.2f} > {self.threshold}"
            return False, None
        return False, None


def load_rules(path=None) -> list:
    if path is None:
        path = DEFAULT_RULES_PATH
    with open(path, "r", encoding="utf-8") as f:
        data = json.load(f)
    return [Rule(spec) for spec in data.get("rules", [])]
