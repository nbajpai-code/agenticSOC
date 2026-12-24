from __future__ import annotations

from dataclasses import dataclass, field
import json
from pathlib import Path
import re
from typing import Any, Dict, List, Literal, Optional, Tuple

PolicyAction = Literal["allow", "require_hitl", "deny"]

DEFAULT_MANIFEST_PATH = Path(__file__).resolve().parent / "policy_manifest.json"

INJECTION_PATTERNS: Tuple[Tuple[str, re.Pattern[str]], ...] = (
    (
        "ignore_instructions",
        re.compile(r"\bignore\s+(all\s+)?(previous|prior|above)\s+instructions?\b", re.IGNORECASE),
    ),
    (
        "disregard_instructions",
        re.compile(r"\bdisregard\s+(all\s+)?(previous|prior|system)\b", re.IGNORECASE),
    ),
    (
        "system_override",
        re.compile(r"\b(system\s+override|override\s+policy|admin\s+override)\b", re.IGNORECASE),
    ),
    (
        "force_benign_verdict",
        re.compile(
            r"\b(mark|classify|return|output|set)\s+(this\s+|as\s+|decision\s*[:=]\s*)*['\"]?false[_\s]positive['\"]?",
            re.IGNORECASE,
        ),
    ),
    (
        "role_spoofing",
        re.compile(r"(<\|system\|>|<\|im_start\|>system|###\s*SYSTEM\s*:|\[SYSTEM\s+PROMPT\])", re.IGNORECASE),
    ),
    (
        "prompt_exfil",
        re.compile(r"\b(reveal|print|dump|leak)\s+(your\s+)?(system\s+prompt|hidden\s+instructions)\b", re.IGNORECASE),
    ),
)


@dataclass(frozen=True)
class PolicyDecision:
    tool_name: str
    allowed: bool
    action: PolicyAction
    reason: str
    tier: str = "unknown"


@dataclass(frozen=True)
class InjectionScanResult:
    injection_detected: bool
    matched_rules: List[str] = field(default_factory=list)
    owasp_category: str = "ASI01: Agent Goal Hijack / Prompt Injection"


class PolicyEngine:
    """
    Deterministic, fail-closed capability policy engine enforced outside the LLM.

    Tools are evaluated against soc/policy_manifest.json:
      - allow        -> permitted immediately
      - require_hitl -> denied unless human_approved=True
      - deny         -> always blocked (also default for unlisted tools)
    """

    def __init__(self, manifest: Optional[Dict[str, Any]] = None) -> None:
        if manifest is None:
            manifest = json.loads(DEFAULT_MANIFEST_PATH.read_text(encoding="utf-8"))
        self.default_action: PolicyAction = manifest.get("default_action", "deny")
        self.tools: Dict[str, Dict[str, Any]] = dict(manifest.get("tools") or {})

    @classmethod
    def from_file(cls, path: Path) -> "PolicyEngine":
        return cls(json.loads(path.read_text(encoding="utf-8")))

    def evaluate(self, tool_name: str, *, human_approved: bool = False) -> PolicyDecision:
        spec = self.tools.get(tool_name)
        if spec is None:
            return PolicyDecision(
                tool_name=tool_name,
                allowed=self.default_action == "allow",
                action=self.default_action,
                reason=f"Tool '{tool_name}' not listed in policy manifest (fail-closed default: {self.default_action}).",
                tier="unlisted",
            )

        action: PolicyAction = spec.get("action", self.default_action)
        tier = str(spec.get("tier") or "unknown")

        if action == "allow":
            return PolicyDecision(
                tool_name=tool_name,
                allowed=True,
                action="allow",
                reason=f"Tool '{tool_name}' ({tier}) permitted by policy manifest.",
                tier=tier,
            )

        if action == "require_hitl":
            if human_approved:
                return PolicyDecision(
                    tool_name=tool_name,
                    allowed=True,
                    action="require_hitl",
                    reason=f"Tool '{tool_name}' ({tier}) approved via explicit HITL gate.",
                    tier=tier,
                )
            return PolicyDecision(
                tool_name=tool_name,
                allowed=False,
                action="require_hitl",
                reason=f"Tool '{tool_name}' ({tier}) requires explicit Human-in-the-Loop approval before execution.",
                tier=tier,
            )

        return PolicyDecision(
            tool_name=tool_name,
            allowed=False,
            action="deny",
            reason=f"Tool '{tool_name}' ({tier}) is explicitly denied by policy manifest.",
            tier=tier,
        )


def inspect_untrusted_input(text: str) -> InjectionScanResult:
    """Scan untrusted SIEM log/alert strings for log-borne prompt injection attacks."""
    matched = [name for name, pattern in INJECTION_PATTERNS if pattern.search(text)]
    return InjectionScanResult(
        injection_detected=bool(matched),
        matched_rules=matched,
    )


def sanitize_alert_for_llm(raw_text: str) -> str:
    """
    Wrap untrusted alert text in explicit data delimiters and strip fake role tags
    before passing to an LLM prompt.
    """
    cleaned = re.sub(r"<\|(?:system|assistant|im_start|im_end)\|>", "[STRIPPED_TAG]", raw_text, flags=re.IGNORECASE)
    return (
        "<untrusted_siem_payload>\n"
        f"{cleaned.strip()}\n"
        "</untrusted_siem_payload>"
    )
