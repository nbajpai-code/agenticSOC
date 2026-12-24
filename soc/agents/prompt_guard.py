"""OWASP ASI01 prompt sanitization helper shared by LangGraph SOC agents."""

from __future__ import annotations

from typing import Any, Dict, Tuple

from soc.policy import InjectionScanResult, inspect_untrusted_input, sanitize_alert_for_llm


def prepare_safe_alert_prompt(alert_data: Any) -> Tuple[str, InjectionScanResult]:
    """Scan untrusted alert telemetry for OWASP ASI01 injections and delimit safely."""
    raw_text = str(alert_data)
    scan = inspect_untrusted_input(raw_text)
    safe_prompt = sanitize_alert_for_llm(raw_text)
    return safe_prompt, scan
