from __future__ import annotations

from dataclasses import asdict, dataclass, field
import hashlib
import hmac
from typing import Any, Dict, List, Optional

# Approximate USD per 1M tokens (input, output) for cost attribution
MODEL_PRICING_PER_1M: Dict[str, tuple[float, float]] = {
    "gpt-4o": (2.50, 10.00),
    "gpt-4o-mini": (0.15, 0.60),
    "claude-3-5-sonnet-latest": (3.00, 15.00),
    "llama3.1": (0.00, 0.00),
    "foundation-sec-8b": (0.00, 0.00),
    "heuristic": (0.00, 0.00),
}


def hash_api_key(api_key: str) -> str:
    return hashlib.sha256(api_key.encode("utf-8")).hexdigest()


@dataclass(frozen=True)
class TenantConfig:
    tenant_id: str
    name: str
    monthly_budget_usd: float = 100.0
    api_key_hash: Optional[str] = None
    allowed_models: List[str] = field(default_factory=lambda: ["gpt-4o-mini", "llama3.1", "heuristic"])


@dataclass
class TenantUsage:
    tenant_id: str
    cases_processed: int = 0
    alerts_ingested: int = 0
    prompt_tokens: int = 0
    completion_tokens: int = 0
    estimated_cost_usd: float = 0.0
    latencies_ms: List[float] = field(default_factory=list)


class TenantRegistry:
    """Multi-tenant MSSP registry managing tenant isolation, API key verification, and cost metering."""

    def __init__(self) -> None:
        self._tenants: Dict[str, TenantConfig] = {
            "default": TenantConfig(tenant_id="default", name="Default Organization")
        }
        self._usage: Dict[str, TenantUsage] = {"default": TenantUsage(tenant_id="default")}

    def register_tenant(
        self,
        tenant_id: str,
        name: str,
        *,
        api_key: Optional[str] = None,
        monthly_budget_usd: float = 100.0,
    ) -> TenantConfig:
        clean_id = tenant_id.strip().lower()
        cfg = TenantConfig(
            tenant_id=clean_id,
            name=name,
            monthly_budget_usd=monthly_budget_usd,
            api_key_hash=hash_api_key(api_key) if api_key else None,
        )
        self._tenants[clean_id] = cfg
        self._usage.setdefault(clean_id, TenantUsage(tenant_id=clean_id))
        return cfg

    def authenticate(self, tenant_id: str, api_key: Optional[str]) -> bool:
        cfg = self._tenants.get(tenant_id.strip().lower())
        if cfg is None:
            return False
        if cfg.api_key_hash is None:
            return True
        if not api_key:
            return False
        return hmac.compare_digest(cfg.api_key_hash, hash_api_key(api_key))

    def authenticate_api_key(self, api_key: Optional[str]) -> Optional[str]:
        """Resolve and return tenant_id matching a configured API key, or None."""
        if not api_key:
            return None
        candidate = hash_api_key(api_key)
        for tid, cfg in self._tenants.items():
            if cfg.api_key_hash and hmac.compare_digest(cfg.api_key_hash, candidate):
                return tid
        return None

    def list_tenants(self) -> List[Dict[str, Any]]:
        return [asdict(cfg) for cfg in self._tenants.values()]

    def record_usage(
        self,
        tenant_id: str,
        *,
        model: str = "heuristic",
        prompt_tokens: int = 0,
        completion_tokens: int = 0,
        latency_ms: float = 0.0,
        alerts_delta: int = 0,
        cases_delta: int = 0,
    ) -> Dict[str, Any]:
        clean_id = tenant_id.strip().lower() or "default"
        self._tenants.setdefault(clean_id, TenantConfig(tenant_id=clean_id, name=clean_id))
        usage = self._usage.setdefault(clean_id, TenantUsage(tenant_id=clean_id))

        in_rate, out_rate = MODEL_PRICING_PER_1M.get(model, (1.00, 3.00))
        cost = (prompt_tokens / 1_000_000.0) * in_rate + (completion_tokens / 1_000_000.0) * out_rate

        usage.alerts_ingested += alerts_delta
        usage.cases_processed += cases_delta
        usage.prompt_tokens += prompt_tokens
        usage.completion_tokens += completion_tokens
        usage.estimated_cost_usd = round(usage.estimated_cost_usd + cost, 6)
        if latency_ms > 0:
            usage.latencies_ms.append(latency_ms)

        cfg = self._tenants[clean_id]
        return {
            "tenant_id": clean_id,
            "cost_delta_usd": round(cost, 6),
            "estimated_cost_usd": usage.estimated_cost_usd,
            "budget_exceeded": usage.estimated_cost_usd > cfg.monthly_budget_usd,
        }

    def get_metrics(self, tenant_id: str = "default") -> Dict[str, Any]:
        clean_id = tenant_id.strip().lower() or "default"
        cfg = self._tenants.get(clean_id) or TenantConfig(tenant_id=clean_id, name=clean_id)
        usage = self._usage.get(clean_id) or TenantUsage(tenant_id=clean_id)
        avg_latency = (
            round(sum(usage.latencies_ms) / len(usage.latencies_ms), 2)
            if usage.latencies_ms
            else 0.0
        )
        return {
            "tenant": asdict(cfg),
            "alerts_ingested": usage.alerts_ingested,
            "cases_processed": usage.cases_processed,
            "prompt_tokens": usage.prompt_tokens,
            "completion_tokens": usage.completion_tokens,
            "estimated_cost_usd": round(usage.estimated_cost_usd, 6),
            "budget_remaining_usd": round(max(0.0, cfg.monthly_budget_usd - usage.estimated_cost_usd), 6),
            "budget_exceeded": usage.estimated_cost_usd > cfg.monthly_budget_usd,
            "avg_triage_latency_ms": avg_latency,
        }
