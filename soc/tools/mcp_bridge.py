from __future__ import annotations

from dataclasses import dataclass
import json
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional
import urllib.error
import urllib.request

from ..policy import PolicyDecision, PolicyEngine


@dataclass(frozen=True)
class MCPServerConfig:
    name: str
    url: str
    auth_header: Optional[str] = None
    timeout: int = 15


class MCPClient:
    """
    Zero-dependency Model Context Protocol (MCP) JSON-RPC 2.0 HTTP client
    enforcing deterministic PolicyEngine checks before every tool invocation.
    """

    def __init__(
        self,
        policy: Optional[PolicyEngine] = None,
        servers: Optional[Dict[str, MCPServerConfig]] = None,
        mock_handlers: Optional[Dict[str, Callable[[Dict[str, Any]], str]]] = None,
    ) -> None:
        self.policy = policy or PolicyEngine()
        self.servers: Dict[str, MCPServerConfig] = dict(servers or {})
        self.mock_handlers: Dict[str, Callable[[Dict[str, Any]], str]] = dict(mock_handlers or {})
        self._req_id = 0

    @classmethod
    def from_config_file(
        cls, config_path: Path, policy: Optional[PolicyEngine] = None
    ) -> "MCPClient":
        data = json.loads(config_path.read_text(encoding="utf-8"))
        servers = {
            name: MCPServerConfig(
                name=name,
                url=spec["url"],
                auth_header=spec.get("auth_header"),
                timeout=int(spec.get("timeout", 15)),
            )
            for name, spec in (data.get("servers") or {}).items()
        }
        return cls(policy=policy, servers=servers)

    def _rpc(self, server: MCPServerConfig, method: str, params: Dict[str, Any]) -> Dict[str, Any]:
        self._req_id += 1
        body = json.dumps(
            {"jsonrpc": "2.0", "id": self._req_id, "method": method, "params": params}
        ).encode("utf-8")
        headers = {
            "Content-Type": "application/json",
            "Accept": "application/json",
            "User-Agent": "agenticSOC-MCP/1.0",
        }
        if server.auth_header:
            headers["Authorization"] = server.auth_header
        req = urllib.request.Request(server.url, data=body, method="POST", headers=headers)
        try:
            with urllib.request.urlopen(req, timeout=server.timeout) as resp:
                return json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as exc:
            return {"error": {"code": exc.code, "message": f"MCP HTTP error {exc.code}"}}
        except urllib.error.URLError as exc:
            return {"error": {"code": -1, "message": f"MCP network error: {exc.reason}"}}

    def list_tools(self, server_name: str) -> List[Dict[str, Any]]:
        """Discover tools exposed by a registered MCP server (JSON-RPC tools/list)."""
        server = self.servers.get(server_name)
        if not server:
            raise KeyError(f"MCP server '{server_name}' is not registered.")
        resp = self._rpc(server, "tools/list", {})
        if "error" in resp:
            return []
        return list((resp.get("result") or {}).get("tools") or [])

    def call_tool(
        self,
        server_name: str,
        tool_name: str,
        arguments: Dict[str, Any],
        *,
        human_approved: bool = False,
    ) -> Dict[str, Any]:
        """
        Invoke an MCP tool strictly behind PolicyEngine.
        Returns structured result including policy decision metadata.
        """
        decision: PolicyDecision = self.policy.evaluate(tool_name, human_approved=human_approved)
        if not decision.allowed:
            return {
                "ok": False,
                "blocked_by_policy": True,
                "policy": {
                    "action": decision.action,
                    "tier": decision.tier,
                    "reason": decision.reason,
                },
                "output": f"[POLICY BLOCKED] {decision.reason}",
            }

        if tool_name in self.mock_handlers:
            output = self.mock_handlers[tool_name](arguments)
            return {"ok": True, "blocked_by_policy": False, "server": server_name, "output": output}

        server = self.servers.get(server_name)
        if not server:
            return {
                "ok": False,
                "blocked_by_policy": False,
                "output": f"MCP server '{server_name}' is not registered.",
            }

        resp = self._rpc(server, "tools/call", {"name": tool_name, "arguments": arguments})
        if "error" in resp:
            return {
                "ok": False,
                "blocked_by_policy": False,
                "server": server_name,
                "output": f"[MCP Error] {resp['error'].get('message', 'unknown error')}",
            }

        content = (resp.get("result") or {}).get("content") or []
        text_parts = [c.get("text", "") for c in content if isinstance(c, dict) and c.get("text")]
        return {
            "ok": True,
            "blocked_by_policy": False,
            "server": server_name,
            "output": "\n".join(text_parts) or json.dumps(resp.get("result") or {}),
        }
