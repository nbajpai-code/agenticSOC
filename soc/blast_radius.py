"""Zero-trust lateral-movement blast-radius simulator and choke-point isolation planner."""

from __future__ import annotations

import hashlib
import json
from collections import deque
from dataclasses import asdict, dataclass
from typing import Dict, Iterable, List, Mapping, Sequence, Set


@dataclass(frozen=True)
class AssetNode:
    """Identity, workload, or network asset in the SOC topology graph."""

    asset_id: str
    criticality: int = 1  # 1 (low) to 5 (crown-jewel)
    zone: str = "corp"


@dataclass(frozen=True)
class ContainmentPlan:
    """Blast-radius assessment and top recommended choke-point isolation cuts."""

    patient_zero: str
    reachable_assets: List[str]
    max_hop_distance: int
    crown_jewels_exposed: List[str]
    blast_radius_score: float
    recommended_cuts: List[str]
    digest_sha256: str

    def to_dict(self) -> Dict[str, object]:
        return asdict(self)


def _bfs_distances(adjacency: Mapping[str, Sequence[str]], start: str, blocked: Set[str]) -> Dict[str, int]:
    if start in blocked:
        return {}
    dist: Dict[str, int] = {start: 0}
    queue: deque[str] = deque([start])
    while queue:
        node = queue.popleft()
        for nxt in adjacency.get(node, ()):
            if nxt not in blocked and nxt not in dist:
                dist[nxt] = dist[node] + 1
                queue.append(nxt)
    return dist


def simulate_blast_radius(
    patient_zero: str,
    adjacency: Mapping[str, Sequence[str]],
    assets: Iterable[AssetNode] = (),
    max_cuts: int = 3,
) -> ContainmentPlan:
    """Simulate lateral-movement reachability and rank single-node containment cuts."""
    if not patient_zero:
        raise ValueError("patient_zero must be non-empty.")
    if max_cuts < 0:
        raise ValueError("max_cuts must be non-negative.")

    asset_map: Dict[str, AssetNode] = {a.asset_id: a for a in assets}
    base_dist = _bfs_distances(adjacency, patient_zero, blocked=set())
    reachable = sorted(base_dist.keys())
    max_hop = max(base_dist.values()) if base_dist else 0

    crown_jewels = sorted(
        aid for aid in reachable if asset_map.get(aid, AssetNode(aid)).criticality >= 4
    )
    total_crit = sum(asset_map.get(aid, AssetNode(aid)).criticality for aid in reachable)
    score = round(min(100.0, total_crit * 5.0 + len(crown_jewels) * 12.5), 2)

    # Rank non-patient-zero reachable nodes by how much criticality isolating them saves
    candidates = [aid for aid in reachable if aid != patient_zero]
    cut_gains: List[tuple[int, int, str]] = []
    for cand in candidates:
        post_dist = _bfs_distances(adjacency, patient_zero, blocked={cand})
        blocked_nodes = set(reachable) - set(post_dist.keys())
        saved_crit = sum(asset_map.get(n, AssetNode(n)).criticality for n in blocked_nodes)
        cut_gains.append((saved_crit, len(blocked_nodes), cand))

    cut_gains.sort(key=lambda item: (-item[0], -item[1], item[2]))
    recommended = [cand for _, _, cand in cut_gains[:max_cuts]]

    sig = json.dumps(
        {
            "patient_zero": patient_zero,
            "reachable": reachable,
            "crown_jewels": crown_jewels,
            "cuts": recommended,
        },
        sort_keys=True,
    )
    digest = hashlib.sha256(sig.encode("utf-8")).hexdigest()

    return ContainmentPlan(
        patient_zero=patient_zero,
        reachable_assets=reachable,
        max_hop_distance=max_hop,
        crown_jewels_exposed=crown_jewels,
        blast_radius_score=score,
        recommended_cuts=recommended,
        digest_sha256=digest,
    )
