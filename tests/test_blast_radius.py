"""Unit tests for soc.blast_radius."""

import pytest

from soc.blast_radius import AssetNode, simulate_blast_radius


def test_blast_radius_identifies_choke_point_and_crown_jewels() -> None:
    adj = {
        "workstation-1": ["jump-host"],
        "jump-host": ["db-prod", "k8s-ctrl", "siem-vault"],
        "db-prod": [],
        "k8s-ctrl": [],
        "siem-vault": [],
        "isolated-dev": [],
    }
    assets = [
        AssetNode("workstation-1", criticality=1, zone="corp"),
        AssetNode("jump-host", criticality=3, zone="dmz"),
        AssetNode("db-prod", criticality=5, zone="prod"),
        AssetNode("k8s-ctrl", criticality=5, zone="prod"),
        AssetNode("siem-vault", criticality=4, zone="sec"),
    ]
    plan = simulate_blast_radius("workstation-1", adj, assets=assets, max_cuts=2)
    assert "isolated-dev" not in plan.reachable_assets
    assert plan.max_hop_distance == 2
    assert set(plan.crown_jewels_exposed) == {"db-prod", "k8s-ctrl", "siem-vault"}
    assert plan.recommended_cuts[0] == "jump-host"
    assert len(plan.digest_sha256) == 64


def test_blast_radius_validation() -> None:
    with pytest.raises(ValueError):
        simulate_blast_radius("", {})
    with pytest.raises(ValueError):
        simulate_blast_radius("a", {}, max_cuts=-1)
