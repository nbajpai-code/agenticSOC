"""
Cryptographic Merkle-Root Evidence Chain-of-Custody for agenticSOC v3.0.0.

Builds deterministic SHA-256 Merkle trees and inclusion proofs over a case's
evidence provenance records, optionally attested with an HMAC-SHA256 signature
for court/MRO/SOC-2 audit verification.
"""

from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import hmac
import json
import os
from typing import Any, Dict, List, Optional


def _sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _hash_pair(left: str, right: str) -> str:
    return _sha256_hex(f"{left}:{right}".encode("utf-8"))


def compute_merkle_root(leaf_hashes: List[str]) -> str:
    """Compute a deterministic binary SHA-256 Merkle root over leaf hex digests."""
    if not leaf_hashes:
        return _sha256_hex(b"empty-evidence-chain")
    level = list(leaf_hashes)
    while len(level) > 1:
        next_level: List[str] = []
        for idx in range(0, len(level), 2):
            left = level[idx]
            right = level[idx + 1] if idx + 1 < len(level) else left
            next_level.append(_hash_pair(left, right))
        level = next_level
    return level[0]


def build_merkle_proof(leaf_hashes: List[str], target_index: int) -> List[Dict[str, str]]:
    """Build an inclusion proof path [{position: 'left'|'right', hash: ...}] for target_index."""
    if not leaf_hashes or target_index < 0 or target_index >= len(leaf_hashes):
        return []
    proof: List[Dict[str, str]] = []
    level = list(leaf_hashes)
    idx = target_index
    while len(level) > 1:
        if idx % 2 == 0:
            sibling = level[idx + 1] if idx + 1 < len(level) else level[idx]
            proof.append({"position": "right", "hash": sibling})
        else:
            sibling = level[idx - 1]
            proof.append({"position": "left", "hash": sibling})

        next_level: List[str] = []
        for i in range(0, len(level), 2):
            left = level[i]
            right = level[i + 1] if i + 1 < len(level) else left
            next_level.append(_hash_pair(left, right))
        level = next_level
        idx //= 2
    return proof


def verify_merkle_proof(leaf_hash: str, proof: List[Dict[str, str]], expected_root: str) -> bool:
    """Verify a leaf's Merkle inclusion proof against expected_root."""
    current = leaf_hash
    for step in proof:
        pos = step.get("position")
        sibling = str(step.get("hash", ""))
        if pos == "left":
            current = _hash_pair(sibling, current)
        elif pos == "right":
            current = _hash_pair(current, sibling)
        else:
            return False
    return hmac.compare_digest(current, expected_root)


def build_custody_certificate(
    store: Any,
    case_id: str,
    *,
    tenant_id: str = "default",
    signing_key: Optional[str] = None,
) -> Optional[Dict[str, Any]]:
    """Generate a verifiable Merkle-root Chain-of-Custody Certificate for a case."""
    case = store.get_case(case_id, tenant_id=tenant_id)
    if not case:
        return None

    integrity = store.verify_evidence_integrity(tenant_id=tenant_id)
    evidence_rows = case.get("evidence") or []
    leaf_hashes = [str(ev["sha256_hash"]) for ev in evidence_rows]
    merkle_root = compute_merkle_root(leaf_hashes)

    leaves = [
        {
            "index": idx,
            "evidence_id": ev["evidence_id"],
            "tool_name": ev["tool_name"],
            "recorded_at": ev["recorded_at"],
            "sha256_hash": ev["sha256_hash"],
            "merkle_proof": build_merkle_proof(leaf_hashes, idx),
        }
        for idx, ev in enumerate(evidence_rows)
    ]

    cert_body: Dict[str, Any] = {
        "schema": "agenticSOC.custody.v3",
        "case_id": case_id,
        "tenant_id": tenant_id,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "evidence_count": len(leaves),
        "db_integrity_verified": bool(integrity.get("integrity_verified", False)),
        "merkle_root": merkle_root,
        "leaves": leaves,
    }

    canonical = json.dumps(cert_body, sort_keys=True, separators=(",", ":")).encode("utf-8")
    cert_digest = _sha256_hex(canonical)
    key = signing_key if signing_key is not None else os.getenv("SOC_CUSTODY_SIGNING_KEY")
    attestation: Dict[str, Any] = {"algorithm": "sha256", "certificate_sha256": cert_digest}
    if key:
        attestation["algorithm"] = "hmac-sha256"
        attestation["hmac_signature"] = hmac.new(
            key.encode("utf-8"), canonical, hashlib.sha256
        ).hexdigest()

    return {**cert_body, "attestation": attestation}


def verify_custody_certificate(
    certificate: Dict[str, Any], *, signing_key: Optional[str] = None
) -> Dict[str, Any]:
    """Independently verify Merkle proofs, root hash, and optional HMAC attestation."""
    if not isinstance(certificate, dict) or certificate.get("schema") != "agenticSOC.custody.v3":
        return {"valid": False, "reason": "Unsupported or malformed custody certificate schema."}

    leaves = certificate.get("leaves") or []
    expected_root = str(certificate.get("merkle_root") or "")
    leaf_hashes = [str(item.get("sha256_hash", "")) for item in leaves]
    recomputed_root = compute_merkle_root(leaf_hashes)
    root_ok = hmac.compare_digest(recomputed_root, expected_root)

    proofs_ok = all(
        verify_merkle_proof(
            str(item.get("sha256_hash", "")),
            list(item.get("merkle_proof") or []),
            expected_root,
        )
        for item in leaves
    )

    body_only = {k: v for k, v in certificate.items() if k != "attestation"}
    canonical = json.dumps(body_only, sort_keys=True, separators=(",", ":")).encode("utf-8")
    att = certificate.get("attestation") or {}
    digest_ok = hmac.compare_digest(_sha256_hex(canonical), str(att.get("certificate_sha256", "")))

    sig_ok = True
    key = signing_key if signing_key is not None else os.getenv("SOC_CUSTODY_SIGNING_KEY")
    if key and att.get("hmac_signature"):
        expected_sig = hmac.new(key.encode("utf-8"), canonical, hashlib.sha256).hexdigest()
        sig_ok = hmac.compare_digest(expected_sig, str(att["hmac_signature"]))
    elif key and not att.get("hmac_signature"):
        sig_ok = False

    valid = root_ok and proofs_ok and digest_ok and sig_ok
    return {
        "valid": valid,
        "merkle_root_valid": root_ok,
        "all_leaf_proofs_valid": proofs_ok,
        "certificate_digest_valid": digest_ok,
        "hmac_signature_valid": sig_ok,
        "evidence_count": len(leaves),
    }
