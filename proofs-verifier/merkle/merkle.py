"""Domain-separated SHA-256 binary Merkle tree with inclusion proofs.

Domain separation prefixes (RFC 6962 convention) prevent second-preimage
confusion between leaf payloads and internal branch digests:
  - Leaf hash:     SHA-256(0x00 || canonical_leaf_bytes)
  - Internal hash: SHA-256(0x01 || left_32_bytes || right_32_bytes)
  - Empty tree:    SHA-256(b"")

At odd-sized levels, the trailing unmatched node is promoted directly to the
next level without duplication, yielding unique minimal audit paths when
paired with `total_leaves`.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass
from typing import Any, Sequence

from canonical import canonical_json_bytes

LEAF_PREFIX = b"\x00"
NODE_PREFIX = b"\x01"


def hash_leaf_bytes(leaf_bytes: bytes) -> bytes:
    """Compute domain-separated 32-byte leaf digest."""
    return hashlib.sha256(LEAF_PREFIX + leaf_bytes).digest()


def hash_node_bytes(left: bytes, right: bytes) -> bytes:
    """Compute domain-separated 32-byte internal node digest."""
    return hashlib.sha256(NODE_PREFIX + left + right).digest()


@dataclass(frozen=True)
class ProofStep:
    side: str  # "left" or "right" sibling relative to running hash
    digest_hex: str

    def to_dict(self) -> dict[str, str]:
        return {"side": self.side, "sha256": self.digest_hex}


@dataclass(frozen=True)
class InclusionProof:
    leaf_index: int
    total_leaves: int
    leaf_hash: str
    root_hash: str
    audit_path: tuple[ProofStep, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "leaf_index": self.leaf_index,
            "total_leaves": self.total_leaves,
            "leaf_hash": self.leaf_hash,
            "merkle_root": self.root_hash,
            "audit_path": [step.to_dict() for step in self.audit_path],
        }


class MerkleTree:
    """Immutable SHA-256 binary Merkle tree built from ordered leaf payloads."""

    def __init__(self, leaf_payloads: Sequence[bytes]) -> None:
        self._leaf_count = len(leaf_payloads)
        if self._leaf_count == 0:
            self._levels: list[list[bytes]] = [[hashlib.sha256(b"").digest()]]
            return

        current = [hash_leaf_bytes(p) for p in leaf_payloads]
        levels = [current]
        while len(current) > 1:
            nxt: list[bytes] = []
            for i in range(0, len(current), 2):
                if i + 1 < len(current):
                    nxt.append(hash_node_bytes(current[i], current[i + 1]))
                else:
                    nxt.append(current[i])
            levels.append(nxt)
            current = nxt
        self._levels = levels

    @classmethod
    def from_records(cls, records: Sequence[Any]) -> "MerkleTree":
        """Build a Merkle tree from canonical JSON encodings of records."""
        return cls([canonical_json_bytes(r) for r in records])

    @property
    def leaf_count(self) -> int:
        return self._leaf_count

    @property
    def root_hex(self) -> str:
        return self._levels[-1][0].hex()

    def leaf_hash_hex(self, index: int) -> str:
        if index < 0 or index >= self._leaf_count:
            raise IndexError(f"Leaf index {index} out of range [0, {self._leaf_count})")
        return self._levels[0][index].hex()

    def inclusion_proof(self, index: int) -> InclusionProof:
        """Generate a minimal audit path proving leaf `index` belongs to `root_hex`."""
        if index < 0 or index >= self._leaf_count:
            raise IndexError(f"Leaf index {index} out of range [0, {self._leaf_count})")

        steps: list[ProofStep] = []
        idx = index
        for level in self._levels[:-1]:
            if idx % 2 == 0:
                sibling_idx = idx + 1
                if sibling_idx < len(level):
                    steps.append(ProofStep(side="right", digest_hex=level[sibling_idx].hex()))
            else:
                sibling_idx = idx - 1
                steps.append(ProofStep(side="left", digest_hex=level[sibling_idx].hex()))
            idx //= 2

        return InclusionProof(
            leaf_index=index,
            total_leaves=self._leaf_count,
            leaf_hash=self._levels[0][index].hex(),
            root_hash=self.root_hex,
            audit_path=tuple(steps),
        )


def verify_inclusion_proof(
    leaf_bytes: bytes,
    proof_dict: dict[str, Any],
    expected_root_hex: str,
) -> bool:
    """Verify a serialized inclusion proof against `leaf_bytes` and `expected_root_hex`."""
    try:
        leaf_index = int(proof_dict["leaf_index"])
        total_leaves = int(proof_dict["total_leaves"])
        if total_leaves <= 0 or leaf_index < 0 or leaf_index >= total_leaves:
            return False

        running = hash_leaf_bytes(leaf_bytes)
        if running.hex() != proof_dict.get("leaf_hash"):
            return False

        # Reconstruct exact expected path structure from (leaf_index, total_leaves)
        # so an adversary cannot pad or omit odd-promoted levels.
        expected_sides: list[str] = []
        idx = leaf_index
        level_size = total_leaves
        while level_size > 1:
            if idx % 2 == 0:
                if idx + 1 < level_size:
                    expected_sides.append("right")
            else:
                expected_sides.append("left")
            idx //= 2
            level_size = (level_size + 1) // 2

        audit_path = proof_dict.get("audit_path", [])
        if len(audit_path) != len(expected_sides):
            return False

        for step, expected_side in zip(audit_path, expected_sides):
            side = step.get("side")
            if side != expected_side:
                return False
            sib_hex = step.get("sha256") if "sha256" in step else step["hash"]
            sibling = bytes.fromhex(sib_hex)
            if len(sibling) != 32:
                return False
            if side == "right":
                running = hash_node_bytes(running, sibling)
            else:
                running = hash_node_bytes(sibling, running)

        return (
            running.hex() == expected_root_hex
            and proof_dict.get("merkle_root") == expected_root_hex
        )
    except (KeyError, ValueError, TypeError):
        return False
