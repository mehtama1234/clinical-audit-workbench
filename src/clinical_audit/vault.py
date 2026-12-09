"""Immutable SQLite Hash-Chained + Merkle-Root Audit Vault.

Provides append-only cryptographic audit logging, single-byte tamper detection,
and 21 CFR Part 11 / EU AI Act inspection ZIP bundle export & offline verification.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import sqlite3
import uuid
import zipfile
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

GENESIS_HASH = "0" * 64
EMPTY_MERKLE_ROOT = hashlib.sha256(b"CLINICAL_AUDIT_EMPTY_VAULT").hexdigest()


def canonical_json(obj: Any) -> str:
    """Deterministic JSON encoding for cryptographic hashing and signing."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def sha256_hex(data: bytes | str) -> str:
    if isinstance(data, str):
        data = data.encode("utf-8")
    return hashlib.sha256(data).hexdigest()


def compute_merkle_root(leaf_hashes: list[str]) -> str:
    """Compute binary SHA-256 Merkle root over an ordered list of hex hashes."""
    if not leaf_hashes:
        return EMPTY_MERKLE_ROOT

    level = list(leaf_hashes)
    while len(level) > 1:
        next_level: list[str] = []
        for idx in range(0, len(level), 2):
            left = level[idx]
            right = level[idx + 1] if idx + 1 < len(level) else left
            combined = sha256_hex(f"{left}:{right}")
            next_level.append(combined)
        level = next_level
    return level[0]


def compute_event_hash(
    *,
    seq: int,
    event_id: str,
    timestamp_utc: str,
    event_type: str,
    actor_id: str,
    actor_role: str,
    case_id: str | None,
    payload_json: str,
    prev_hash: str,
) -> str:
    body = canonical_json(
        {
            "seq": seq,
            "event_id": event_id,
            "timestamp_utc": timestamp_utc,
            "event_type": event_type,
            "actor_id": actor_id,
            "actor_role": actor_role,
            "case_id": case_id,
            "payload_json": payload_json,
            "prev_hash": prev_hash,
        }
    )
    return sha256_hex(body)


def default_controls_mapping() -> dict[str, Any]:
    """Default 21 CFR Part 11, EU AI Act, and HIPAA Safe Harbor controls mapping."""
    return {
        "framework_version": "2026.1",
        "scope_notice": (
            "Synthetic-data compliance reference implementation. "
            "Non-autonomous clinical boundary enforced; not a cleared medical device."
        ),
        "hipaa_safe_harbor": {
            "citation": "45 CFR 164.514(b)(2)",
            "control": "Pre-storage PHI de-identification with cryptographic redaction receipts; zero raw PHI persisted.",
        },
        "21_cfr_part_11": [
            {
                "section": "11.10(a)",
                "control": "System validation & tamper detection via SHA-256 hash chaining, Merkle checkpoints, and offline verifier.",
            },
            {
                "section": "11.10(b)",
                "control": "Inspection-ready JSON + ZIP export with per-file SHA-256 manifest.",
            },
            {
                "section": "11.10(e)",
                "control": "Secure, computer-generated, UTC time-stamped, append-only audit trail protected by SQLite immutability triggers.",
            },
            {
                "section": "11.50",
                "control": "Electronic signature manifestation capturing printed signer name, signer ID, role, UTC timestamp, and meaning.",
            },
            {
                "section": "11.70",
                "control": "HMAC-SHA256 cryptographic signature-to-record binding preventing excision or transfer.",
            },
        ],
        "eu_ai_act": [
            {
                "article": "Article 9",
                "control": "Risk management via risk-stratified confidence thresholds and mandatory high-acuity abstention.",
            },
            {
                "article": "Article 10",
                "control": "Data governance via HIPAA Safe Harbor PHI redaction before inference and storage.",
            },
            {
                "article": "Article 12",
                "control": "Automatic immutable record-keeping of all AI inferences, abstentions, and human overrides.",
            },
            {
                "article": "Article 14",
                "control": "Human oversight via mandatory clinician HITL queue, rationale capture, and non-autonomous safety boundary.",
            },
            {
                "article": "Article 15",
                "control": "Accuracy, robustness, and cybersecurity via calibrated confidence, OOD abstention, and tamper-evident vault.",
            },
        ],
    }


@dataclass(frozen=True)
class AuditEvent:
    seq: int
    event_id: str
    timestamp_utc: str
    event_type: str
    actor_id: str
    actor_role: str
    case_id: str | None
    payload: dict[str, Any]
    prev_hash: str
    entry_hash: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "seq": self.seq,
            "event_id": self.event_id,
            "timestamp_utc": self.timestamp_utc,
            "event_type": self.event_type,
            "actor_id": self.actor_id,
            "actor_role": self.actor_role,
            "case_id": self.case_id,
            "payload": self.payload,
            "prev_hash": self.prev_hash,
            "entry_hash": self.entry_hash,
        }


@dataclass
class VaultVerificationResult:
    valid: bool
    event_count: int
    checkpoint_count: int
    head_hash: str
    merkle_root: str
    sqlite_integrity: str
    errors: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class BundleVerificationResult:
    valid: bool
    bundle_path: str
    event_count: int
    signature_count: int
    head_hash: str
    merkle_root: str
    signatures_verified: bool
    errors: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


class AuditVault:
    """Append-only SQLite hash-chained audit vault with Merkle checkpoints."""

    def __init__(self, db_path: str | Path) -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_schema()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db_path))
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON;")
        return conn

    def _init_schema(self) -> None:
        with self._connect() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS audit_events (
                    seq INTEGER PRIMARY KEY,
                    event_id TEXT NOT NULL UNIQUE,
                    timestamp_utc TEXT NOT NULL,
                    event_type TEXT NOT NULL,
                    actor_id TEXT NOT NULL,
                    actor_role TEXT NOT NULL,
                    case_id TEXT,
                    payload_json TEXT NOT NULL,
                    prev_hash TEXT NOT NULL,
                    entry_hash TEXT NOT NULL UNIQUE
                );

                CREATE TABLE IF NOT EXISTS vault_checkpoints (
                    checkpoint_id TEXT PRIMARY KEY,
                    created_at_utc TEXT NOT NULL,
                    event_count INTEGER NOT NULL,
                    head_hash TEXT NOT NULL,
                    merkle_root TEXT NOT NULL
                );

                CREATE TRIGGER IF NOT EXISTS prevent_audit_events_update
                BEFORE UPDATE ON audit_events
                BEGIN
                    SELECT RAISE(ABORT, 'Audit vault is append-only: UPDATE forbidden');
                END;

                CREATE TRIGGER IF NOT EXISTS prevent_audit_events_delete
                BEFORE DELETE ON audit_events
                BEGIN
                    SELECT RAISE(ABORT, 'Audit vault is append-only: DELETE forbidden');
                END;
                """
            )

    def append_event(
        self,
        *,
        event_type: str,
        actor_id: str,
        actor_role: str,
        payload: dict[str, Any],
        case_id: str | None = None,
    ) -> AuditEvent:
        """Append a cryptographically chained event to the audit vault."""
        event_id = f"evt-{uuid.uuid4().hex[:16]}"
        timestamp_utc = datetime.now(timezone.utc).isoformat()
        payload_json = canonical_json(payload)

        with self._connect() as conn:
            conn.execute("BEGIN IMMEDIATE")
            row = conn.execute(
                "SELECT seq, entry_hash FROM audit_events ORDER BY seq DESC LIMIT 1"
            ).fetchone()
            if row is None:
                seq = 1
                prev_hash = GENESIS_HASH
            else:
                seq = int(row["seq"]) + 1
                prev_hash = str(row["entry_hash"])

            entry_hash = compute_event_hash(
                seq=seq,
                event_id=event_id,
                timestamp_utc=timestamp_utc,
                event_type=event_type,
                actor_id=actor_id,
                actor_role=actor_role,
                case_id=case_id,
                payload_json=payload_json,
                prev_hash=prev_hash,
            )

            conn.execute(
                """
                INSERT INTO audit_events (
                    seq, event_id, timestamp_utc, event_type,
                    actor_id, actor_role, case_id, payload_json,
                    prev_hash, entry_hash
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    seq,
                    event_id,
                    timestamp_utc,
                    event_type,
                    actor_id,
                    actor_role,
                    case_id,
                    payload_json,
                    prev_hash,
                    entry_hash,
                ),
            )
            conn.commit()

        return AuditEvent(
            seq=seq,
            event_id=event_id,
            timestamp_utc=timestamp_utc,
            event_type=event_type,
            actor_id=actor_id,
            actor_role=actor_role,
            case_id=case_id,
            payload=json.loads(payload_json),
            prev_hash=prev_hash,
            entry_hash=entry_hash,
        )

    def list_events(self, *, case_id: str | None = None) -> list[AuditEvent]:
        with self._connect() as conn:
            if case_id is not None:
                rows = conn.execute(
                    "SELECT * FROM audit_events WHERE case_id = ? ORDER BY seq ASC",
                    (case_id,),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT * FROM audit_events ORDER BY seq ASC"
                ).fetchall()

        return [
            AuditEvent(
                seq=int(r["seq"]),
                event_id=str(r["event_id"]),
                timestamp_utc=str(r["timestamp_utc"]),
                event_type=str(r["event_type"]),
                actor_id=str(r["actor_id"]),
                actor_role=str(r["actor_role"]),
                case_id=str(r["case_id"]) if r["case_id"] is not None else None,
                payload=json.loads(str(r["payload_json"])),
                prev_hash=str(r["prev_hash"]),
                entry_hash=str(r["entry_hash"]),
            )
            for r in rows
        ]

    def create_checkpoint(self) -> dict[str, Any]:
        """Compute and persist a Merkle-root checkpoint over all current events."""
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT entry_hash FROM audit_events ORDER BY seq ASC"
            ).fetchall()
            hashes = [str(r["entry_hash"]) for r in rows]
            head_hash = hashes[-1] if hashes else GENESIS_HASH
            merkle_root = compute_merkle_root(hashes)
            checkpoint_id = f"chk-{uuid.uuid4().hex[:12]}"
            created_at_utc = datetime.now(timezone.utc).isoformat()
            conn.execute(
                """
                INSERT INTO vault_checkpoints (
                    checkpoint_id, created_at_utc, event_count, head_hash, merkle_root
                ) VALUES (?, ?, ?, ?, ?)
                """,
                (checkpoint_id, created_at_utc, len(hashes), head_hash, merkle_root),
            )
            conn.commit()
        return {
            "checkpoint_id": checkpoint_id,
            "created_at_utc": created_at_utc,
            "event_count": len(hashes),
            "head_hash": head_hash,
            "merkle_root": merkle_root,
        }

    def verify(self) -> VaultVerificationResult:
        return verify_vault(self.db_path)

    def export_inspection_bundle(
        self,
        output_zip_path: str | Path,
        *,
        signatures: list[dict[str, Any]] | None = None,
        controls_mapping: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Export a 21 CFR Part 11 & EU AI Act inspection ZIP bundle."""
        verification = self.verify()
        if not verification.valid:
            raise RuntimeError(
                f"Refusing to export tampered audit vault: {'; '.join(verification.errors)}"
            )

        out_path = Path(output_zip_path)
        out_path.parent.mkdir(parents=True, exist_ok=True)

        events = [e.to_dict() for e in self.list_events()]
        sig_list = list(signatures or [])
        controls = controls_mapping or default_controls_mapping()

        audit_trail_bytes = json.dumps(events, indent=2, sort_keys=True).encode("utf-8")
        signatures_bytes = json.dumps(sig_list, indent=2, sort_keys=True).encode("utf-8")
        controls_bytes = json.dumps(controls, indent=2, sort_keys=True).encode("utf-8")

        manifest: dict[str, Any] = {
            "bundle_version": "1.0.0",
            "generated_at_utc": datetime.now(timezone.utc).isoformat(),
            "regulatory_frameworks": ["21 CFR Part 11", "EU AI Act", "HIPAA Safe Harbor"],
            "event_count": verification.event_count,
            "signature_count": len(sig_list),
            "head_hash": verification.head_hash,
            "merkle_root": verification.merkle_root,
            "files": {
                "audit_trail.json": {
                    "sha256": sha256_hex(audit_trail_bytes),
                    "bytes": len(audit_trail_bytes),
                },
                "signatures.json": {
                    "sha256": sha256_hex(signatures_bytes),
                    "bytes": len(signatures_bytes),
                },
                "controls_mapping.json": {
                    "sha256": sha256_hex(controls_bytes),
                    "bytes": len(controls_bytes),
                },
            },
        }
        manifest_bytes = json.dumps(manifest, indent=2, sort_keys=True).encode("utf-8")

        with zipfile.ZipFile(out_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
            zf.writestr("manifest.json", manifest_bytes)
            zf.writestr("audit_trail.json", audit_trail_bytes)
            zf.writestr("signatures.json", signatures_bytes)
            zf.writestr("controls_mapping.json", controls_bytes)

        return {
            "bundle_path": str(out_path.resolve()),
            "bundle_sha256": sha256_hex(out_path.read_bytes()),
            "manifest": manifest,
        }


def verify_vault(db_path: str | Path) -> VaultVerificationResult:
    """Independently verify SQLite integrity, hash chain linkage, and Merkle checkpoints."""
    path = Path(db_path)
    if not path.exists():
        return VaultVerificationResult(
            valid=False,
            event_count=0,
            checkpoint_count=0,
            head_hash=GENESIS_HASH,
            merkle_root=EMPTY_MERKLE_ROOT,
            sqlite_integrity="MISSING_FILE",
            errors=[f"Vault database not found: {path}"],
        )

    errors: list[str] = []
    try:
        conn = sqlite3.connect(str(path))
        conn.row_factory = sqlite3.Row
    except sqlite3.DatabaseError as exc:
        return VaultVerificationResult(
            valid=False,
            event_count=0,
            checkpoint_count=0,
            head_hash=GENESIS_HASH,
            merkle_root=EMPTY_MERKLE_ROOT,
            sqlite_integrity=f"OPEN_ERROR: {exc}",
            errors=[f"Failed to open SQLite database: {exc}"],
        )

    try:
        try:
            integrity_rows = conn.execute("PRAGMA integrity_check;").fetchall()
            sqlite_integrity = "; ".join(str(r[0]) for r in integrity_rows)
            if sqlite_integrity.lower() != "ok":
                errors.append(f"SQLite integrity_check failed: {sqlite_integrity}")
        except sqlite3.DatabaseError as exc:
            sqlite_integrity = f"CORRUPT: {exc}"
            errors.append(f"SQLite corruption detected: {exc}")
            return VaultVerificationResult(
                valid=False,
                event_count=0,
                checkpoint_count=0,
                head_hash=GENESIS_HASH,
                merkle_root=EMPTY_MERKLE_ROOT,
                sqlite_integrity=sqlite_integrity,
                errors=errors,
            )

        rows = conn.execute("SELECT * FROM audit_events ORDER BY seq ASC").fetchall()
        expected_prev = GENESIS_HASH
        hashes: list[str] = []

        for idx, row in enumerate(rows, start=1):
            seq = int(row["seq"])
            if seq != idx:
                errors.append(f"Sequence gap/mismatch at row {idx}: found seq={seq}")

            prev_hash = str(row["prev_hash"])
            if prev_hash != expected_prev:
                errors.append(
                    f"Broken hash chain at seq={seq}: expected prev_hash={expected_prev[:16]}..., got {prev_hash[:16]}..."
                )

            recomputed = compute_event_hash(
                seq=seq,
                event_id=str(row["event_id"]),
                timestamp_utc=str(row["timestamp_utc"]),
                event_type=str(row["event_type"]),
                actor_id=str(row["actor_id"]),
                actor_role=str(row["actor_role"]),
                case_id=str(row["case_id"]) if row["case_id"] is not None else None,
                payload_json=str(row["payload_json"]),
                prev_hash=prev_hash,
            )
            stored_hash = str(row["entry_hash"])
            if recomputed != stored_hash:
                errors.append(
                    f"Tampered event detected at seq={seq} ({row['event_id']}): "
                    f"recomputed {recomputed[:16]}... != stored {stored_hash[:16]}..."
                )

            hashes.append(stored_hash)
            expected_prev = stored_hash

        head_hash = hashes[-1] if hashes else GENESIS_HASH
        merkle_root = compute_merkle_root(hashes)

        checkpoints = conn.execute(
            "SELECT * FROM vault_checkpoints ORDER BY event_count ASC"
        ).fetchall()
        for chk in checkpoints:
            chk_count = int(chk["event_count"])
            if chk_count > len(hashes):
                errors.append(
                    f"Checkpoint {chk['checkpoint_id']} references {chk_count} events, but vault only has {len(hashes)}"
                )
                continue
            prefix_hashes = hashes[:chk_count]
            expected_root = compute_merkle_root(prefix_hashes)
            expected_head = prefix_hashes[-1] if prefix_hashes else GENESIS_HASH
            if str(chk["merkle_root"]) != expected_root:
                errors.append(
                    f"Checkpoint {chk['checkpoint_id']} Merkle root mismatch"
                )
            if str(chk["head_hash"]) != expected_head:
                errors.append(
                    f"Checkpoint {chk['checkpoint_id']} head hash mismatch"
                )

        return VaultVerificationResult(
            valid=len(errors) == 0,
            event_count=len(hashes),
            checkpoint_count=len(checkpoints),
            head_hash=head_hash,
            merkle_root=merkle_root,
            sqlite_integrity=sqlite_integrity,
            errors=errors,
        )
    except sqlite3.DatabaseError as exc:
        errors.append(f"SQLite read error (possible file tampering): {exc}")
        return VaultVerificationResult(
            valid=False,
            event_count=0,
            checkpoint_count=0,
            head_hash=GENESIS_HASH,
            merkle_root=EMPTY_MERKLE_ROOT,
            sqlite_integrity=f"READ_ERROR: {exc}",
            errors=errors,
        )
    finally:
        conn.close()


def verify_signature_binding(sig: dict[str, Any], signing_secret: str) -> bool:
    """Verify a single 21 CFR Part 11 electronic signature HMAC-SHA256 binding."""
    canonical_sig = canonical_json(
        {
            "signature_id": sig["signature_id"],
            "case_id": sig["case_id"],
            "decision": sig["decision"],
            "rationale": sig["rationale"],
            "signer_name": sig["signer_name"],
            "signer_id": sig["signer_id"],
            "signer_role": sig["signer_role"],
            "signed_at_utc": sig["signed_at_utc"],
            "signature_meaning": sig["signature_meaning"],
            "record_hash": sig["record_hash"],
        }
    )
    expected = hmac.new(
        signing_secret.encode("utf-8"),
        canonical_sig.encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()
    return hmac.compare_digest(expected, str(sig.get("signature_hmac", "")))


def verify_bundle(
    zip_path: str | Path,
    *,
    signing_secret: str | None = None,
) -> BundleVerificationResult:
    """Independently verify an exported 21 CFR Part 11 & EU AI Act ZIP bundle offline."""
    path = Path(zip_path)
    errors: list[str] = []
    if not path.exists():
        return BundleVerificationResult(
            valid=False,
            bundle_path=str(path),
            event_count=0,
            signature_count=0,
            head_hash=GENESIS_HASH,
            merkle_root=EMPTY_MERKLE_ROOT,
            signatures_verified=False,
            errors=[f"Bundle not found: {path}"],
        )

    required_files = (
        "manifest.json",
        "audit_trail.json",
        "signatures.json",
        "controls_mapping.json",
    )

    try:
        with zipfile.ZipFile(path, "r") as zf:
            names = set(zf.namelist())
            for req in required_files:
                if req not in names:
                    errors.append(f"Missing required bundle file: {req}")
            if errors:
                return BundleVerificationResult(
                    valid=False,
                    bundle_path=str(path),
                    event_count=0,
                    signature_count=0,
                    head_hash=GENESIS_HASH,
                    merkle_root=EMPTY_MERKLE_ROOT,
                    signatures_verified=False,
                    errors=errors,
                )

            raw_files = {name: zf.read(name) for name in required_files}
    except zipfile.BadZipFile as exc:
        return BundleVerificationResult(
            valid=False,
            bundle_path=str(path),
            event_count=0,
            signature_count=0,
            head_hash=GENESIS_HASH,
            merkle_root=EMPTY_MERKLE_ROOT,
            signatures_verified=False,
            errors=[f"Invalid ZIP archive: {exc}"],
        )

    manifest = json.loads(raw_files["manifest.json"].decode("utf-8"))
    for fname in ("audit_trail.json", "signatures.json", "controls_mapping.json"):
        expected_sha = manifest.get("files", {}).get(fname, {}).get("sha256")
        actual_sha = sha256_hex(raw_files[fname])
        if expected_sha != actual_sha:
            errors.append(
                f"Manifest checksum mismatch for {fname}: expected {expected_sha}, got {actual_sha}"
            )

    events = json.loads(raw_files["audit_trail.json"].decode("utf-8"))
    signatures = json.loads(raw_files["signatures.json"].decode("utf-8"))

    # Re-verify full hash chain & Merkle root
    expected_prev = GENESIS_HASH
    hashes: list[str] = []
    for idx, evt in enumerate(events, start=1):
        seq = int(evt["seq"])
        if seq != idx:
            errors.append(f"Bundle audit_trail sequence mismatch at index {idx}: seq={seq}")
        if evt["prev_hash"] != expected_prev:
            errors.append(f"Bundle hash chain broken at seq={seq}")
        recomputed = compute_event_hash(
            seq=seq,
            event_id=str(evt["event_id"]),
            timestamp_utc=str(evt["timestamp_utc"]),
            event_type=str(evt["event_type"]),
            actor_id=str(evt["actor_id"]),
            actor_role=str(evt["actor_role"]),
            case_id=evt.get("case_id"),
            payload_json=canonical_json(evt["payload"]),
            prev_hash=str(evt["prev_hash"]),
        )
        if recomputed != evt["entry_hash"]:
            errors.append(f"Bundle event tampered at seq={seq} ({evt['event_id']})")
        hashes.append(str(evt["entry_hash"]))
        expected_prev = str(evt["entry_hash"])

    head_hash = hashes[-1] if hashes else GENESIS_HASH
    merkle_root = compute_merkle_root(hashes)

    if manifest.get("head_hash") != head_hash:
        errors.append("Manifest head_hash does not match recomputed audit_trail head")
    if manifest.get("merkle_root") != merkle_root:
        errors.append("Manifest merkle_root does not match recomputed audit_trail Merkle root")
    if manifest.get("event_count") != len(events):
        errors.append("Manifest event_count mismatch")
    if manifest.get("signature_count") != len(signatures):
        errors.append("Manifest signature_count mismatch")

    # Verify electronic signatures
    sigs_ok = True
    required_sig_fields = (
        "signature_id",
        "case_id",
        "decision",
        "rationale",
        "signer_name",
        "signer_id",
        "signer_role",
        "signed_at_utc",
        "signature_meaning",
        "record_hash",
        "signature_hmac",
    )
    for sig in signatures:
        for fld in required_sig_fields:
            if not sig.get(fld):
                sigs_ok = False
                errors.append(f"Signature missing required 21 CFR Part 11 field: {fld}")
        if signing_secret is not None and sigs_ok:
            if not verify_signature_binding(sig, signing_secret):
                sigs_ok = False
                errors.append(
                    f"Electronic signature HMAC binding failed for {sig.get('signature_id')}"
                )

    return BundleVerificationResult(
        valid=len(errors) == 0,
        bundle_path=str(path),
        event_count=len(events),
        signature_count=len(signatures),
        head_hash=head_hash,
        merkle_root=merkle_root,
        signatures_verified=sigs_ok,
        errors=errors,
    )
