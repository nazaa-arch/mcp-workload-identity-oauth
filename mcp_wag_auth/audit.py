"""Tamper-evident SHA-256 hash-chained audit logger with per-agent isolation queries."""

from __future__ import annotations

import json
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterable

from .crypto import canonical_json, sha256_hex
from .exceptions import AuditIntegrityError
from .models import AuditEvent


GENESIS_HASH = "0" * 64


def _compute_entry_hash(event_payload: dict[str, object]) -> str:
    return sha256_hex(canonical_json(event_payload))


class AuditLogger:
    """Thread-safe hash-chained audit trail supporting in-memory and JSONL persistence."""

    def __init__(self, log_path: str | Path | None = None) -> None:
        self._lock = threading.Lock()
        self._log_path = Path(log_path) if log_path is not None else None
        self._events: list[AuditEvent] = []
        self._last_hash = GENESIS_HASH

        if self._log_path is not None and self._log_path.exists():
            self._load_existing()

    def _load_existing(self) -> None:
        assert self._log_path is not None
        lines = [line.strip() for line in self._log_path.read_text(encoding="utf-8").splitlines() if line.strip()]
        events = [self._event_from_dict(json.loads(line)) for line in lines]
        verify_audit_chain(events)
        self._events = events
        if events:
            self._last_hash = events[-1].entry_hash

    @staticmethod
    def _event_from_dict(raw: dict[str, object]) -> AuditEvent:
        return AuditEvent(
            seq=int(raw["seq"]),  # type: ignore[arg-type]
            timestamp=str(raw["timestamp"]),
            event_type=str(raw["event_type"]),
            decision=str(raw["decision"]),
            workload_id=str(raw["workload_id"]),
            tenant_id=str(raw["tenant_id"]),
            token_id=str(raw["token_id"]),
            audience=str(raw["audience"]),
            mcp_method=str(raw["mcp_method"]),
            tool_name=str(raw["tool_name"]) if raw.get("tool_name") is not None else None,
            scopes_used=tuple(str(s) for s in (raw.get("scopes_used") or ())),  # type: ignore[union-attr]
            actor_chain=tuple(str(a) for a in (raw.get("actor_chain") or ())),  # type: ignore[union-attr]
            correlation_id=str(raw["correlation_id"]),
            reason=str(raw["reason"]),
            prev_hash=str(raw["prev_hash"]),
            entry_hash=str(raw["entry_hash"]),
        )

    def record(
        self,
        *,
        event_type: str,
        decision: str,
        workload_id: str,
        tenant_id: str,
        token_id: str,
        audience: str,
        mcp_method: str,
        tool_name: str | None = None,
        scopes_used: Iterable[str] = (),
        actor_chain: Iterable[str] = (),
        correlation_id: str = "",
        reason: str = "",
    ) -> AuditEvent:
        """Append a signed/hash-chained audit event and persist to JSONL if configured."""
        with self._lock:
            seq = len(self._events) + 1
            timestamp = datetime.now(timezone.utc).isoformat()
            scopes_tuple = tuple(sorted(set(scopes_used)))
            actor_tuple = tuple(actor_chain)
            prev_hash = self._last_hash

            hashable_payload: dict[str, object] = {
                "seq": seq,
                "timestamp": timestamp,
                "event_type": event_type,
                "decision": decision,
                "workload_id": workload_id,
                "tenant_id": tenant_id,
                "token_id": token_id,
                "audience": audience,
                "mcp_method": mcp_method,
                "tool_name": tool_name,
                "scopes_used": list(scopes_tuple),
                "actor_chain": list(actor_tuple),
                "correlation_id": correlation_id,
                "reason": reason,
                "prev_hash": prev_hash,
            }
            entry_hash = _compute_entry_hash(hashable_payload)

            event = AuditEvent(
                seq=seq,
                timestamp=timestamp,
                event_type=event_type,
                decision=decision,
                workload_id=workload_id,
                tenant_id=tenant_id,
                token_id=token_id,
                audience=audience,
                mcp_method=mcp_method,
                tool_name=tool_name,
                scopes_used=scopes_tuple,
                actor_chain=actor_tuple,
                correlation_id=correlation_id,
                reason=reason,
                prev_hash=prev_hash,
                entry_hash=entry_hash,
            )
            self._events.append(event)
            self._last_hash = entry_hash

            if self._log_path is not None:
                self._log_path.parent.mkdir(parents=True, exist_ok=True)
                with self._log_path.open("a", encoding="utf-8") as fh:
                    fh.write(json.dumps(event.to_dict(), ensure_ascii=False) + "\n")

            return event

    def events(
        self,
        *,
        workload_id: str | None = None,
        tenant_id: str | None = None,
        decision: str | None = None,
    ) -> list[AuditEvent]:
        """Return isolated audit trail filtered by workload, tenant, or decision."""
        with self._lock:
            result = list(self._events)
        if workload_id is not None:
            result = [e for e in result if e.workload_id == workload_id]
        if tenant_id is not None:
            result = [e for e in result if e.tenant_id == tenant_id]
        if decision is not None:
            result = [e for e in result if e.decision == decision]
        return result

    def verify_chain(self) -> bool:
        """Verify that every event in memory links cleanly without tampering."""
        with self._lock:
            snapshot = list(self._events)
        return verify_audit_chain(snapshot)


def verify_audit_chain(events: Iterable[AuditEvent]) -> bool:
    """Verify hash-chain continuity and entry hashes for a sequence of AuditEvents."""
    expected_prev = GENESIS_HASH
    for idx, event in enumerate(events, start=1):
        if event.seq != idx:
            raise AuditIntegrityError(f"Audit sequence gap at index {idx}: found seq={event.seq}")
        if event.prev_hash != expected_prev:
            raise AuditIntegrityError(
                f"Broken audit chain at seq={event.seq}: expected prev_hash={expected_prev}, got {event.prev_hash}"
            )
        hashable_payload: dict[str, object] = {
            "seq": event.seq,
            "timestamp": event.timestamp,
            "event_type": event.event_type,
            "decision": event.decision,
            "workload_id": event.workload_id,
            "tenant_id": event.tenant_id,
            "token_id": event.token_id,
            "audience": event.audience,
            "mcp_method": event.mcp_method,
            "tool_name": event.tool_name,
            "scopes_used": list(event.scopes_used),
            "actor_chain": list(event.actor_chain),
            "correlation_id": event.correlation_id,
            "reason": event.reason,
            "prev_hash": event.prev_hash,
        }
        recomputed = _compute_entry_hash(hashable_payload)
        if event.entry_hash != recomputed:
            raise AuditIntegrityError(
                f"Tampered audit record at seq={event.seq}: hash mismatch"
            )
        expected_prev = event.entry_hash
    return True


def verify_audit_jsonl(path: str | Path) -> int:
    """Verify an audit JSONL file on disk and return the verified event count."""
    file_path = Path(path)
    lines = [line.strip() for line in file_path.read_text(encoding="utf-8").splitlines() if line.strip()]
    events = [AuditLogger._event_from_dict(json.loads(line)) for line in lines]
    verify_audit_chain(events)
    return len(events)
