"""Lifecycle foundation types and durable, write-free journal primitives.

The journal has no external adapter dependencies. In particular, it cannot execute
Docker, NPM, or AdGuard mutations.
"""
from __future__ import annotations

from datetime import datetime, timezone
from enum import StrEnum
from typing import Any
import json
import re
import sqlite3
import uuid
from contextlib import closing

from pydantic import BaseModel, ConfigDict, Field


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


class OperationStatus(StrEnum):
    PREVIEW_READY = "preview_ready"
    AWAITING_CONFIRMATION = "awaiting_confirmation"
    APPLYING = "applying"
    SUCCEEDED = "succeeded"
    PARTIAL = "partial"
    FAILED = "failed"
    NEEDS_RECONCILIATION = "needs_reconciliation"
    CANCELLED = "cancelled"


class StepStatus(StrEnum):
    PLANNED = "planned"
    RUNNING = "running"
    SUCCEEDED = "succeeded"
    FAILED = "failed"
    SKIPPED_EXISTING = "skipped_existing"
    BLOCKED = "blocked"
    MANUAL_ACTION_REQUIRED = "manual_action_required"
    UNKNOWN = "unknown"


class OwnershipState(StrEnum):
    MANAGED = "managed"
    UNMANAGED = "unmanaged"
    UNKNOWN = "unknown"


def trusted_local_actor() -> "OperationActor":
    """Identity for the single host operator in loopback-only Compose mode."""
    return OperationActor(actor_id="local_operator", auth_method="trusted_loopback")


class OperationActor(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")
    actor_id: str = Field(min_length=1, max_length=128)
    auth_method: str = Field(min_length=1, max_length=64)


class LifecyclePreview(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")
    id: str
    actor: OperationActor
    safe_snapshot: dict[str, Any]
    digest: str
    policy_version: str
    created_at: datetime
    expires_at: datetime


class LifecycleOperationStep(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")
    id: str
    ordinal: int = Field(ge=0)
    resource_kind: str
    action: str
    status: StepStatus = StepStatus.PLANNED
    ownership: OwnershipState = OwnershipState.UNKNOWN
    precondition: dict[str, Any] = Field(default_factory=dict)
    intended: dict[str, Any] = Field(default_factory=dict)


class LifecycleOperation(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")
    id: str
    service_id: int | None = None
    actor: OperationActor
    status: OperationStatus
    preview_id: str
    preview_digest: str
    idempotency_key: str
    version: int = Field(ge=1)
    steps: tuple[LifecycleOperationStep, ...]


ALLOWED_OPERATION_TRANSITIONS = {
    OperationStatus.PREVIEW_READY: {OperationStatus.AWAITING_CONFIRMATION, OperationStatus.CANCELLED},
    OperationStatus.AWAITING_CONFIRMATION: {OperationStatus.APPLYING, OperationStatus.CANCELLED},
    OperationStatus.APPLYING: {OperationStatus.SUCCEEDED, OperationStatus.PARTIAL, OperationStatus.FAILED, OperationStatus.NEEDS_RECONCILIATION},
    OperationStatus.PARTIAL: {OperationStatus.APPLYING, OperationStatus.NEEDS_RECONCILIATION},
    OperationStatus.NEEDS_RECONCILIATION: {OperationStatus.PARTIAL, OperationStatus.SUCCEEDED, OperationStatus.FAILED},
    OperationStatus.SUCCEEDED: set(), OperationStatus.FAILED: set(), OperationStatus.CANCELLED: set(),
}
_TERMINAL_STEPS = {StepStatus.SUCCEEDED, StepStatus.FAILED, StepStatus.SKIPPED_EXISTING, StepStatus.BLOCKED, StepStatus.MANUAL_ACTION_REQUIRED, StepStatus.UNKNOWN}


def validate_step_transition(old: StepStatus, new: StepStatus) -> None:
    if old in _TERMINAL_STEPS:
        raise ValueError("completed or unresolved steps are immutable; create a new operation/reconciliation record")
    allowed = {StepStatus.PLANNED: {StepStatus.RUNNING, StepStatus.SKIPPED_EXISTING, StepStatus.BLOCKED, StepStatus.MANUAL_ACTION_REQUIRED}, StepStatus.RUNNING: {StepStatus.SUCCEEDED, StepStatus.FAILED, StepStatus.UNKNOWN}}
    if new not in allowed.get(old, set()):
        raise ValueError(f"step transition {old} -> {new} is not allowed")


def validate_operation_transition(old: OperationStatus, new: OperationStatus) -> None:
    if new not in ALLOWED_OPERATION_TRANSITIONS.get(old, set()):
        raise ValueError(f"operation transition {old} -> {new} is not allowed")


_FORBIDDEN_KEYS = {"password", "passwd", "token", "access_token", "authorization", "cookie", "env", "environment", "private_key", "certificate_key", "secret"}

def _safe(value: Any) -> Any:
    if isinstance(value, dict):
        for key in value:
            normalized = str(key).lower().replace("-", "_")
            if normalized in _FORBIDDEN_KEYS or any(part in normalized for part in ("password", "authorization", "private_key", "access_token")):
                raise ValueError("sensitive data is not allowed in lifecycle snapshots")
        return {str(k): _safe(v) for k,v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_safe(v) for v in value]
    if isinstance(value, str) and value.startswith(("http://", "https://")):
        from urllib.parse import urlsplit, urlunsplit
        parts = urlsplit(value)
        if parts.query or parts.fragment:
            return urlunsplit((parts.scheme, parts.netloc, parts.path, "", ""))
    if value is None or isinstance(value, (str, int, float, bool)):
        return value
    raise ValueError("unsupported lifecycle snapshot value")

def _json(value: Any) -> str:
    return json.dumps(_safe(value), separators=(",", ":"), sort_keys=True, ensure_ascii=False)


class LifecycleJournal:
    """SQLite-only operation journal and step lease foundation."""
    def __init__(self, connect):
        self.connect = connect

    @staticmethod
    def _audit(con, op_id, step_id, actor_id, event, details, now):
        con.execute("INSERT INTO lifecycle_audit(operation_id,step_id,actor_id,event_type,safe_details_json,created_at) VALUES(?,?,?,?,?,?)", (op_id,step_id,actor_id,event,_json(details),now))

    def create_preview(self, actor: OperationActor, snapshot: dict, digest: str, policy_version: str, expires_at: datetime, preview_id: str | None = None) -> str:
        pid, now = preview_id or str(uuid.uuid4()), utcnow().isoformat()
        with closing(self.connect()) as con:
            con.execute("BEGIN IMMEDIATE")
            con.execute("INSERT INTO lifecycle_previews(id,actor_id,safe_snapshot_json,digest,policy_version,created_at,expires_at) VALUES(?,?,?,?,?,?,?)", (pid,actor.actor_id,_json(snapshot),digest,policy_version,now,expires_at.isoformat()))
            self._audit(con,None,None,actor.actor_id,"preview_created",{"preview_id":pid,"digest":digest},now)
            con.commit()
        return pid

    def create_operation(self, actor: OperationActor, preview_id: str, service_id: int | None, service_snapshot: dict, idempotency_key: str, steps: list[LifecycleOperationStep], operation_id: str | None = None) -> tuple[str, bool]:
        if len({s.ordinal for s in steps}) != len(steps): raise ValueError("step ordinals must be unique")
        if sorted(s.ordinal for s in steps) != list(range(len(steps))): raise ValueError("step ordinals must be contiguous from zero")
        op_id, now = operation_id or str(uuid.uuid4()), utcnow().isoformat()
        with closing(self.connect()) as con:
            con.execute("BEGIN IMMEDIATE")
            existing = con.execute("SELECT id,preview_digest,actor_id FROM lifecycle_operations WHERE idempotency_key=?", (idempotency_key,)).fetchone()
            if existing:
                p = con.execute("SELECT digest FROM lifecycle_previews WHERE id=?", (preview_id,)).fetchone()
                if not p or existing["preview_digest"] != p["digest"] or existing["actor_id"] != actor.actor_id:
                    raise ValueError("idempotency key already belongs to another request")
                con.commit(); return existing["id"], False
            preview = con.execute("SELECT * FROM lifecycle_previews WHERE id=?", (preview_id,)).fetchone()
            if not preview or preview["actor_id"] != actor.actor_id or preview["consumed_at"] or preview["expires_at"] <= now:
                raise ValueError("preview is missing, expired, consumed, or belongs to another actor")
            con.execute("INSERT INTO lifecycle_operations(id,service_id,service_snapshot_json,actor_id,status,preview_id,preview_digest,idempotency_key,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?,?)", (op_id,service_id,_json(service_snapshot),actor.actor_id,OperationStatus.APPLYING.value,preview_id,preview["digest"],idempotency_key,now,now))
            for step in steps:
                con.execute("INSERT INTO lifecycle_operation_steps(id,operation_id,ordinal,resource_kind,action,safe_external_key,status,ownership_at_plan,precondition_json,intended_json,created_at) VALUES(?,?,?,?,?,?,?,?,?,?,?)", (step.id,op_id,step.ordinal,step.resource_kind,step.action,None,step.status.value,step.ownership.value,_json(step.precondition),_json(step.intended),now))
            con.execute("UPDATE lifecycle_previews SET consumed_at=? WHERE id=?", (now,preview_id))
            self._audit(con,op_id,None,actor.actor_id,"operation_created",{"step_count":len(steps)},now)
            con.commit()
        return op_id, True

    def claim_operation(self, worker_id: str, lease_seconds: int = 30) -> dict | None:
        """Atomically lease one operation. An expired step is first made unknown."""
        if not worker_id or lease_seconds < 1: raise ValueError("worker and positive lease duration are required")
        now_dt=utcnow();now=now_dt.isoformat();expires_at=datetime.fromtimestamp(now_dt.timestamp()+lease_seconds,timezone.utc).isoformat()
        with closing(self.connect()) as con:
            con.execute("BEGIN IMMEDIATE")
            expired=con.execute("SELECT id,operation_id FROM lifecycle_operation_steps WHERE status='running' AND lease_expires_at<=?",(now,)).fetchall()
            for step in expired:
                con.execute("UPDATE lifecycle_operation_steps SET status='unknown',lease_owner=NULL,lease_expires_at=NULL,error_code='lease_expired_unknown',completed_at=? WHERE id=? AND status='running'",(now,step['id']))
                con.execute("UPDATE lifecycle_operations SET status='needs_reconciliation',needs_reconciliation=1,lease_owner=NULL,lease_expires_at=NULL,updated_at=?,version=version+1 WHERE id=? AND status='applying'",(now,step['operation_id']))
                actor=con.execute("SELECT actor_id FROM lifecycle_operations WHERE id=?",(step['operation_id'],)).fetchone()
                if actor:self._audit(con,step['operation_id'],step['id'],actor[0],'needs_reconciliation',{'reason':'lease_expired_unknown'},now)
            row=con.execute("SELECT * FROM lifecycle_operations WHERE status='applying' AND (lease_owner IS NULL OR lease_expires_at<=?) AND NOT EXISTS(SELECT 1 FROM lifecycle_operation_steps s WHERE s.operation_id=lifecycle_operations.id AND s.status='running' AND s.lease_expires_at>?) ORDER BY created_at LIMIT 1",(now,now)).fetchone()
            if not row:
                con.commit();return None
            version=row['version']+1
            updated=con.execute("UPDATE lifecycle_operations SET lease_owner=?,lease_expires_at=?,version=?,updated_at=? WHERE id=? AND version=? AND (lease_owner IS NULL OR lease_expires_at<=?)",(worker_id,expires_at,version,now,row['id'],row['version'],now))
            if updated.rowcount!=1:con.rollback();return None
            self._audit(con,row['id'],None,row['actor_id'],'operation_lease_acquired',{'worker_id':worker_id,'version':version},now)
            result=dict(row);result.update(lease_owner=worker_id,lease_expires_at=expires_at,version=version)
            con.commit();return result

    def release_operation(self, operation_id: str, worker_id: str, expected_version: int) -> bool:
        now=utcnow().isoformat()
        with closing(self.connect()) as con:
            con.execute("BEGIN IMMEDIATE")
            row=con.execute("SELECT actor_id FROM lifecycle_operations WHERE id=? AND status='applying' AND lease_owner=? AND version=?",(operation_id,worker_id,expected_version)).fetchone()
            if not row:con.rollback();return False
            con.execute("UPDATE lifecycle_operations SET lease_owner=NULL,lease_expires_at=NULL,version=version+1,updated_at=? WHERE id=?",(now,operation_id))
            self._audit(con,operation_id,None,row['actor_id'],'operation_lease_released',{'worker_id':worker_id},now)
            con.commit();return True

    def claim_next_step(self, worker_id: str, lease_seconds: int = 30) -> dict | None:
        if not worker_id or lease_seconds < 1: raise ValueError("worker and positive lease duration are required")
        now_dt = utcnow(); now = now_dt.isoformat(); expires = (now_dt.timestamp()+lease_seconds)
        expires_at = datetime.fromtimestamp(expires,timezone.utc).isoformat()
        with closing(self.connect()) as con:
            con.execute("BEGIN IMMEDIATE")
            # An expired in-flight step has an unknown result. Never make it claimable again.
            expired = con.execute("SELECT id,operation_id FROM lifecycle_operation_steps WHERE status='running' AND lease_expires_at<=?", (now,)).fetchall()
            for row in expired:
                con.execute("UPDATE lifecycle_operation_steps SET status='unknown',lease_owner=NULL,lease_expires_at=NULL,error_code='lease_expired_unknown',completed_at=? WHERE id=? AND status='running'", (now,row["id"]))
                con.execute("UPDATE lifecycle_operations SET status='needs_reconciliation',needs_reconciliation=1,lease_owner=NULL,lease_expires_at=NULL,updated_at=?,version=version+1 WHERE id=? AND status='applying'", (now,row["operation_id"]))
                op = con.execute("SELECT actor_id FROM lifecycle_operations WHERE id=?", (row["operation_id"],)).fetchone()
                if op: self._audit(con,row["operation_id"],row["id"],op["actor_id"],"needs_reconciliation",{"reason":"lease_expired_unknown"},now)
            row = con.execute("SELECT s.* FROM lifecycle_operation_steps s JOIN lifecycle_operations o ON o.id=s.operation_id WHERE s.status='planned' AND o.status='applying' AND o.lease_owner=? AND o.lease_expires_at>? AND NOT EXISTS(SELECT 1 FROM lifecycle_operation_steps p WHERE p.operation_id=s.operation_id AND p.ordinal<s.ordinal AND p.status NOT IN ('succeeded','skipped_existing')) ORDER BY o.created_at,s.ordinal LIMIT 1",(worker_id,now)).fetchone()
            if not row:
                con.commit(); return None
            token = row["fencing_token"] + 1
            changed = con.execute("UPDATE lifecycle_operation_steps SET status='running',lease_owner=?,lease_expires_at=?,fencing_token=?,attempt_count=attempt_count+1,started_at=? WHERE id=? AND status='planned'", (worker_id,expires_at,token,now,row["id"]))
            if changed.rowcount != 1: con.rollback(); return None
            actor = con.execute("SELECT actor_id FROM lifecycle_operations WHERE id=?", (row["operation_id"],)).fetchone()[0]
            self._audit(con,row["operation_id"],row["id"],actor,"lease_acquired",{"worker_id":worker_id,"fencing_token":token},now)
            result = dict(row); result.update(status="running",lease_owner=worker_id,lease_expires_at=expires_at,fencing_token=token,attempt_count=row["attempt_count"]+1)
            con.commit(); return result

    def release_unstarted_step(self, step_id: str, worker_id: str, fencing_token: int, *, action_never_started: bool, reason_code: str) -> bool:
        """Return a claimed but unstarted internal action to planned, with fencing."""
        if not action_never_started: raise ValueError("a possibly started action must be finished or marked unknown")
        if not re.fullmatch(r"[a-z][a-z0-9_.-]{0,63}",reason_code): raise ValueError("reason_code must be a sanitized stable code")
        now=utcnow().isoformat()
        with closing(self.connect()) as con:
            con.execute("BEGIN IMMEDIATE")
            row=con.execute("SELECT s.operation_id,o.actor_id FROM lifecycle_operation_steps s JOIN lifecycle_operations o ON o.id=s.operation_id WHERE s.id=? AND s.status='running' AND s.lease_owner=? AND s.fencing_token=?",(step_id,worker_id,fencing_token)).fetchone()
            if not row:con.rollback();return False
            con.execute("UPDATE lifecycle_operation_steps SET status='planned',lease_owner=NULL,lease_expires_at=NULL,fencing_token=fencing_token+1,error_code=?,started_at=NULL WHERE id=?",(reason_code,step_id))
            self._audit(con,row['operation_id'],step_id,row['actor_id'],'step_lease_released',{'reason_code':reason_code,'action_never_started':True},now)
            con.commit();return True

    def finish_step(self, step_id: str, worker_id: str, fencing_token: int, status: StepStatus, result: dict | None = None, error_code: str | None = None) -> bool:
        if status not in {StepStatus.SUCCEEDED,StepStatus.FAILED,StepStatus.UNKNOWN}: raise ValueError("worker may only finish with succeeded, failed, or unknown")
        if error_code is not None and not re.fullmatch(r"[a-z][a-z0-9_.-]{0,63}",error_code): raise ValueError("error_code must be a sanitized stable code")
        now=utcnow().isoformat()
        with closing(self.connect()) as con:
            con.execute("BEGIN IMMEDIATE")
            row=con.execute("SELECT s.*,o.actor_id,o.id AS op_id FROM lifecycle_operation_steps s JOIN lifecycle_operations o ON o.id=s.operation_id WHERE s.id=?",(step_id,)).fetchone()
            if not row or row["status"]!="running" or row["lease_owner"]!=worker_id or row["fencing_token"]!=fencing_token:
                con.rollback(); return False
            con.execute("UPDATE lifecycle_operation_steps SET status=?,observed_json=?,error_code=?,completed_at=?,lease_owner=NULL,lease_expires_at=NULL WHERE id=?",(status.value,_json(result) if result is not None else None,error_code,now,step_id))
            if status==StepStatus.UNKNOWN:
                con.execute("UPDATE lifecycle_operations SET status='needs_reconciliation',needs_reconciliation=1,updated_at=?,version=version+1 WHERE id=?",(now,row["op_id"]))
            self._audit(con,row["op_id"],step_id,row["actor_id"],"step_finished" if status!=StepStatus.UNKNOWN else "needs_reconciliation",{"status":status.value,"error_code":error_code},now)
            con.commit();return True

    def mark_operation_terminal(self, operation_id: str, new_status: OperationStatus, actor: OperationActor, error_code: str | None = None) -> None:
        if error_code is not None and not re.fullmatch(r"[a-z][a-z0-9_.-]{0,63}",error_code): raise ValueError("error_code must be a sanitized stable code")
        now=utcnow().isoformat()
        with closing(self.connect()) as con:
            con.execute("BEGIN IMMEDIATE")
            row=con.execute("SELECT status FROM lifecycle_operations WHERE id=?",(operation_id,)).fetchone()
            if not row: raise KeyError(operation_id)
            validate_operation_transition(OperationStatus(row["status"]),new_status)
            steps=[StepStatus(r[0]) for r in con.execute("SELECT status FROM lifecycle_operation_steps WHERE operation_id=?",(operation_id,))]
            if new_status==OperationStatus.SUCCEEDED and any(s not in {StepStatus.SUCCEEDED,StepStatus.SKIPPED_EXISTING} for s in steps): raise ValueError("operation cannot succeed while steps are incomplete, blocked, or unknown")
            if new_status==OperationStatus.FAILED and any(s==StepStatus.SUCCEEDED for s in steps): raise ValueError("operation with successful steps must be partial, not failed")
            con.execute("UPDATE lifecycle_operations SET status=?,error_code=?,updated_at=?,completed_at=?,version=version+1 WHERE id=?",(new_status.value,error_code,now,now if new_status in {OperationStatus.SUCCEEDED,OperationStatus.FAILED,OperationStatus.CANCELLED} else None,operation_id))
            self._audit(con,operation_id,None,actor.actor_id,"operation_state_changed",{"from":row["status"],"to":new_status.value,"error_code":error_code},now)
            con.commit()

    def resume_partial_operation(self, operation_id: str, actor: OperationActor, expected_version: int) -> int:
        """Operator-authorized continuation; unknown steps always block this path."""
        now=utcnow().isoformat()
        with closing(self.connect()) as con:
            con.execute("BEGIN IMMEDIATE")
            row=con.execute("SELECT status,version,needs_reconciliation FROM lifecycle_operations WHERE id=?",(operation_id,)).fetchone()
            if not row:raise KeyError(operation_id)
            if row['version']!=expected_version:raise ValueError("operation version is stale")
            if row['needs_reconciliation'] or con.execute("SELECT 1 FROM lifecycle_operation_steps WHERE operation_id=? AND status IN ('unknown','running') LIMIT 1",(operation_id,)).fetchone():
                raise ValueError("unknown or running steps require reconciliation before continuation")
            validate_operation_transition(OperationStatus(row['status']),OperationStatus.APPLYING)
            if row['status']!=OperationStatus.PARTIAL.value:raise ValueError("only partial operations may be manually continued")
            con.execute("UPDATE lifecycle_operations SET status='applying',updated_at=?,version=version+1 WHERE id=? AND version=?",(now,operation_id,expected_version))
            self._audit(con,operation_id,None,actor.actor_id,'manual_continuation',{'from':'partial','to':'applying'},now)
            con.commit();return expected_version+1

    def audit(self, operation_id: str) -> list[dict]:
        with closing(self.connect()) as con:
            return [dict(r) for r in con.execute("SELECT * FROM lifecycle_audit WHERE operation_id=? ORDER BY id",(operation_id,))]
