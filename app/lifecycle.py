"""Lifecycle foundation types and durable, write-free journal primitives.

The journal has no external adapter dependencies. In particular, it cannot execute
Docker, NPM, or AdGuard mutations.
"""
from __future__ import annotations

from datetime import datetime, timezone
from enum import StrEnum
from typing import Any, Literal
import json
import re
import hashlib
import sqlite3
import uuid
from contextlib import closing

from pydantic import BaseModel, ConfigDict, Field, model_validator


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
    actor_id: str = Field(min_length=1, max_length=128, pattern=r"^[A-Za-z0-9][A-Za-z0-9._:@-]{0,127}$")
    auth_method: Literal["trusted_loopback", "test"]

    @model_validator(mode="after")
    def trusted_identity_is_fixed(self):
        if self.auth_method=="trusted_loopback" and self.actor_id!="local_operator":
            raise ValueError("trusted loopback mode identifies only local_operator")
        return self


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
    resource_kind: str = Field(pattern=r"^[a-z][a-z0-9_]{0,63}$")
    action: str = Field(pattern=r"^[a-z][a-z0-9_]{0,63}$")
    status: StepStatus = StepStatus.PLANNED
    ownership: OwnershipState = OwnershipState.UNKNOWN
    precondition: dict[str, Any] = Field(default_factory=dict)
    intended: dict[str, Any] = Field(default_factory=dict)
    lease_operation_version: int | None = None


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


_SAFE_KEYS = {
    "service", "name", "category", "url", "description", "container", "domain", "answer", "record_type", "enabled", "actor_id", "preview_digest",
    "source", "sources", "availability", "warnings", "conflicts", "steps", "id", "preview_id", "operation_id", "step_id",
    "digest", "policy_version", "expires_at", "created_at", "action", "resource_kind", "ownership", "evidence", "confidence", "service_snapshot",
    "precondition", "precondition_fingerprint", "intended", "ordinal", "supported", "required", "status", "state", "latency_ms", "error_code",
    "from", "to", "step_count", "worker_id", "fencing_token", "version", "reason", "reason_code", "action_never_started",
    "service_id", "observed", "target", "forward_host", "port", "scheme", "ssl_enabled", "backend", "state_code",
}
_NORMALIZED_SAFE_KEYS={re.sub(r"[^a-z0-9]","",x.lower()) for x in _SAFE_KEYS}
_SECRET_VALUE = re.compile(r"(?i)(?:authorization\s*[:=]\s*|(?:api[_-]?key|refresh[_-]?token|access[_-]?token|password|passwd|token|secret|cookie)\s*[:=]\s*|\b(?:bearer|basic)\s+)[^\s,;]+")
_PRIVATE_KEY = re.compile(r"-----BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY-----",re.I)
_IDENTIFIER_FIELDS = {"id", "actor_id", "worker_id", "operation_id", "step_id", "preview_id"}
_URI_SCHEME = re.compile(r"^([a-z][a-z0-9+.-]*)\s*:", re.I)


def _valid_safe_identifier(field: str, value: str) -> bool:
    """Accept application identifiers while preventing URI-shaped identifiers."""
    plain = r"[A-Za-z0-9][A-Za-z0-9._-]{0,255}"
    if field == "id":
        if re.fullmatch(plain, value):
            return True
        namespaces = r"docker_container|docker_network|host|service|npm_proxy_host|npm_redirection_host|npm_dead_host|domain|dns_server|dns_rewrite|dns_endpoint"
        return bool(re.fullmatch(rf"(?:{namespaces}):[A-Za-z0-9][A-Za-z0-9._:-]{{0,255}}", value))
    if field == "actor_id":
        return value == "local_operator" or bool(re.fullmatch(r"operator:[A-Za-z0-9][A-Za-z0-9._@_-]{0,127}|[A-Za-z0-9][A-Za-z0-9._@_-]{0,127}", value))
    if field == "worker_id":
        return bool(re.fullmatch(r"worker:[A-Za-z0-9][A-Za-z0-9._-]{0,127}|[A-Za-z0-9][A-Za-z0-9._-]{0,127}", value))
    return bool(re.fullmatch(plain, value))


def _safe(value: Any, field: str | None = None) -> Any:
    if isinstance(value, dict):
        cleaned={}
        for key,item in value.items():
            normalized=re.sub(r"[^a-z0-9]","",str(key).lower())
            if normalized not in _NORMALIZED_SAFE_KEYS:
                raise ValueError("unapproved lifecycle snapshot field")
            cleaned[str(key)]=_safe(item, str(key).lower())
        return cleaned
    if isinstance(value,(list,tuple)):
        return [_safe(v, field) for v in value]
    if isinstance(value,str):
        if len(value)>2048:raise ValueError("sensitive or oversized lifecycle snapshot value")
        if any(ord(char)<32 or ord(char)==127 for char in value):
            raise ValueError("control characters are not allowed in lifecycle snapshots")
        candidate=value.strip()
        scheme_match=_URI_SCHEME.match(candidate)
        if value!=candidate and scheme_match:
            raise ValueError("whitespace around URI is not allowed in lifecycle snapshots")
        if field in _IDENTIFIER_FIELDS and not _valid_safe_identifier(field, value):
            raise ValueError("invalid lifecycle identifier")
        if scheme_match and field not in _IDENTIFIER_FIELDS:
            from urllib.parse import urlsplit,urlunsplit
            scheme=scheme_match.group(1).lower()
            if scheme not in {"http","https"}:
                raise ValueError("unsupported URL scheme in lifecycle snapshot")
            try:
                parts=urlsplit(candidate)
                if parts.scheme.lower()!=scheme or not parts.netloc or not parts.hostname or any(char.isspace() for char in candidate):
                    raise ValueError("malformed URL")
                _=parts.port
                if parts.username is not None or parts.password is not None:
                    raise ValueError("URLs containing userinfo are not allowed in lifecycle snapshots")
                value=urlunsplit((candidate[:len(scheme_match.group(1))],parts.netloc,parts.path,"",""))
            except ValueError as exc:
                raise ValueError("invalid or credential-bearing URL in lifecycle snapshot") from exc
        if _SECRET_VALUE.search(value) or _PRIVATE_KEY.search(value):
            raise ValueError("sensitive lifecycle snapshot value")
        return value
    if value is None or isinstance(value,(int,float,bool)):
        return value
    raise ValueError("unsupported lifecycle snapshot value")


def _json(value: Any) -> str:
    return json.dumps(_safe(value), separators=(",", ":"), sort_keys=True, ensure_ascii=False)


def _validate_worker_id(worker_id: str) -> None:
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,127}",worker_id):
        raise ValueError("worker_id must be a non-secret stable identifier")


class LifecycleJournal:
    """SQLite-only operation journal and step lease foundation."""
    def __init__(self, connect):
        self.connect = connect

    @staticmethod
    def _audit(con, op_id, step_id, actor_id, event, details, now):
        con.execute("INSERT INTO lifecycle_audit(operation_id,step_id,actor_id,event_type,safe_details_json,created_at) VALUES(?,?,?,?,?,?)", (op_id,step_id,actor_id,event,_json(details),now))

    def create_preview(self, actor: OperationActor, snapshot: dict, digest: str, policy_version: str, expires_at: datetime, preview_id: str | None = None) -> str:
        if not re.fullmatch(r"[0-9a-f]{64}",digest):raise ValueError("preview digest must be a SHA-256 hex digest")
        if not re.fullmatch(r"[A-Za-z0-9._-]{1,64}",policy_version):raise ValueError("invalid policy version")
        pid, now = preview_id or str(uuid.uuid4()), utcnow().isoformat()
        with closing(self.connect()) as con:
            con.execute("BEGIN IMMEDIATE")
            con.execute("INSERT INTO lifecycle_previews(id,actor_id,safe_snapshot_json,digest,policy_version,created_at,expires_at) VALUES(?,?,?,?,?,?,?)", (pid,actor.actor_id,_json(snapshot),digest,policy_version,now,expires_at.isoformat()))
            self._audit(con,None,None,actor.actor_id,"preview_created",{"preview_id":pid,"digest":digest},now)
            con.commit()
        return pid

    def create_operation(self, actor: OperationActor, preview_id: str, service_id: int | None, service_snapshot: dict, idempotency_key: str, steps: list[LifecycleOperationStep], operation_id: str | None = None) -> tuple[str, bool]:
        if not idempotency_key or len(idempotency_key)>200: raise ValueError("idempotency key must be 1..200 characters")
        stored_idempotency_key=hashlib.sha256(idempotency_key.encode()).hexdigest()
        if len({s.ordinal for s in steps}) != len(steps): raise ValueError("step ordinals must be unique")
        if sorted(s.ordinal for s in steps) != list(range(len(steps))): raise ValueError("step ordinals must be contiguous from zero")
        op_id, now = operation_id or str(uuid.uuid4()), utcnow().isoformat()
        safe_service=_safe(service_snapshot)
        safe_steps=[{"ordinal":s.ordinal,"resource_kind":s.resource_kind,"action":s.action,"status":s.status.value,"ownership":s.ownership.value,"precondition":_safe(s.precondition),"intended":_safe(s.intended)} for s in sorted(steps,key=lambda x:x.ordinal)]
        with closing(self.connect()) as con:
            con.execute("BEGIN IMMEDIATE")
            preview=con.execute("SELECT * FROM lifecycle_previews WHERE id=?",(preview_id,)).fetchone()
            if not preview or preview["actor_id"]!=actor.actor_id:
                raise ValueError("preview is missing or belongs to another actor")
            fingerprint=hashlib.sha256(_json({"actor_id":actor.actor_id,"preview_id":preview_id,"preview_digest":preview["digest"],"service_id":service_id,"service_snapshot":safe_service,"steps":safe_steps}).encode()).hexdigest()
            existing=con.execute("SELECT id,request_fingerprint FROM lifecycle_operations WHERE idempotency_key=?",(stored_idempotency_key,)).fetchone()
            if existing:
                if existing["request_fingerprint"]!=fingerprint:
                    raise ValueError("idempotency key already belongs to a different request")
                con.commit();return existing["id"],False
            if preview["consumed_at"] or preview["expires_at"]<=now:
                raise ValueError("preview is expired or already consumed")
            con.execute("INSERT INTO lifecycle_operations(id,service_id,service_snapshot_json,actor_id,status,preview_id,preview_digest,idempotency_key,request_fingerprint,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?,?,?)",(op_id,service_id,_json(safe_service),actor.actor_id,OperationStatus.APPLYING.value,preview_id,preview["digest"],stored_idempotency_key,fingerprint,now,now))
            for step in steps:
                con.execute("INSERT INTO lifecycle_operation_steps(id,operation_id,ordinal,resource_kind,action,safe_external_key,status,ownership_at_plan,precondition_json,intended_json,created_at) VALUES(?,?,?,?,?,?,?,?,?,?,?)",(step.id,op_id,step.ordinal,step.resource_kind,step.action,None,step.status.value,step.ownership.value,_json(step.precondition),_json(step.intended),now))
            con.execute("UPDATE lifecycle_previews SET consumed_at=? WHERE id=?",(now,preview_id))
            self._audit(con,op_id,None,actor.actor_id,"operation_created",{"step_count":len(steps)},now)
            con.commit()
        return op_id,True

    def claim_operation(self, worker_id: str, lease_seconds: int = 30) -> dict | None:
        """Atomically lease one operation. An expired step is first made unknown."""
        _validate_worker_id(worker_id)
        if lease_seconds < 1: raise ValueError("positive lease duration is required")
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
        _validate_worker_id(worker_id)
        now=utcnow().isoformat()
        with closing(self.connect()) as con:
            con.execute("BEGIN IMMEDIATE")
            row=con.execute("SELECT actor_id FROM lifecycle_operations WHERE id=? AND status='applying' AND lease_owner=? AND version=? AND lease_expires_at>?",(operation_id,worker_id,expected_version,now)).fetchone()
            if not row or con.execute("SELECT 1 FROM lifecycle_operation_steps WHERE operation_id=? AND status='running' LIMIT 1",(operation_id,)).fetchone():
                con.rollback();return False
            con.execute("UPDATE lifecycle_operations SET lease_owner=NULL,lease_expires_at=NULL,version=version+1,updated_at=? WHERE id=? AND version=?",(now,operation_id,expected_version))
            self._audit(con,operation_id,None,row['actor_id'],'operation_lease_released',{'worker_id':worker_id},now)
            con.commit();return True

    def claim_next_step(self, worker_id: str, lease_seconds: int = 30) -> dict | None:
        _validate_worker_id(worker_id)
        if lease_seconds < 1: raise ValueError("positive lease duration is required")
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
            row = con.execute("SELECT s.*,o.version AS current_operation_version FROM lifecycle_operation_steps s JOIN lifecycle_operations o ON o.id=s.operation_id WHERE s.status='planned' AND o.status='applying' AND o.lease_owner=? AND o.lease_expires_at>? AND NOT EXISTS(SELECT 1 FROM lifecycle_operation_steps p WHERE p.operation_id=s.operation_id AND p.ordinal<s.ordinal AND p.status NOT IN ('succeeded','skipped_existing')) ORDER BY o.created_at,s.ordinal LIMIT 1",(worker_id,now)).fetchone()
            if not row:
                con.commit(); return None
            token = row["fencing_token"] + 1
            operation_version=row["current_operation_version"]+1
            op_changed=con.execute("UPDATE lifecycle_operations SET version=?,updated_at=? WHERE id=? AND status='applying' AND lease_owner=? AND version=? AND lease_expires_at>?",(operation_version,now,row["operation_id"],worker_id,row["current_operation_version"],now))
            if op_changed.rowcount!=1:con.rollback();return None
            changed = con.execute("UPDATE lifecycle_operation_steps SET status='running',lease_owner=?,lease_expires_at=?,fencing_token=?,lease_operation_version=?,attempt_count=attempt_count+1,started_at=? WHERE id=? AND status='planned'", (worker_id,expires_at,token,operation_version,now,row["id"]))
            if changed.rowcount != 1: con.rollback(); return None
            actor = con.execute("SELECT actor_id FROM lifecycle_operations WHERE id=?", (row["operation_id"],)).fetchone()[0]
            self._audit(con,row["operation_id"],row["id"],actor,"lease_acquired",{"worker_id":worker_id,"fencing_token":token},now)
            result = dict(row); result.update(status="running",lease_owner=worker_id,lease_expires_at=expires_at,fencing_token=token,lease_operation_version=operation_version,attempt_count=row["attempt_count"]+1)
            con.commit(); return result

    def release_unstarted_step(self, step_id: str, worker_id: str, fencing_token: int, *, action_never_started: bool, reason_code: str) -> bool:
        """Return a claimed but unstarted internal action to planned, with fencing."""
        _validate_worker_id(worker_id)
        if not action_never_started:raise ValueError("a possibly started action must be finished or marked unknown")
        if not re.fullmatch(r"[a-z][a-z0-9_.-]{0,63}",reason_code):raise ValueError("reason_code must be a sanitized stable code")
        now=utcnow().isoformat()
        with closing(self.connect()) as con:
            con.execute("BEGIN IMMEDIATE")
            row=con.execute("SELECT s.operation_id,s.lease_operation_version,o.actor_id,o.version,o.lease_owner,o.lease_expires_at FROM lifecycle_operation_steps s JOIN lifecycle_operations o ON o.id=s.operation_id WHERE s.id=? AND s.status='running' AND s.lease_owner=? AND s.fencing_token=? AND s.lease_expires_at>?",(step_id,worker_id,fencing_token,now)).fetchone()
            if not row or row['lease_owner']!=worker_id or row['version']!=row['lease_operation_version'] or row['lease_expires_at']<=now:
                con.rollback();return False
            con.execute("UPDATE lifecycle_operations SET version=version+1,updated_at=? WHERE id=? AND version=? AND lease_owner=? AND lease_expires_at>?",(now,row['operation_id'],row['version'],worker_id,now))
            con.execute("UPDATE lifecycle_operation_steps SET status='planned',lease_owner=NULL,lease_expires_at=NULL,lease_operation_version=NULL,fencing_token=fencing_token+1,error_code=?,started_at=NULL WHERE id=? AND status='running' AND fencing_token=?",(reason_code,step_id,fencing_token))
            self._audit(con,row['operation_id'],step_id,row['actor_id'],'step_lease_released',{'reason_code':reason_code,'action_never_started':True},now)
            con.commit();return True

    def finish_step(self, step_id: str, worker_id: str, fencing_token: int, status: StepStatus, result: dict | None = None, error_code: str | None = None) -> bool:
        _validate_worker_id(worker_id)
        if status not in {StepStatus.SUCCEEDED,StepStatus.FAILED,StepStatus.UNKNOWN}:raise ValueError("worker may only finish with succeeded, failed, or unknown")
        if error_code is not None and not re.fullmatch(r"[a-z][a-z0-9_.-]{0,63}",error_code):raise ValueError("error_code must be a sanitized stable code")
        now=utcnow().isoformat()
        with closing(self.connect()) as con:
            con.execute("BEGIN IMMEDIATE")
            row=con.execute("SELECT s.*,o.actor_id,o.status AS operation_status,o.lease_owner AS operation_owner,o.lease_expires_at AS operation_expires,o.version AS operation_version FROM lifecycle_operation_steps s JOIN lifecycle_operations o ON o.id=s.operation_id WHERE s.id=?",(step_id,)).fetchone()
            if not row or row['status']!='running' or row['lease_owner']!=worker_id or row['fencing_token']!=fencing_token or row['lease_expires_at']<=now or row['operation_status']!='applying' or row['operation_owner']!=worker_id or row['operation_expires']<=now or row['lease_operation_version']!=row['operation_version']:
                con.rollback();return False
            if status==StepStatus.UNKNOWN:
                changed=con.execute("UPDATE lifecycle_operations SET status='needs_reconciliation',needs_reconciliation=1,lease_owner=NULL,lease_expires_at=NULL,updated_at=?,version=version+1 WHERE id=? AND status='applying' AND version=? AND lease_owner=? AND lease_expires_at>?",(now,row['operation_id'],row['operation_version'],worker_id,now))
            else:
                changed=con.execute("UPDATE lifecycle_operations SET updated_at=?,version=version+1 WHERE id=? AND status='applying' AND version=? AND lease_owner=? AND lease_expires_at>?",(now,row['operation_id'],row['operation_version'],worker_id,now))
            if changed.rowcount!=1:con.rollback();return False
            updated=con.execute("UPDATE lifecycle_operation_steps SET status=?,observed_json=?,error_code=?,completed_at=?,lease_owner=NULL,lease_expires_at=NULL,lease_operation_version=NULL WHERE id=? AND status='running' AND lease_owner=? AND fencing_token=? AND lease_expires_at>?",(status.value,_json(result) if result is not None else None,error_code,now,step_id,worker_id,fencing_token,now))
            if updated.rowcount!=1:con.rollback();return False
            self._audit(con,row['operation_id'],step_id,row['actor_id'],'step_finished' if status!=StepStatus.UNKNOWN else 'needs_reconciliation',{'status':status.value,'error_code':error_code},now)
            con.commit();return True

    def mark_operation_terminal(self, operation_id: str, new_status: OperationStatus, actor: OperationActor, expected_version: int, worker_id: str | None = None, error_code: str | None = None) -> int:
        if error_code is not None and not re.fullmatch(r"[a-z][a-z0-9_.-]{0,63}",error_code):raise ValueError("error_code must be a sanitized stable code")
        if new_status==OperationStatus.NEEDS_RECONCILIATION:raise ValueError("needs_reconciliation is entered only by unknown-step recovery")
        now=utcnow().isoformat()
        with closing(self.connect()) as con:
            con.execute("BEGIN IMMEDIATE")
            row=con.execute("SELECT * FROM lifecycle_operations WHERE id=?",(operation_id,)).fetchone()
            if not row:raise KeyError(operation_id)
            if row['actor_id']!=actor.actor_id:raise ValueError("operation actor mismatch")
            if row['version']!=expected_version:raise ValueError("operation version is stale")
            old=OperationStatus(row['status']);validate_operation_transition(old,new_status)
            if old==OperationStatus.APPLYING and (not worker_id or row['lease_owner']!=worker_id or not row['lease_expires_at'] or row['lease_expires_at']<=now):
                raise ValueError("current unexpired operation lease is required")
            if old==OperationStatus.NEEDS_RECONCILIATION:raise ValueError("use reconciliation to resolve unknown steps")
            steps=[StepStatus(r[0]) for r in con.execute("SELECT status FROM lifecycle_operation_steps WHERE operation_id=?",(operation_id,))]
            unresolved={StepStatus.PLANNED,StepStatus.RUNNING,StepStatus.UNKNOWN}
            if new_status==OperationStatus.SUCCEEDED and any(s not in {StepStatus.SUCCEEDED,StepStatus.SKIPPED_EXISTING} for s in steps):raise ValueError("operation cannot succeed while steps are unresolved or failed")
            if new_status==OperationStatus.FAILED and (any(s in unresolved for s in steps) or any(s==StepStatus.SUCCEEDED for s in steps) or not any(s in {StepStatus.FAILED,StepStatus.BLOCKED,StepStatus.MANUAL_ACTION_REQUIRED} for s in steps)):
                raise ValueError("failed operation step states are inconsistent")
            if new_status==OperationStatus.PARTIAL and (any(s in unresolved for s in steps) or not any(s==StepStatus.SUCCEEDED for s in steps) or not any(s in {StepStatus.FAILED,StepStatus.BLOCKED,StepStatus.MANUAL_ACTION_REQUIRED} for s in steps)):
                raise ValueError("partial operation requires verified success and a definitive incomplete step")
            if new_status==OperationStatus.CANCELLED and any(s in {StepStatus.RUNNING,StepStatus.UNKNOWN,StepStatus.SUCCEEDED,StepStatus.FAILED} for s in steps):
                raise ValueError("operation cannot be cancelled after an action may have started")
            changed=con.execute("UPDATE lifecycle_operations SET status=?,error_code=?,updated_at=?,completed_at=?,lease_owner=NULL,lease_expires_at=NULL,version=version+1 WHERE id=? AND version=?",(new_status.value,error_code,now,now if new_status in {OperationStatus.SUCCEEDED,OperationStatus.FAILED,OperationStatus.CANCELLED} else None,operation_id,expected_version))
            if changed.rowcount!=1:con.rollback();raise ValueError("operation version is stale")
            self._audit(con,operation_id,None,actor.actor_id,"operation_state_changed",{"from":row['status'],"to":new_status.value,"error_code":error_code},now)
            con.commit();return expected_version+1

    def reconcile_unknown_step(self, step_id: str, actor: OperationActor, expected_version: int, *, desired_state_confirmed: bool, observed: dict) -> int:
        """Record read-only reconciliation; absence never makes an unknown step retryable."""
        now=utcnow().isoformat();safe_observed=_safe(observed)
        with closing(self.connect()) as con:
            con.execute("BEGIN IMMEDIATE")
            row=con.execute("SELECT s.operation_id,s.status,o.actor_id,o.status AS operation_status,o.version FROM lifecycle_operation_steps s JOIN lifecycle_operations o ON o.id=s.operation_id WHERE s.id=?",(step_id,)).fetchone()
            if not row:raise KeyError(step_id)
            if row['actor_id']!=actor.actor_id:raise ValueError("operation actor mismatch")
            if row['version']!=expected_version:raise ValueError("operation version is stale")
            if row['operation_status']!=OperationStatus.NEEDS_RECONCILIATION.value or row['status']!=StepStatus.UNKNOWN.value:
                raise ValueError("step is not awaiting reconciliation")
            if desired_state_confirmed:
                con.execute("UPDATE lifecycle_operation_steps SET status='succeeded',observed_json=?,error_code=NULL,completed_at=? WHERE id=? AND status='unknown'",(_json(safe_observed),now,step_id))
                event='unknown_step_reconciled_success'
            else:
                event='unknown_step_still_unresolved'
            con.execute("UPDATE lifecycle_operations SET updated_at=?,version=version+1 WHERE id=? AND version=?",(now,row['operation_id'],expected_version))
            self._audit(con,row['operation_id'],step_id,actor.actor_id,event,safe_observed,now)
            con.commit();return expected_version+1

    def resolve_reconciliation(self, operation_id: str, actor: OperationActor, expected_version: int) -> tuple[OperationStatus,int]:
        now=utcnow().isoformat()
        with closing(self.connect()) as con:
            con.execute("BEGIN IMMEDIATE")
            row=con.execute("SELECT status,version,actor_id,needs_reconciliation FROM lifecycle_operations WHERE id=?",(operation_id,)).fetchone()
            if not row:raise KeyError(operation_id)
            if row['actor_id']!=actor.actor_id:raise ValueError("operation actor mismatch")
            if row['version']!=expected_version:raise ValueError("operation version is stale")
            if row['status']!=OperationStatus.NEEDS_RECONCILIATION.value or not row['needs_reconciliation']:raise ValueError("operation is not awaiting reconciliation")
            steps=[StepStatus(r[0]) for r in con.execute("SELECT status FROM lifecycle_operation_steps WHERE operation_id=?",(operation_id,))]
            if any(s in {StepStatus.UNKNOWN,StepStatus.RUNNING} for s in steps):raise ValueError("all unknown steps must be reconciled first")
            if all(s in {StepStatus.SUCCEEDED,StepStatus.SKIPPED_EXISTING} for s in steps):new=OperationStatus.SUCCEEDED
            elif any(s==StepStatus.SUCCEEDED for s in steps):new=OperationStatus.PARTIAL
            elif any(s in {StepStatus.FAILED,StepStatus.BLOCKED,StepStatus.MANUAL_ACTION_REQUIRED} for s in steps):new=OperationStatus.FAILED
            else:raise ValueError("reconciled operation has no definitive outcome")
            validate_operation_transition(OperationStatus(row['status']),new)
            completed=now if new in {OperationStatus.SUCCEEDED,OperationStatus.FAILED} else None
            con.execute("UPDATE lifecycle_operations SET status=?,needs_reconciliation=0,updated_at=?,completed_at=?,version=version+1 WHERE id=? AND version=?",(new.value,now,completed,operation_id,expected_version))
            self._audit(con,operation_id,None,actor.actor_id,'reconciliation_resolved',{'status':new.value},now)
            con.commit();return new,expected_version+1

    def resume_partial_operation(self, operation_id: str, actor: OperationActor, expected_version: int) -> int:
        now=utcnow().isoformat()
        with closing(self.connect()) as con:
            con.execute("BEGIN IMMEDIATE")
            row=con.execute("SELECT status,version,needs_reconciliation,actor_id FROM lifecycle_operations WHERE id=?",(operation_id,)).fetchone()
            if not row:raise KeyError(operation_id)
            if row['actor_id']!=actor.actor_id:raise ValueError("operation actor mismatch")
            if row['version']!=expected_version:raise ValueError("operation version is stale")
            if row['needs_reconciliation'] or con.execute("SELECT 1 FROM lifecycle_operation_steps WHERE operation_id=? AND status IN ('unknown','running') LIMIT 1",(operation_id,)).fetchone():raise ValueError("unknown or running steps require reconciliation before continuation")
            validate_operation_transition(OperationStatus(row['status']),OperationStatus.APPLYING)
            if row['status']!=OperationStatus.PARTIAL.value:raise ValueError("only partial operations may be manually continued")
            con.execute("UPDATE lifecycle_operations SET status='applying',updated_at=?,version=version+1 WHERE id=? AND version=?",(now,operation_id,expected_version))
            self._audit(con,operation_id,None,actor.actor_id,'manual_continuation',{'from':'partial','to':'applying'},now)
            con.commit();return expected_version+1

    def audit(self, operation_id: str) -> list[dict]:
        with closing(self.connect()) as con:
            return [dict(r) for r in con.execute("SELECT * FROM lifecycle_audit WHERE operation_id=? ORDER BY id",(operation_id,))]
