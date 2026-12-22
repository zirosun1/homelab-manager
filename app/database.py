"""Transactional, versioned SQLite schema upgrades for Homelab Manager."""
from __future__ import annotations

import json
import logging
import os
import fcntl
import hashlib
import re
import sqlite3
from pathlib import Path
from urllib.parse import quote

SCHEMA_VERSION = 3
log = logging.getLogger(__name__)


def _database_fingerprint(con: sqlite3.Connection) -> str:
    """Hash SQLite's deterministic logical dump, independent of file page layout."""
    digest=hashlib.sha256()
    for statement in con.iterdump():
        digest.update(statement.encode("utf-8"));digest.update(b"\n")
    return digest.hexdigest()


def _backup_existing(path: str, con: sqlite3.Connection) -> None:
    """Keep one consistent pre-upgrade backup when migrating a non-empty legacy DB."""
    p = Path(path)
    if not p.exists() or p.stat().st_size == 0:
        return
    has_user_data = con.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' LIMIT 1").fetchone()
    if not has_user_data:
        return
    backup = Path(str(p) + f".pre-migration-v{SCHEMA_VERSION}.bak")
    if backup.exists():
        try:
            with sqlite3.connect(f"file:{backup}?mode=ro", uri=True) as saved:
                check=saved.execute("PRAGMA quick_check").fetchone()[0]
                saved_version=saved.execute("PRAGMA user_version").fetchone()[0]
                source_version=con.execute("PRAGMA user_version").fetchone()[0]
                if check!="ok" or saved_version!=source_version:
                    raise RuntimeError("Existing pre-migration backup failed integrity/version validation")
                if _database_fingerprint(saved)!=_database_fingerprint(con):
                    raise RuntimeError("Existing pre-migration backup does not match current database contents; migration stopped")
        except sqlite3.DatabaseError as exc:
            raise RuntimeError("Existing pre-migration backup is unreadable; migration stopped") from exc
        return
    temp = Path(str(backup) + ".tmp")
    try:
        # A previous process may have crashed while writing this temporary file.
        if temp.exists():temp.unlink()
        with sqlite3.connect(temp) as dst:
            con.backup(dst)
            if dst.execute("PRAGMA quick_check").fetchone()[0]!="ok" or _database_fingerprint(dst)!=_database_fingerprint(con):
                raise RuntimeError("New pre-migration backup failed content validation")
        os.replace(temp, backup)
    finally:
        if temp.exists():
            temp.unlink()


def _legacy_qualifier(engine_id: str):
    def qualify(node_id: str) -> str:
        if node_id == "host:docker-engine": return f"host:docker-engine:{engine_id}"
        if node_id.startswith("docker_container:") and node_id.count(":") == 1: return f"docker_container:{engine_id}:{node_id.split(':',1)[1]}"
        if node_id.startswith("docker_network:") and node_id.count(":") == 1: return f"docker_network:{engine_id}:{node_id.split(':',1)[1]}"
        return node_id
    return qualify


def _needs_graph_qualification(con: sqlite3.Connection, engine_id: str) -> bool:
    exists=con.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='graph_manual_relationships'").fetchone()
    if not exists:return False
    qualify=_legacy_qualifier(engine_id)
    for row in con.execute("SELECT source_node,target_node,source_node_snapshot,target_node_snapshot FROM graph_manual_relationships"):
        if qualify(row[0])!=row[0] or qualify(row[1])!=row[1]:return True
        for raw in (row[2],row[3]):
            try:snapshot=json.loads(raw)
            except (TypeError,ValueError):continue
            if not isinstance(snapshot,dict):continue
            if qualify(snapshot.get("id", ""))!=snapshot.get("id"):return True
    return False


def _qualify_legacy_graph_ids(con: sqlite3.Connection, engine_id: str) -> None:
    qualify=_legacy_qualifier(engine_id)
    rows = con.execute("SELECT id,source_node,target_node,source_node_snapshot,target_node_snapshot FROM graph_manual_relationships").fetchall()
    for row in rows:
        source, target = qualify(row[1]), qualify(row[2])
        snapshots = []
        for raw, node_id in ((row[3], source), (row[4], target)):
            try:snapshot = json.loads(raw)
            except (TypeError,ValueError):
                log.warning("preserving malformed legacy graph snapshot during engine ID migration")
                snapshots.append(raw);continue
            if not isinstance(snapshot,dict):
                log.warning("preserving non-object legacy graph snapshot during engine ID migration")
                snapshots.append(raw);continue
            old_id = snapshot.get("id")
            snapshot["id"] = qualify(old_id or node_id)
            if snapshot["id"] != old_id:
                metadata=snapshot.get("metadata")
                if metadata is not None and not isinstance(metadata,dict):
                    log.warning("preserving malformed legacy graph snapshot metadata during engine ID migration")
                    snapshots.append(raw);continue
                snapshot.setdefault("metadata", {})["engine_id"] = engine_id
                snapshot["url"] = "/api/graph/nodes/" + quote(snapshot["id"], safe="")
            snapshots.append(json.dumps(snapshot))
        if source != row[1] or target != row[2] or snapshots[0] != row[3] or snapshots[1] != row[4]:
            con.execute("UPDATE graph_manual_relationships SET source_node=?,target_node=?,source_node_snapshot=?,target_node_snapshot=? WHERE id=?", (source,target,*snapshots,row[0]))


def _v1(con: sqlite3.Connection, engine_id: str) -> None:
    con.execute("CREATE TABLE IF NOT EXISTS schema_migrations (version INTEGER PRIMARY KEY, applied_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP)")
    con.execute("CREATE TABLE IF NOT EXISTS services (id INTEGER PRIMARY KEY, name TEXT NOT NULL, category TEXT NOT NULL DEFAULT 'Other', url TEXT NOT NULL, description TEXT NOT NULL DEFAULT '', container TEXT NOT NULL DEFAULT '')")
    con.execute("CREATE TABLE IF NOT EXISTS npm_service_links (host_id TEXT PRIMARY KEY, service_id INTEGER, container_id TEXT, updated_on TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP)")
    con.execute("CREATE TABLE IF NOT EXISTS adguard_managed_rewrites (id TEXT PRIMARY KEY, domain TEXT NOT NULL, answer TEXT NOT NULL, UNIQUE(domain,answer))")
    con.execute("CREATE TABLE IF NOT EXISTS graph_manual_relationships (id TEXT PRIMARY KEY, source_node TEXT NOT NULL, target_node TEXT NOT NULL, type TEXT NOT NULL, confidence TEXT NOT NULL, evidence TEXT NOT NULL, source_node_snapshot TEXT NOT NULL, target_node_snapshot TEXT NOT NULL, created_on TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP, updated_on TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP, UNIQUE(source_node,target_node,type))")
    columns = {row[1] for row in con.execute("PRAGMA table_info(graph_manual_relationships)")}
    if "evidence_source" not in columns:
        con.execute("ALTER TABLE graph_manual_relationships ADD COLUMN evidence_source TEXT NOT NULL DEFAULT 'operator_assertion'")
    _qualify_legacy_graph_ids(con, engine_id)

def _v2(con: sqlite3.Connection) -> None:
    statements = ["""
    CREATE TABLE lifecycle_previews (
      id TEXT PRIMARY KEY, actor_id TEXT NOT NULL, safe_snapshot_json TEXT NOT NULL,
      digest TEXT NOT NULL, policy_version TEXT NOT NULL, created_at TEXT NOT NULL,
      expires_at TEXT NOT NULL, consumed_at TEXT
    );
    CREATE TABLE lifecycle_operations (
      id TEXT PRIMARY KEY, service_id INTEGER, service_snapshot_json TEXT NOT NULL,
      actor_id TEXT NOT NULL, status TEXT NOT NULL, preview_id TEXT NOT NULL,
      preview_digest TEXT NOT NULL, idempotency_key TEXT NOT NULL UNIQUE,
      created_at TEXT NOT NULL, updated_at TEXT NOT NULL, completed_at TEXT,
      version INTEGER NOT NULL DEFAULT 1, error_code TEXT, needs_reconciliation INTEGER NOT NULL DEFAULT 0,
      lease_owner TEXT, lease_expires_at TEXT,
      FOREIGN KEY(preview_id) REFERENCES lifecycle_previews(id)
    );
    CREATE TABLE lifecycle_operation_steps (
      id TEXT PRIMARY KEY, operation_id TEXT NOT NULL, ordinal INTEGER NOT NULL,
      resource_kind TEXT NOT NULL, action TEXT NOT NULL, safe_external_key TEXT,
      status TEXT NOT NULL, ownership_at_plan TEXT NOT NULL, precondition_json TEXT NOT NULL,
      intended_json TEXT NOT NULL, observed_json TEXT, error_code TEXT,
      attempt_count INTEGER NOT NULL DEFAULT 0, created_at TEXT NOT NULL,
      started_at TEXT, completed_at TEXT, lease_owner TEXT, lease_expires_at TEXT,
      fencing_token INTEGER NOT NULL DEFAULT 0, UNIQUE(operation_id,ordinal),
      FOREIGN KEY(operation_id) REFERENCES lifecycle_operations(id) ON DELETE RESTRICT
    );
    CREATE INDEX lifecycle_steps_claim_idx ON lifecycle_operation_steps(status,lease_expires_at,ordinal);
    CREATE TABLE lifecycle_audit (
      id INTEGER PRIMARY KEY AUTOINCREMENT, operation_id TEXT, step_id TEXT,
      actor_id TEXT NOT NULL, event_type TEXT NOT NULL, safe_details_json TEXT NOT NULL,
      created_at TEXT NOT NULL,
      FOREIGN KEY(operation_id) REFERENCES lifecycle_operations(id) ON DELETE RESTRICT,
      FOREIGN KEY(step_id) REFERENCES lifecycle_operation_steps(id) ON DELETE RESTRICT
    )
    """][0].split(";")
    for statement in statements:
        if statement.strip():
            con.execute(statement)



def _v3(con: sqlite3.Connection) -> None:
    con.execute("ALTER TABLE lifecycle_operations ADD COLUMN request_fingerprint TEXT NOT NULL DEFAULT ''")
    con.execute("ALTER TABLE lifecycle_operation_steps ADD COLUMN lease_operation_version INTEGER")
    con.execute("CREATE TRIGGER lifecycle_audit_no_update BEFORE UPDATE ON lifecycle_audit BEGIN SELECT RAISE(ABORT,'lifecycle audit is append-only'); END")
    con.execute("CREATE TRIGGER lifecycle_audit_no_delete BEFORE DELETE ON lifecycle_audit BEGIN SELECT RAISE(ABORT,'lifecycle audit is append-only'); END")
    # Idempotency values may be caller-provided; retain only a digest in SQLite.
    for row in con.execute("SELECT id,idempotency_key,actor_id FROM lifecycle_operations").fetchall():
        if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._:@-]{0,127}",row['actor_id']):
            raise RuntimeError("legacy operation actor identity is invalid; migration stopped")
        con.execute("UPDATE lifecycle_operations SET idempotency_key=? WHERE id=?",(hashlib.sha256(row['idempotency_key'].encode()).hexdigest(),row['id']))
    # Old in-flight rows have no operation-version binding and cannot safely be resumed.
    now=con.execute("SELECT CURRENT_TIMESTAMP").fetchone()[0]
    running=con.execute("SELECT id,operation_id FROM lifecycle_operation_steps WHERE status='running'").fetchall()
    for row in running:
        con.execute("UPDATE lifecycle_operation_steps SET status='unknown',error_code='upgrade_inflight_unknown',lease_owner=NULL,lease_expires_at=NULL,completed_at=? WHERE id=?",(now,row['id']))
        con.execute("UPDATE lifecycle_operations SET status='needs_reconciliation',needs_reconciliation=1,lease_owner=NULL,lease_expires_at=NULL,updated_at=?,version=version+1 WHERE id=? AND status='applying'",(now,row['operation_id']))
        actor=con.execute("SELECT actor_id FROM lifecycle_operations WHERE id=?",(row['operation_id'],)).fetchone()
        if actor:
            con.execute("INSERT INTO lifecycle_audit(operation_id,step_id,actor_id,event_type,safe_details_json,created_at) VALUES(?,?,?,'needs_reconciliation',?,?)",(row['operation_id'],row['id'],actor[0],json.dumps({'reason':'upgrade_inflight_unknown'}),now))


def _validate_schema_history(con: sqlite3.Connection, version: int) -> None:
    table=con.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='schema_migrations'").fetchone()
    if not table:
        raise RuntimeError("schema_migrations table is missing for a versioned database")
    recorded=[r[0] for r in con.execute("SELECT version FROM schema_migrations ORDER BY version")]
    if recorded!=list(range(1,version+1)):
        raise RuntimeError("schema_migrations and PRAGMA user_version disagree; migration stopped")

def migrate(path: str, engine_id: str = "local") -> int:
    os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
    # Fast path leaves normal reads lock-free after the schema is current.
    con=sqlite3.connect(path,timeout=15,isolation_level=None);con.row_factory=sqlite3.Row
    con.execute("PRAGMA foreign_keys=ON")
    version=con.execute("PRAGMA user_version").fetchone()[0]
    if version==SCHEMA_VERSION and not _needs_graph_qualification(con,engine_id):
        _validate_schema_history(con,version)
        con.close();return version
    con.close()
    # This process-shared lock protects the first backup and DDL from startup races.
    with open(path+".migration.lock","a+b") as lock_file:
        fcntl.flock(lock_file.fileno(),fcntl.LOCK_EX)
        con=sqlite3.connect(path,timeout=15,isolation_level=None);con.row_factory=sqlite3.Row
        try:
            con.execute("PRAGMA foreign_keys=ON")
            if con.execute("PRAGMA foreign_keys").fetchone()[0]!=1:raise RuntimeError("SQLite foreign key enforcement is unavailable")
            version=con.execute("PRAGMA user_version").fetchone()[0]
            if version>SCHEMA_VERSION:raise RuntimeError(f"Database schema version {version} is newer than supported {SCHEMA_VERSION}")
            if version>0:_validate_schema_history(con,version)
            if version<SCHEMA_VERSION:_backup_existing(path,con)
            con.execute("BEGIN IMMEDIATE")
            try:
                while version<SCHEMA_VERSION:
                    if version==0:_v1(con,engine_id)
                    elif version==1:_v2(con)
                    elif version==2:_v3(con)
                    version+=1
                    con.execute("INSERT INTO schema_migrations(version) VALUES(?)",(version,))
                    con.execute(f"PRAGMA user_version={version}")
                _qualify_legacy_graph_ids(con,engine_id)
                con.commit();return version
            except Exception:
                con.rollback();raise
        finally:con.close()


def connect(path: str) -> sqlite3.Connection:
    con = sqlite3.connect(path, timeout=15, isolation_level=None)
    con.row_factory = sqlite3.Row
    con.execute("PRAGMA foreign_keys=ON")
    con.execute("PRAGMA busy_timeout=15000")
    return con
