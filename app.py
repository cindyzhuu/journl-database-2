from __future__ import annotations
"""
Secure, event-sourced journaling backend (single file):

- Encryption at rest: AES-GCM (AES256) for snapshots and event payloads
- Event sourcing: append-only entry_events with hash chaining
- Blinded tags: HMAC(tag, TAG_INDEX_KEY) for zero-knowledge tag filters
- Snapshot materialization for fast reads; blinded tag index
- SQLite hardening + simple REST + CLI

Env:
  JOURNAL_DB_PATH=/path/to/journal.db  (default: journal.db)
  APP_DEK_HEX=<64 hex chars>           (AES-GCM key: 32 bytes)
  TAG_INDEX_KEY_HEX=<64 hex chars>     (HMAC key: 32 bytes)
"""

import os
import json
import hmac
import hashlib
import binascii
from datetime import datetime
from typing import Any, Dict, List, Optional, Tuple

from flask import Flask, jsonify, request, abort
from flask_sqlalchemy import SQLAlchemy
from sqlalchemy import (
    Column, Integer, String, DateTime, LargeBinary, UniqueConstraint, select, func, event
)
from sqlalchemy.orm import Mapped, mapped_column
from sqlalchemy.types import TypeDecorator
from sqlalchemy.engine import Engine  # important: to avoid app-context error
import click

# =========================
# Config & crypto helpers
# =========================

DB_PATH = os.environ.get("JOURNAL_DB_PATH", "journal.db")

def _require_hex_env(name: str, length_bytes: int) -> bytes:
    v = os.environ.get(name)
    if not v:
        raise RuntimeError(
            f"{name} is required. Set a {length_bytes}-byte hex value.\n"
            f"Example generator:\n"
            f"  export {name}=$(python3 -c 'import os,binascii;print(binascii.hexlify(os.urandom({length_bytes})).decode())')"
        )
    try:
        b = binascii.unhexlify(v)
    except binascii.Error:
        raise RuntimeError(f"{name} must be valid hex")
    if len(b) != length_bytes:
        raise RuntimeError(f"{name} must be {length_bytes} bytes (got {len(b)})")
    return b

APP_DEK = _require_hex_env("APP_DEK_HEX", 32)              # AES-GCM key (32 bytes)
TAG_INDEX_KEY = _require_hex_env("TAG_INDEX_KEY_HEX", 32)  # HMAC key (32 bytes)

# AES-GCM
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

def aesgcm_encrypt(key: bytes, plaintext: bytes, aad: Optional[bytes] = None) -> bytes:
    nonce = os.urandom(12)
    ct = AESGCM(key).encrypt(nonce, plaintext, aad)
    return nonce + ct  # store nonce||ciphertext

def aesgcm_decrypt(key: bytes, data: bytes, aad: Optional[bytes] = None) -> bytes:
    nonce, ct = data[:12], data[12:]
    return AESGCM(key).decrypt(nonce, ct, aad)

def blind_tag(name: str) -> str:
    """Deterministic, case-folded HMAC for tag indexing without exposing plaintext."""
    msg = name.strip().lower().encode("utf-8")
    return hmac.new(TAG_INDEX_KEY, msg, hashlib.sha256).hexdigest()

def sha256_hex(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()

# =========================
# Flask / SQLAlchemy
# =========================

def create_app() -> Flask:
    app = Flask(__name__)
    app.config["SQLALCHEMY_DATABASE_URI"] = f"sqlite:///{DB_PATH}"
    app.config["SQLALCHEMY_TRACK_MODIFICATIONS"] = False
    return app

app = create_app()
db = SQLAlchemy(app)

# SQLite hardening PRAGMAs: attach to Engine (no app context needed)
@event.listens_for(Engine, "connect")
def set_sqlite_pragma(dbapi_conn, conn_record):
    # Only for sqlite connections
    if "sqlite3" not in getattr(dbapi_conn, "__class__", type("x", (), {})).__module__:
        return
    cursor = dbapi_conn.cursor()
    try:
        cursor.execute("PRAGMA journal_mode=WAL;")
        cursor.execute("PRAGMA synchronous=FULL;")
        cursor.execute("PRAGMA foreign_keys=ON;")
        cursor.execute("PRAGMA secure_delete=ON;")
    finally:
        cursor.close()

# =========================
# Encrypted JSON column
# =========================

class EncryptedJSON(TypeDecorator):
    """
    Stores JSON as AES-GCM ciphertext: bytes( nonce(12) || ciphertext+tag ).
    """
    impl = LargeBinary
    cache_ok = True

    def process_bind_param(self, value: Any, dialect):
        if value is None:
            return None
        pt = json.dumps(value, separators=(",", ":")).encode("utf-8")
        return aesgcm_encrypt(APP_DEK, pt)

    def process_result_value(self, value, dialect):
        if value is None:
            return None
        pt = aesgcm_decrypt(APP_DEK, value)
        return json.loads(pt.decode("utf-8"))

# =========================
# Models: events, snapshots, tag index
# =========================

class EntryEvent(db.Model):
    __tablename__ = "entry_events"
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    entry_id: Mapped[int] = mapped_column(Integer, index=True, nullable=False)
    kind: Mapped[str] = mapped_column(String(32), nullable=False)  # create|edit|tag_add|tag_del|attach_add|attach_del|delete
    payload: Mapped[bytes] = mapped_column(EncryptedJSON, nullable=False)  # encrypted JSON payload
    prev_hash: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)  # hex
    this_hash: Mapped[str] = mapped_column(String(64), nullable=False)          # hex
    created_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow, nullable=False)

class EntrySnapshot(db.Model):
    __tablename__ = "entry_snapshots"
    entry_id: Mapped[int] = mapped_column(Integer, primary_key=True)
    state: Mapped[bytes] = mapped_column(EncryptedJSON, nullable=False)  # encrypted JSON of materialized state
    version_event_id: Mapped[int] = mapped_column(Integer, nullable=False)  # last applied event id
    updated_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow, nullable=False)

class EntryTagsIndex(db.Model):
    """
    Index of blinded tags for each entry. Only HMAC(blinded) values are stored.
    """
    __tablename__ = "entry_tags_index"
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    entry_id: Mapped[int] = mapped_column(Integer, index=True, nullable=False)
    blinded_tag: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    __table_args__ = (UniqueConstraint("entry_id", "blinded_tag", name="uq_entry_tag_blinded"),)

# =========================
# Event/snapshot logic
# =========================

def _initial_state() -> Dict[str, Any]:
    return {
        "title": "",
        "content": "",
        "media_type": "text",           # text|voice|annotated_link|image|video|other
        "is_draft": False,
        "is_pinned": False,
        "is_starred": False,
        "tags": [],                     # plaintext tags live ONLY in encrypted snapshot
        "attachments": [],              # list[{id,url,kind,description}]
        "deleted": False,
        "updated_at": datetime.utcnow().isoformat() + "Z",
    }

def _apply_event(state: Dict[str, Any], kind: str, payload: Dict[str, Any]) -> Dict[str, Any]:
    s = dict(state)
    now = datetime.utcnow().isoformat() + "Z"
    if kind == "create":
        s.update({
            "title": payload.get("title", s["title"]),
            "content": payload.get("content", s["content"]),
            "media_type": payload.get("media_type", s["media_type"]),
            "is_draft": bool(payload.get("is_draft", s["is_draft"])),
            "is_pinned": bool(payload.get("is_pinned", s["is_pinned"])),
            "is_starred": bool(payload.get("is_starred", s["is_starred"])),
            "tags": list(payload.get("tags", s["tags"])),
            "attachments": list(payload.get("attachments", s["attachments"])),
            "deleted": False,
        })
    elif kind == "edit":
        for k in ("title", "content", "media_type"):
            if k in payload:
                s[k] = payload[k]
        for k in ("is_draft", "is_pinned", "is_starred"):
            if k in payload:
                s[k] = bool(payload[k])
    elif kind == "tag_add":
        name = (payload.get("tag") or "").strip()
        if name and name not in s["tags"]:
            s["tags"] = s["tags"] + [name]
    elif kind == "tag_del":
        name = (payload.get("tag") or "").strip()
        if name:
            s["tags"] = [t for t in s["tags"] if t != name]
    elif kind == "attach_add":
        att = payload.get("attachment")
        if isinstance(att, dict) and att.get("id"):
            others = [a for a in s["attachments"] if a.get("id") != att["id"]]
            s["attachments"] = others + [att]
    elif kind == "attach_del":
        aid = payload.get("id")
        if aid:
            s["attachments"] = [a for a in s["attachments"] if a.get("id") != aid]
    elif kind == "delete":
        s["deleted"] = True
    s["updated_at"] = now
    return s

def _last_event_hash_for_entry(entry_id: int) -> Optional[str]:
    last = db.session.execute(
        select(EntryEvent.this_hash).where(EntryEvent.entry_id == entry_id).order_by(EntryEvent.id.desc()).limit(1)
    ).scalar_one_or_none()
    return last

def _compute_event_hash(prev_hex: Optional[str], entry_id: int, kind: str, payload_json: str, created_at: datetime) -> str:
    prev = bytes.fromhex(prev_hex) if prev_hex else b""
    msg = prev + f"{entry_id}|{kind}|{created_at.isoformat()}".encode("utf-8") + payload_json.encode("utf-8")
    return sha256_hex(msg)

def _update_tag_index(entry_id: int, tags: List[str]) -> None:
    db.session.query(EntryTagsIndex).filter(EntryTagsIndex.entry_id == entry_id).delete()
    bulk = [EntryTagsIndex(entry_id=entry_id, blinded_tag=blind_tag(t)) for t in set(t.strip() for t in tags if t.strip())]
    if bulk:
        db.session.add_all(bulk)

def _materialize_entry(entry_id: int) -> Dict[str, Any]:
    snap: EntrySnapshot | None = db.session.get(EntrySnapshot, entry_id)
    if snap:
        state = snap.state
        from_id = snap.version_event_id + 1
    else:
        state = _initial_state()
        from_id = 1

    rows = db.session.execute(
        select(EntryEvent).where(
            EntryEvent.entry_id == entry_id,
            EntryEvent.id >= from_id
        ).order_by(EntryEvent.id.asc())
    ).scalars().all()

    last_event_id = (from_id - 1)
    for ev in rows:
        payload = ev.payload  # decrypted via EncryptedJSON
        state = _apply_event(state, ev.kind, payload)
        last_event_id = ev.id

    if last_event_id >= from_id:
        enc_state = state  # EncryptedJSON handles encryption on bind
        if snap:
            snap.state = enc_state
            snap.version_event_id = last_event_id
            snap.updated_at = datetime.utcnow()
        else:
            db.session.add(EntrySnapshot(
                entry_id=entry_id,
                state=enc_state,
                version_event_id=last_event_id,
                updated_at=datetime.utcnow()
            ))
        _update_tag_index(entry_id, state.get("tags", []))
    return state

def _list_entries(tag: Optional[str] = None, include_deleted: bool = False) -> List[Tuple[int, Dict[str, Any]]]:
    if tag:
        blinded = blind_tag(tag)
        entry_ids = [row[0] for row in db.session.execute(
            select(EntryTagsIndex.entry_id).where(EntryTagsIndex.blinded_tag == blinded)
        ).all()]
        if not entry_ids:
            return []
    else:
        entry_ids = [row[0] for row in db.session.execute(select(EntrySnapshot.entry_id)).all()]

    out = []
    for eid in entry_ids:
        state = _materialize_entry(eid)
        if not include_deleted and state.get("deleted"):
            continue
        out.append((eid, state))
    out.sort(key=lambda t: t[1].get("updated_at", ""), reverse=True)
    return out

# =========================
# REST API
# =========================

@app.get("/health")
def health():
    return {"ok": True, "time": datetime.utcnow().isoformat() + "Z"}

@app.post("/entries")
def api_create_entry():
    data = request.get_json(force=True) or {}
    payload = {
        "title": data.get("title", ""),
        "content": data.get("content", ""),
        "media_type": data.get("media_type", "text"),
        "is_draft": bool(data.get("is_draft", False)),
        "is_pinned": bool(data.get("is_pinned", False)),
        "is_starred": bool(data.get("is_starred", False)),
        "tags": data.get("tags", []) or [],
        "attachments": []
    }

    with db.session.begin():
        last_id = db.session.execute(select(func.max(EntryEvent.entry_id))).scalar() or 0
        entry_id = last_id + 1

        prev_hex = _last_event_hash_for_entry(entry_id)
        created_at = datetime.utcnow()
        payload_json = json.dumps(payload, separators=(",", ":"))
        this_hex = _compute_event_hash(prev_hex, entry_id, "create", payload_json, created_at)
        db.session.add(EntryEvent(
            entry_id=entry_id, kind="create", payload=payload,
            prev_hash=prev_hex, this_hash=this_hex, created_at=created_at
        ))
        state = _materialize_entry(entry_id)

    return jsonify({"id": entry_id, **state}), 201

@app.get("/entries")
def api_list_entries():
    tag = request.args.get("tag")
    include_deleted = request.args.get("include_deleted", "false").lower() in {"1","true","yes","y"}
    with db.session.begin():
        items = _list_entries(tag=tag, include_deleted=include_deleted)
    return jsonify([{"id": eid, **state} for eid, state in items])

@app.get("/entries/<int:entry_id>")
def api_get_entry(entry_id: int):
    with db.session.begin():
        state = _materialize_entry(entry_id)
    if state.get("deleted"):
        return jsonify({"id": entry_id, **state}), 410
    return jsonify({"id": entry_id, **state})

@app.patch("/entries/<int:entry_id>")
def api_edit_entry(entry_id: int):
    data = request.get_json(force=True) or {}
    allowed = {k: v for k, v in data.items() if k in {"title","content","media_type","is_draft","is_pinned","is_starred"}}
    if not allowed:
        abort(400, description="No editable fields provided.")
    with db.session.begin():
        prev_hex = _last_event_hash_for_entry(entry_id)
        created_at = datetime.utcnow()
        payload_json = json.dumps(allowed, separators=(",", ":"))
        this_hex = _compute_event_hash(prev_hex, entry_id, "edit", payload_json, created_at)
        db.session.add(EntryEvent(
            entry_id=entry_id, kind="edit", payload=allowed,
            prev_hash=prev_hex, this_hash=this_hex, created_at=created_at
        ))
        state = _materialize_entry(entry_id)
    return jsonify({"id": entry_id, **state})

@app.post("/entries/<int:entry_id>/tags")
def api_tag_add(entry_id: int):
    data = request.get_json(force=True) or {}
    tag = (data.get("tag") or "").strip()
    if not tag:
        abort(400, description="tag required")
    with db.session.begin():
        prev_hex = _last_event_hash_for_entry(entry_id)
        created_at = datetime.utcnow()
        payload = {"tag": tag}
        payload_json = json.dumps(payload, separators=(",", ":"))
        this_hex = _compute_event_hash(prev_hex, entry_id, "tag_add", payload_json, created_at)
        db.session.add(EntryEvent(
            entry_id=entry_id, kind="tag_add", payload=payload,
            prev_hash=prev_hex, this_hash=this_hex, created_at=created_at
        ))
        state = _materialize_entry(entry_id)
    return jsonify({"id": entry_id, **state})

@app.delete("/entries/<int:entry_id>/tags")
def api_tag_del(entry_id: int):
    data = request.get_json(force=True) or {}
    tag = (data.get("tag") or "").strip()
    if not tag:
        abort(400, description="tag required")
    with db.session.begin():
        prev_hex = _last_event_hash_for_entry(entry_id)
        created_at = datetime.utcnow()
        payload = {"tag": tag}
        payload_json = json.dumps(payload, separators=(",", ":"))
        this_hex = _compute_event_hash(prev_hex, entry_id, "tag_del", payload_json, created_at)
        db.session.add(EntryEvent(
            entry_id=entry_id, kind="tag_del", payload=payload,
            prev_hash=prev_hex, this_hash=this_hex, created_at=created_at
        ))
        state = _materialize_entry(entry_id)
    return jsonify({"id": entry_id, **state})

@app.delete("/entries/<int:entry_id>")
def api_delete_entry(entry_id: int):
    with db.session.begin():
        prev_hex = _last_event_hash_for_entry(entry_id)
        created_at = datetime.utcnow()
        payload_json = "{}"
        this_hex = _compute_event_hash(prev_hex, entry_id, "delete", payload_json, created_at)
        db.session.add(EntryEvent(
            entry_id=entry_id, kind="delete", payload={},
            prev_hash=prev_hex, this_hash=this_hex, created_at=created_at
        ))
        state = _materialize_entry(entry_id)
    return ("", 204) if state.get("deleted") else jsonify({"id": entry_id, **state})

@app.get("/entries/<int:entry_id>/history")
def api_history(entry_id: int):
    rows = db.session.execute(
        select(EntryEvent.id, EntryEvent.kind, EntryEvent.prev_hash, EntryEvent.this_hash, EntryEvent.created_at)
        .where(EntryEvent.entry_id == entry_id)
        .order_by(EntryEvent.id.asc())
    ).all()
    return jsonify([{
        "event_id": r.id,
        "kind": r.kind,
        "prev_hash": r.prev_hash,
        "this_hash": r.this_hash,
        "created_at": r.created_at.isoformat() + "Z",
    } for r in rows])

# =========================
# CLI
# =========================

@app.cli.command("init-db")
def init_db():
    """Create tables."""
    db.create_all()
    click.echo(f"Initialized database at {DB_PATH}")

@app.cli.command("drop-db")
@click.confirmation_option(prompt="This will DROP all tables. Continue?")
def drop_db():
    db.drop_all()
    click.echo("Dropped all tables.")

@app.cli.command("create-entry")
@click.option("--title", prompt=True)
@click.option("--content", prompt=True)
@click.option("--media-type", default="text", show_default=True,
              type=click.Choice(["text","voice","annotated_link","image","video","other"]))
@click.option("--tag", "tags", multiple=True)
@click.option("--draft/--no-draft", default=False)
@click.option("--pinned/--no-pinned", default=False)
@click.option("--starred/--no-starred", default=False)
def cli_create_entry(title, content, media_type, tags, draft, pinned, starred):
    with db.session.begin():
        last_id = db.session.execute(select(func.max(EntryEvent.entry_id))).scalar() or 0
        entry_id = last_id + 1
        payload = {
            "title": title, "content": content, "media_type": media_type,
            "is_draft": bool(draft), "is_pinned": bool(pinned), "is_starred": bool(starred),
            "tags": list(tags), "attachments": []
        }
        prev_hex = _last_event_hash_for_entry(entry_id)
        created_at = datetime.utcnow()
        this_hex = _compute_event_hash(prev_hex, entry_id, "create", json.dumps(payload, separators=(",", ":")), created_at)
        db.session.add(EntryEvent(
            entry_id=entry_id, kind="create", payload=payload,
            prev_hash=prev_hex, this_hash=this_hex, created_at=created_at
        ))
        state = _materialize_entry(entry_id)
    click.echo(f"Created entry #{entry_id}: {state['title']}")

@app.cli.command("list-entries")
@click.option("--tag", default=None, help="Filter by plaintext tag (blinded in DB).")
@click.option("--include-deleted", is_flag=True, default=False)
def cli_list_entries(tag, include_deleted):
    with db.session.begin():
        items = _list_entries(tag=tag, include_deleted=include_deleted)
    for eid, s in items:
        click.echo(f"[#{eid}] {s['title']}  pinned={s['is_pinned']} starred={s['is_starred']} draft={s['is_draft']} tags={','.join(s['tags'])}")

@app.cli.command("show")
@click.argument("entry_id", type=int)
def cli_show(entry_id):
    with db.session.begin():
        s = _materialize_entry(entry_id)
    click.echo(json.dumps({"id": entry_id, **s}, indent=2))

@app.cli.command("history")
@click.argument("entry_id", type=int)
def cli_history(entry_id):
    rows = db.session.execute(
        select(EntryEvent.id, EntryEvent.kind, EntryEvent.prev_hash, EntryEvent.this_hash, EntryEvent.created_at)
        .where(EntryEvent.entry_id == entry_id)
        .order_by(EntryEvent.id.asc())
    ).all()
    for r in rows:
        click.echo(f"{r.id}: {r.kind}  {r.created_at.isoformat()}Z  prev={r.prev_hash or '-'}  this={r.this_hash}")

# =========================
# Main
# =========================

if __name__ == "__main__":
    with app.app_context():
        db.create_all()
    app.run(debug=True)
