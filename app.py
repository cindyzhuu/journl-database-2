from __future__ import annotations
"""
Flask journal database backend with CRUD endpoints and CLI commands.
Supports entries with tags, media attachments, and flags (draft, pinned, starred).
"""

import os
from datetime import datetime
from typing import List, Optional
from flask import Flask, jsonify, request, abort
from flask_sqlalchemy import SQLAlchemy
from sqlalchemy import Table, Column, Integer, ForeignKey, CheckConstraint, UniqueConstraint
from sqlalchemy.orm import relationship, Mapped, mapped_column
import click

# -------------------------------------------------------------------
# CONFIGURATION
# -------------------------------------------------------------------
DB_PATH = os.environ.get("JOURNAL_DB_PATH", "journal.db")

def create_app() -> Flask:
    app = Flask(__name__)
    app.config["SQLALCHEMY_DATABASE_URI"] = f"sqlite:///{DB_PATH}"
    app.config["SQLALCHEMY_TRACK_MODIFICATIONS"] = False
    return app

app = create_app()
db = SQLAlchemy(app)

# -------------------------------------------------------------------
# MODELS
# -------------------------------------------------------------------

entry_tags = Table(
    "entry_tags",
    db.metadata,
    Column("entry_id", Integer, ForeignKey("entries.id", ondelete="CASCADE"), primary_key=True),
    Column("tag_id", Integer, ForeignKey("tags.id", ondelete="CASCADE"), primary_key=True),
    UniqueConstraint("entry_id", "tag_id", name="uq_entry_tag"),
)

class Entry(db.Model):
    __tablename__ = "entries"

    id: Mapped[int] = mapped_column(primary_key=True, autoincrement=True)
    title: Mapped[str] = mapped_column(db.String(200), default="", nullable=False)
    content: Mapped[str] = mapped_column(db.Text, default="", nullable=False)
    media_type: Mapped[str] = mapped_column(db.String(32), default="text", nullable=False)
    is_draft: Mapped[bool] = mapped_column(db.Boolean, default=False, nullable=False)
    is_pinned: Mapped[bool] = mapped_column(db.Boolean, default=False, nullable=False)
    is_starred: Mapped[bool] = mapped_column(db.Boolean, default=False, nullable=False)
    created_at: Mapped[datetime] = mapped_column(db.DateTime, default=datetime.utcnow, nullable=False)
    updated_at: Mapped[datetime] = mapped_column(db.DateTime, default=datetime.utcnow, onupdate=datetime.utcnow, nullable=False)

    tags: Mapped[List["Tag"]] = relationship(
        "Tag", secondary=entry_tags, back_populates="entries", lazy="joined"
    )
    attachments: Mapped[List["MediaAttachment"]] = relationship(
        "MediaAttachment", back_populates="entry", cascade="all, delete-orphan", lazy="joined"
    )

    __table_args__ = (
        CheckConstraint(
            "media_type IN ('text','voice','annotated_link','image','video','other')",
            name="ck_entries_media_type",
        ),
    )

class Tag(db.Model):
    __tablename__ = "tags"
    id: Mapped[int] = mapped_column(primary_key=True, autoincrement=True)
    name: Mapped[str] = mapped_column(db.String(64), unique=True, nullable=False, index=True)
    entries: Mapped[List[Entry]] = relationship(
        "Entry", secondary=entry_tags, back_populates="tags"
    )

class MediaAttachment(db.Model):
    __tablename__ = "media_attachments"
    id: Mapped[int] = mapped_column(primary_key=True, autoincrement=True)
    entry_id: Mapped[int] = mapped_column(
        ForeignKey("entries.id", ondelete="CASCADE"), nullable=False, index=True
    )
    url: Mapped[str] = mapped_column(db.String(2048), nullable=False)
    kind: Mapped[Optional[str]] = mapped_column(db.String(32), nullable=True)
    description: Mapped[Optional[str]] = mapped_column(db.String(255), nullable=True)
    created_at: Mapped[datetime] = mapped_column(db.DateTime, default=datetime.utcnow, nullable=False)
    entry: Mapped[Entry] = relationship("Entry", back_populates="attachments")

# -------------------------------------------------------------------
# HELPERS
# -------------------------------------------------------------------

def serialize_entry(e: Entry):
    return {
        "id": e.id,
        "title": e.title,
        "content": e.content,
        "media_type": e.media_type,
        "is_draft": e.is_draft,
        "is_pinned": e.is_pinned,
        "is_starred": e.is_starred,
        "tags": [t.name for t in e.tags],
        "attachments": [
            {"id": a.id, "url": a.url, "kind": a.kind, "description": a.description,
             "created_at": a.created_at.isoformat() + "Z"}
            for a in e.attachments
        ],
        "created_at": e.created_at.isoformat() + "Z",
        "updated_at": e.updated_at.isoformat() + "Z",
    }

def get_or_create_tags(tag_names: List[str]) -> List[Tag]:
    resolved = []
    for name in sorted(set([t.strip() for t in tag_names if t and t.strip()])):
        existing = Tag.query.filter_by(name=name).one_or_none()
        if existing:
            resolved.append(existing)
        else:
            new_t = Tag(name=name)
            db.session.add(new_t)
            resolved.append(new_t)
    return resolved

# -------------------------------------------------------------------
# ROUTES
# -------------------------------------------------------------------

@app.route("/health")
def health():
    return {"ok": True}

@app.route("/entries", methods=["GET"])
def list_entries():
    q = request.args.get("q", type=str)
    tag_filter = request.args.get("tag", type=str)
    query = Entry.query

    if q:
        like = f"%{q}%"
        query = query.filter((Entry.title.ilike(like)) | (Entry.content.ilike(like)))
    if tag_filter:
        tags = [t.strip() for t in tag_filter.split(",") if t.strip()]
        for t in tags:
            query = query.filter(Entry.tags.any(Tag.name == t))

    entries = query.order_by(Entry.created_at.desc()).all()
    return jsonify([serialize_entry(e) for e in entries])

@app.route("/entries/<int:entry_id>")
def get_entry(entry_id):
    e = Entry.query.get_or_404(entry_id)
    return jsonify(serialize_entry(e))

@app.route("/entries", methods=["POST"])
def create_entry():
    data = request.get_json(force=True)
    e = Entry(
        title=data.get("title", "(untitled)"),
        content=data.get("content", ""),
        media_type=data.get("media_type", "text"),
        is_draft=bool(data.get("is_draft", False)),
        is_pinned=bool(data.get("is_pinned", False)),
        is_starred=bool(data.get("is_starred", False)),
    )
    e.tags = get_or_create_tags(data.get("tags", []))
    db.session.add(e)
    db.session.commit()
    return jsonify(serialize_entry(e)), 201

@app.route("/entries/<int:entry_id>", methods=["PATCH"])
def update_entry(entry_id):
    e = Entry.query.get_or_404(entry_id)
    data = request.get_json(force=True)
    for key in ("title", "content", "media_type"):
        if key in data:
            setattr(e, key, data[key])
    for key in ("is_draft", "is_pinned", "is_starred"):
        if key in data:
            setattr(e, key, bool(data[key]))
    if "tags" in data and isinstance(data["tags"], list):
        e.tags = get_or_create_tags(data["tags"])
    db.session.commit()
    return jsonify(serialize_entry(e))

@app.route("/entries/<int:entry_id>", methods=["DELETE"])
def delete_entry(entry_id):
    e = Entry.query.get_or_404(entry_id)
    db.session.delete(e)
    db.session.commit()
    return "", 204

# -------------------------------------------------------------------
# CLI COMMANDS
# -------------------------------------------------------------------

@app.cli.command("init-db")
def init_db():
    """Create all tables."""
    db.create_all()
    click.echo(f"Initialized database at {DB_PATH}")

@app.cli.command("drop-db")
@click.confirmation_option(prompt="This will DROP all tables. Continue?")
def drop_db():
    db.drop_all()
    click.echo("Dropped all tables.")

@app.cli.command("add-entry")
@click.option("--title", prompt=True)
@click.option("--content", prompt=True)
@click.option("--media-type", default="text", show_default=True)
@click.option("--tag", "tags", multiple=True)
@click.option("--draft/--no-draft", default=False)
@click.option("--pinned/--no-pinned", default=False)
@click.option("--starred/--no-starred", default=False)
def cli_add_entry(title, content, media_type, tags, draft, pinned, starred):
    e = Entry(
        title=title,
        content=content,
        media_type=media_type,
        is_draft=draft,
        is_pinned=pinned,
        is_starred=starred,
    )
    e.tags = get_or_create_tags(list(tags))
    db.session.add(e)
    db.session.commit()
    click.echo(f"Created entry #{e.id}")

@app.cli.command("list-entries")
def cli_list_entries():
    entries = Entry.query.order_by(Entry.created_at.desc()).all()
    for e in entries:
        click.echo(f"[#{e.id}] {e.title}  (pinned={e.is_pinned}, starred={e.is_starred})")

# -------------------------------------------------------------------
# MAIN
# -------------------------------------------------------------------
if __name__ == "__main__":
    with app.app_context():
        db.create_all()
    app.run(debug=True)
