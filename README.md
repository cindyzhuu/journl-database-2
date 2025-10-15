# 🗝️ Secure Event-Sourced Journal Backend

This Flask-based prototype is a **secure, event-sourced journaling backend** designed to explore the intersection of **data security**, **auditability**, and **user privacy** in digital journaling systems.

It uses:
- **AES-GCM encryption** for field-level encryption-at-rest  
- **Event sourcing** for natural version history and edit trails  
- **Hash chaining** for tamper-evidence  
- **HMAC-blinded tags** for privacy-preserving tag filtering  
- **SQLite hardening** (WAL mode, secure delete, etc.)  

---

## ⚙️ Features

| Feature | Description |
|----------|--------------|
| **Event-sourced storage** | Every journal edit is appended to an `entry_events` log; nothing is overwritten. |
| **Encrypted at rest (AES-GCM)** | All entry payloads and snapshots are encrypted using a 256-bit symmetric key (`APP_DEK_HEX`). |
| **Hash chaining** | Each event includes the hash of its predecessor, creating a tamper-evident chain. |
| **Blinded tags (HMAC)** | Tags are stored only as HMAC digests (`TAG_INDEX_KEY_HEX`), enabling filtering without revealing tag text. |
| **Snapshots for fast reads** | The latest state of each entry is cached in encrypted `entry_snapshots`. |
| **SQLite security settings** | WAL journaling, foreign keys, full sync, and secure delete are enforced on every connection. |

---

## 🧠 Design Rationale

This prototype represents a **different database philosophy** than a normal journaling CRUD app:

- **Traditional design:** stores plaintext rows and supports simple SQL queries.  
- **This design:** stores **encrypted event logs**, deriving state through deterministic replay.  

This tradeoff prioritizes privacy, integrity, and auditability over operational simplicity.

---

## 🛠️ Installation

### 1. Set up environment

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install Flask==3.0.3 Flask-SQLAlchemy==3.1.1 cryptography==43.0.1 click==8.1.7
```

### 2. Generate and export encryption keys

```bash
export APP_DEK_HEX=$(python3 -c 'import os,binascii; print(binascii.hexlify(os.urandom(32)).decode())')
export TAG_INDEX_KEY_HEX=$(python3 -c 'import os,binascii; print(binascii.hexlify(os.urandom(32)).decode())')
```

You can verify they were set:

```bash
echo "$APP_DEK_HEX"
echo "$TAG_INDEX_KEY_HEX"
```

(Optional) Save them permanently by adding both lines to your `~/.zshrc`.

---

## 📦 Database Setup

Initialize or reset the encrypted event store:

```bash
flask --app app.py init-db
```

You can re-create from scratch with:

```bash
flask --app app.py drop-db
```

---

## ✏️ CLI Usage

### Create a new entry
```bash
flask --app app.py create-entry
```
Interactively enter title, content, media type, and tags.

### List entries
```bash
flask --app app.py list-entries
```

### View entry details
```bash
flask --app app.py show <entry_id>
```

### View edit history
```bash
flask --app app.py history <entry_id>
```

---

## 🌐 REST API

Start the local API:
```bash
python app.py
```

Then interact via `curl`:

```bash
# Create entry
curl -X POST http://127.0.0.1:5000/entries   -H "Content-Type: application/json"   -d '{"title":"Morning note","content":"Encrypted thoughts","tags":["ideas","private"],"is_starred":true}'

# List all entries
curl http://127.0.0.1:5000/entries

# Get specific entry
curl http://127.0.0.1:5000/entries/1

# Add a tag
curl -X POST http://127.0.0.1:5000/entries/1/tags   -H "Content-Type: application/json" -d '{"tag":"reflection"}'

# View event history
curl http://127.0.0.1:5000/entries/1/history
```

---

## 🔒 Security Features — How to Verify

| Feature | How to Test |
|----------|-------------|
| **Encryption at rest** | Run `strings journal.db | grep "content"` → should find nothing. |
| **Wrong key test** | Change `APP_DEK_HEX` to zeros → decrypt fails. |
| **Blinded tags** | Inspect `entry_tags_index` → only 64-hex HMAC values. |
| **Hash chaining** | View `entry_events` → each event’s `prev_hash` matches previous `this_hash`. |
| **SQLite hardening** | `sqlite3 journal.db "PRAGMA journal_mode;"` → returns `wal`. |

---

## ⚖️ Tradeoffs Summary

**Pros**
- Encrypted-by-default journaling  
- Tamper-evident, append-only edit history  
- Privacy-preserving tag filters  
- Natural audit trail & version history  

**Cons**
- No full-text search (content is ciphertext)  
- Key management is required  
- Replay and snapshotting add code complexity  
- Harder debugging (data not human-readable)  

**Tradeoff**
> This backend prioritizes **security and data integrity** over simplicity and queryability — ideal for private or research-focused journaling, less suited for public or social journaling apps.

---

## 📁 Structure

```
app.py               # main Flask app with encryption, events, and REST API
journal.db           # SQLite database (created after init-db)
.env / .zshrc        # export your APP_DEK_HEX and TAG_INDEX_KEY_HEX
```

---

## 🧩 License & Notes

This is a research prototype for exploring **secure journaling and data provenance**.  
It is not production-hardened; don’t use it for real private data without a dedicated key vault and client-side encryption