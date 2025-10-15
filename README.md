# ===============================
# README.md (overview)
# ===============================
#
# Local‑first, end‑to‑end encrypted, CRDT‑synced journaling prototype.
# 
# • Client: Python CLI (Click) that stores encrypted CRDT patches locally in SQLite,
#   builds a local search index (plain SQLite), and syncs encrypted patches with a
#   dumb Flask relay server.
# • Crypto: PyNaCl SecretBox (XSalsa20‑Poly1305). Keys derived from a passphrase via Argon2id.
# • CRDT: Simple per‑field Last‑Writer‑Wins (Lamport clock + device_id) for structured fields;
#   add/remove for tag set; appendable attachments list with LWW metadata. Good enough for PoC.
# • Server: Stores opaque ciphertext chunks per user. Cannot read content.
#
# Files in this canvas:
#   ├── server.py          # Flask relay: /sync/upload, /sync/delta
#   ├── client.py          # CLI entrypoint: journal ...
#   ├── local_db.py        # Local SQLite store (patch log + search index + config)
#   ├── crypto_box.py      # Key derivation + encrypt/decrypt helpers
#   ├── crdt.py            # Tiny CRDT + patch encoding
#   ├── requirements.txt   # Python dependencies
#   └── .env.example       # Example env for both client & server
#
# Quickstart
# ----------
# 1) Create venv & install deps
#    python -m venv .venv && source .venv/bin/activate
#    pip install -r requirements.txt
#
# 2) Start the relay server (in one terminal)
#    export RELAY_DB=relay.db
#    python server.py
#    # server listens on http://127.0.0.1:5001
#
# 3) Initialize client (another terminal)
#    export JOURNAL_DB=journal_local.db
#    export JOURNAL_USER_ID=cindy          # any stable string for now
#    export JOURNAL_DEVICE_ID=macbook‑pro   # identify this device
#    export JOURNAL_RELAY=http://127.0.0.1:5001
#
#    python client.py init
#    python client.py set‑passphrase        # prompts; stores salt locally
#
# 4) Add & list
#    python client.py add --title "First" --content "Stream of consciousness" \
#      --media-type text --tag ideas --tag journaling --starred
#    python client.py list
#
# 5) Sync (push patches to relay; pull from others)
#    python client.py sync-push
#    python client.py sync-pull
#
# 6) Edit, tag, attach
#    python client.py edit <doc_id> --set-pinned
#    python client.py attach <doc_id> --url https://example.com/note.pdf --kind link
#
# Notes
# -----
# • All content is encrypted before leaving the client. The relay never sees plaintext.
# • Search index stores plaintext locally only.
# • This is a PoC. For production you’d add auth, key recovery, retries, vector search, etc.

