import hashlib
import secrets
import sqlite3
import time
import json
from pathlib import Path

from flask import Flask, jsonify, request
from contextlib import closing

from src.security.authentication import (
    register as register_user,
    login as verify_login,
)
from src.crypto.rsa_crypto import (
    import_public_key,
    export_public_key
)

MAX_MESSAGE_PACKAGE_BYTES = 128 * 1024

def initialize_database(database_path):
    """Create the server-side database tables."""

    with closing(sqlite3.connect(database_path)) as connection, connection:

        # Store authenticated user sessions
        connection.execute("""
            CREATE TABLE IF NOT EXISTS sessions (
                token_hash TEXT PRIMARY KEY,
                username TEXT NOT NULL,
                expires_at INTEGER NOT NULL
            )
        """)

        # Store users' public RSA keys
        connection.execute("""
            CREATE TABLE IF NOT EXISTS public_keys (
                username TEXT PRIMARY KEY,
                public_key_pem TEXT NOT NULL,
                fingerprint TEXT NOT NULL,
                created_at INTEGER NOT NULL
            )
        """)

        # Store encrypted messages
        connection.execute("""
            CREATE TABLE IF NOT EXISTS messages (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                sender TEXT NOT NULL,
                recipient TEXT NOT NULL,
                package_json TEXT NOT NULL,
                created_at INTEGER NOT NULL,
                acknowledged INTEGER NOT NULL DEFAULT 0
                    CHECK (acknowledged IN (0, 1))
            )
        """)

        # Speed up inbox queries
        connection.execute("""
            CREATE INDEX IF NOT EXISTS idx_messages_recipient_acknowledged
            ON messages (recipient, acknowledged, id)
        """)

def hash_token(token):
    """Hash a session token before storing it."""

    return hashlib.sha256(token.encode("utf-8")).hexdigest()

def create_app(test_config=None):

    app = Flask(__name__)

    app.config.from_mapping(
        TESTING=False,
        SESSION_TTL_SECONDS=3600,
        DATA_DIR=str(Path.cwd() / "instance"),
    )

    if test_config:
        app.config.update(test_config)

    # Prepare application data directory
    data_dir = Path(app.config["DATA_DIR"])
    data_dir.mkdir(parents=True, exist_ok=True)

    users_file = data_dir / "users.json"
    database_path = data_dir / "sessions.db"

    app.config["USERS_FILE"] = str(users_file)
    app.config["SESSION_DATABASE"] = str(database_path)

    initialize_database(database_path)

    # ---------------- HEALTH CHECK ----------------

    @app.get("/health")
    def health_check():

        return jsonify({
            "status": "ok",
            "service": "secure-communication-suite"
        }), 200

    # ---------------- REGISTRATION ----------------

    @app.post("/api/register")
    def register():

        data = request.get_json(silent=True)

        if not isinstance(data, dict):
            return jsonify({
                "error": "A JSON request body is required."
            }), 400

        username = data.get("username")
        password = data.get("password")

        if not isinstance(username, str) or not isinstance(password, str):
            return jsonify({
                "error": "Username and password must be strings."
            }), 400

        username = username.strip()

        if not username or not password:
            return jsonify({
                "error": "Username and password are required."
            }), 400

        created = register_user(
            username,
            password,
            users_file=app.config["USERS_FILE"]
        )

        if not created:
            return jsonify({
                "error": "Username already exists."
            }), 409

        return jsonify({
            "message": "Account created successfully."
        }), 201

    # ---------------- LOGIN ----------------

    @app.post("/api/login")
    def login():

        data = request.get_json(silent=True)

        if not isinstance(data, dict):
            return jsonify({
                "error": "A JSON request body is required."
            }), 400

        username = data.get("username")
        password = data.get("password")

        if not isinstance(username, str) or not isinstance(password, str):
            return jsonify({
                "error": "Username and password must be strings."
            }), 400

        username = username.strip()

        if not username or not password:
            return jsonify({
                "error": "Username and password are required."
            }), 400

        authenticated = verify_login(
            username,
            password,
            users_file=app.config["USERS_FILE"]
        )

        if not authenticated:
            return jsonify({
                "error": "Invalid username or password."
            }), 401

        # Generate a random session token
        token = secrets.token_urlsafe(32)

        token_digest = hash_token(token)

        expires_at = (
            int(time.time()) + app.config["SESSION_TTL_SECONDS"]
        )

        with closing(sqlite3.connect(database_path)) as connection, connection:

            connection.execute("""
                INSERT INTO sessions (
                    token_hash,
                    username,
                    expires_at
                )
                VALUES (?, ?, ?)
            """, (token_digest, username, expires_at))

        return jsonify({
            "message": "Login successful.",
            "username": username,
            "token": token,
            "expires_in": app.config["SESSION_TTL_SECONDS"]
        }), 200
    @app.post("/api/messages")
    def send_message():
        username = get_authenticated_user()

        if not username:
            return jsonify({"error": "Authentication required"}), 401

        if (
            request.content_length is not None
            and request.content_length > MAX_MESSAGE_PACKAGE_BYTES
        ):
            return jsonify({"error": "Message package is too large"}), 413

        package = request.get_json(silent=True)

        if not isinstance(package, dict):
            return jsonify({"error": "Invalid message package"}), 400

        required_fields = {
            "version",
            "sender",
            "recipient",
            "encrypted_key",
            "nonce",
            "ciphertext",
            "tag",
            "signature",
        }

        if not required_fields.issubset(package):
            return jsonify({"error": "Message package is incomplete"}), 400

        if package["version"] != 1:
            return jsonify({"error": "Unsupported message version"}), 400

        sender = package["sender"]
        recipient = package["recipient"]

        if not isinstance(sender, str) or not isinstance(recipient, str):
            return jsonify({"error": "Invalid sender or recipient"}), 400

        if not sender.strip() or not recipient.strip():
            return jsonify({"error": "Sender and recipient are required"}), 400

        if sender != username:
            return jsonify({"error": "Sender does not match authenticated user"}), 403

        if sender == recipient:
            return jsonify({"error": "Cannot send a message to yourself"}), 400

        encrypted_fields = (
            "encrypted_key",
            "nonce",
            "ciphertext",
            "tag",
            "signature",
        )

        if any(
            not isinstance(package[field], str) or not package[field]
            for field in encrypted_fields
        ):
            return jsonify({"error": "Invalid encrypted package fields"}), 400

        package_json = json.dumps(
            package,
            separators=(",", ":"),
            ensure_ascii=False,
        )

        if len(package_json.encode("utf-8")) > MAX_MESSAGE_PACKAGE_BYTES:
            return jsonify({"error": "Message package is too large"}), 413

        # Both accounts must have registered public keys.
        with closing(sqlite3.connect(database_path)) as connection:
            key_rows = connection.execute(
                """
                SELECT username
                FROM public_keys
                WHERE username IN (?, ?)
                """,
                (sender, recipient),
            ).fetchall()

        registered_users = {row[0] for row in key_rows}

        if sender not in registered_users:
            return jsonify({"error": "Sender has no registered public key"}), 400

        if recipient not in registered_users:
            return jsonify({"error": "Recipient has no registered public key"}), 404

        created_at = int(time.time())

        with closing(sqlite3.connect(database_path)) as connection, connection:
            cursor = connection.execute(
                """
                INSERT INTO messages (
                    sender,
                    recipient,
                    package_json,
                    created_at
                )
                VALUES (?, ?, ?, ?)
                """,
                (sender, recipient, package_json, created_at),
            )

            message_id = cursor.lastrowid

        return jsonify({
            "message": "Encrypted message queued successfully",
            "message_id": message_id,
        }), 201
    @app.get("/api/messages/inbox")
    def get_inbox():
        username = get_authenticated_user()

        if not username:
            return jsonify({"error": "Authentication required"}), 401

        with closing(sqlite3.connect(database_path)) as connection:
            rows = connection.execute(
                """
                SELECT id, sender, created_at, package_json
                FROM messages
                WHERE recipient = ?
                AND acknowledged = 0
                ORDER BY id ASC
                LIMIT 100
                """,
                (username,),
            ).fetchall()

        messages = []

        for row in rows:
            messages.append({
                "message_id": row[0],
                "sender": row[1],
                "created_at": row[2],
                "package": json.loads(row[3]),
            })

        return jsonify({"messages": messages}), 200
    
    @app.post("/api/messages/<int:message_id>/ack")
    def acknowledge_message(message_id):
        username = get_authenticated_user()

        if not username:
            return jsonify({"error": "Authentication required"}), 401

        with closing(sqlite3.connect(database_path)) as connection, connection:
            message = connection.execute(
                """
                SELECT id
                FROM messages
                WHERE id = ?
                AND recipient = ?
                """,
                (message_id, username),
            ).fetchone()

            if message is None:
                return jsonify({"error": "Message not found"}), 404

            connection.execute(
                """
                UPDATE messages
                SET acknowledged = 1
                WHERE id = ?
                AND recipient = ?
                """,
                (message_id, username),
            )

        return jsonify({
            "message": "Message acknowledged successfully",
            "message_id": message_id,
        }), 200
    # ---------------- SESSION VALIDATION ----------------

    def get_authenticated_user():

        authorization = request.headers.get("Authorization", "")

        scheme, separator, token = authorization.partition(" ")

        if not separator or scheme.lower() != "bearer" or not token:
            return None

        token_digest = hash_token(token)

        with closing(sqlite3.connect(database_path)) as connection, connection:

            result = connection.execute("""
                SELECT username, expires_at
                FROM sessions
                WHERE token_hash = ?
            """, (token_digest,)).fetchone()

            if result is None:
                return None

            username, expires_at = result

            if expires_at <= int(time.time()):

                connection.execute("""
                    DELETE FROM sessions
                    WHERE token_hash = ?
                """, (token_digest,))

                return None

        return username

    # ---------------- PUBLIC KEY DIRECTORY ----------------

    @app.post("/api/keys/public")
    def publish_public_key():
        """Publish the authenticated user's RSA public key."""

        username = get_authenticated_user()

        if username is None:
            return jsonify({"error": "Authentication required."}), 401

        data = request.get_json(silent=True)

        if not isinstance(data, dict):
            return jsonify({"error": "Invalid JSON request."}), 400

        public_key_pem = data.get("public_key")

        if not isinstance(public_key_pem, str) or not public_key_pem:
            return jsonify({"error": "Public key is required."}), 400

        try:
            key_bytes = public_key_pem.encode("ascii")

            if len(key_bytes) > 16 * 1024:
                return jsonify({"error": "Public key is too large."}), 400

            public_key = import_public_key(key_bytes)

        except (ValueError, TypeError, UnicodeEncodeError, IndexError):
            return jsonify({"error": "Invalid RSA public key."}), 400

        # Never allow users to publish private keys.
        if public_key.has_private():
            return jsonify({
                "error": "Only public keys may be published."
            }), 400

        if public_key.size_in_bits() < 2048:
            return jsonify({
                "error": "RSA key must be at least 2048 bits."
            }), 400

        canonical_pem = export_public_key(public_key).decode("ascii")

        fingerprint = hashlib.sha256(
            public_key.export_key(format="DER")
        ).hexdigest()

        with closing(sqlite3.connect(database_path)) as connection, connection:

            existing = connection.execute("""
                SELECT username
                FROM public_keys
                WHERE username = ?
            """, (username,)).fetchone()

            if existing:
                return jsonify({
                    "error": "Public key already registered."
                }), 409

            connection.execute("""
                INSERT INTO public_keys (
                    username,
                    public_key_pem,
                    fingerprint,
                    created_at
                )
                VALUES (?, ?, ?, ?)
            """, (
                username,
                canonical_pem,
                fingerprint,
                int(time.time())
            ))

        return jsonify({
            "message": "Public key published successfully.",
            "username": username,
            "fingerprint": fingerprint
        }), 201

    @app.get("/api/keys/public")
    def list_public_keys():
        """List users who have published public keys."""

        requester = get_authenticated_user()

        if requester is None:
            return jsonify({"error": "Authentication required."}), 401

        with closing(sqlite3.connect(database_path)) as connection:
            rows = connection.execute("""
                SELECT username, fingerprint, created_at
                FROM public_keys
                ORDER BY username
            """).fetchall()

        keys = [
            {
                "username": row[0],
                "fingerprint": row[1],
                "created_at": row[2]
            }
            for row in rows
        ]

        return jsonify({"public_keys": keys}), 200

    @app.get("/api/keys/public/<username>")
    def get_public_key(username):
        """Retrieve another user's public key."""

        requester = get_authenticated_user()

        if requester is None:
            return jsonify({"error": "Authentication required."}), 401

        with closing(sqlite3.connect(database_path)) as connection:
            row = connection.execute("""
                SELECT username, public_key_pem, fingerprint, created_at
                FROM public_keys
                WHERE username = ?
            """, (username,)).fetchone()

        if row is None:
            return jsonify({"error": "Public key not found."}), 404

        return jsonify({
            "username": row[0],
            "public_key": row[1],
            "fingerprint": row[2],
            "created_at": row[3]
        }), 200

    @app.get("/api/me")
    def current_user():

        username = get_authenticated_user()

        if username is None:
            return jsonify({
                "error": "Authentication required."
            }), 401

        return jsonify({
            "username": username,
            "authenticated": True
        }), 200

    # ---------------- LOGOUT ----------------

    @app.post("/api/logout")
    def logout():

        authorization = request.headers.get("Authorization", "")

        scheme, separator, token = authorization.partition(" ")

        if not separator or scheme.lower() != "bearer" or not token:
            return jsonify({
                "error": "Authentication required."
            }), 401

        token_digest = hash_token(token)

        with closing(sqlite3.connect(database_path)) as connection, connection:

            connection.execute("""
                DELETE FROM sessions
                WHERE token_hash = ?
            """, (token_digest,))

        return jsonify({
            "message": "Logged out successfully."
        }), 200

    return app
import ssl


MINIMUM_TLS_VERSION = ssl.TLSVersion.TLSv1_2


def create_server_context(certificate_file, private_key_file):
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = MINIMUM_TLS_VERSION
    context.load_cert_chain(certfile=certificate_file, keyfile=private_key_file)
    return context


def create_client_context(certificate_authority_file):
    context = ssl.create_default_context(cafile=certificate_authority_file)
    context.minimum_version = MINIMUM_TLS_VERSION
    return context
