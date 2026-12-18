import base64
import json
import re
import secrets
from datetime import datetime, timezone
from pathlib import Path

from src.crypto.aes_cipher import decrypt_message, encrypt_message, generate_key
from src.crypto.rsa_crypto import (
    export_private_key,
    export_public_key,
    generate_keys,
    import_private_key,
    import_public_key,
    sign_message,
    unwrap_key,
    verify_signature,
    wrap_key,
)
from src.security.authentication import login, register


DATA_DIR = Path("app_data")
USERS_FILE = "users.json"
USERNAME_PATTERN = re.compile(r"^[A-Za-z0-9_.-]{3,32}$")


def _encode(value):
    return base64.b64encode(value).decode("ascii")


def _decode(value):
    return base64.b64decode(value, validate=True)


def _path_for(folder, username, suffix):
    if not USERNAME_PATTERN.fullmatch(username):
        raise ValueError("Usernames must be 3–32 letters, numbers, dots, dashes or underscores.")
    path = DATA_DIR / folder / f"{username}{suffix}"
    path.parent.mkdir(parents=True, exist_ok=True)
    return path


def create_account(username, password):
    username = username.strip()
    if not USERNAME_PATTERN.fullmatch(username):
        raise ValueError("Choose a username with 3–32 letters, numbers, dots, dashes or underscores.")
    if len(password) < 8:
        raise ValueError("Use a password with at least 8 characters.")
    if not register(username, password, USERS_FILE):
        raise ValueError("That username is already registered.")

    private_key, public_key = generate_keys()
    private_path = _path_for("identities", username, ".private.pem")
    public_path = _path_for("identities", username, ".public.pem")
    private_path.write_bytes(export_private_key(private_key, password))
    public_path.write_bytes(export_public_key(public_key))
    return username


def authenticate(username, password):
    username = username.strip()
    if not login(username, password, USERS_FILE):
        raise ValueError("Username or password is incorrect.")
    private_path = _path_for("identities", username, ".private.pem")
    if not private_path.is_file():
        raise ValueError("This account has no encryption identity. Create a new account.")
    try:
        private_key = import_private_key(private_path.read_bytes(), password)
    except (ValueError, IndexError) as error:
        raise ValueError("Could not unlock this account's private key.") from error
    return username, private_key


def list_users(current_user):
    if not Path(USERS_FILE).exists():
        return []
    with open(USERS_FILE, encoding="utf-8") as users_file:
        users = json.load(users_file)
    return sorted(
        username for username in users
        if username != current_user
        and USERNAME_PATTERN.fullmatch(username)
        and _path_for("identities", username, ".public.pem").is_file()
    )


def _mailbox(username, folder="inbox"):
    return _path_for("mailboxes", username, f".{folder}.json")


def _read_mailbox(username, folder="inbox"):
    path = _mailbox(username, folder)
    if not path.exists():
        return []
    with path.open(encoding="utf-8") as mailbox_file:
        return json.load(mailbox_file)


def _write_mailbox(username, messages, folder="inbox"):
    path = _mailbox(username, folder)
    temporary = path.with_suffix(".tmp")
    temporary.write_text(json.dumps(messages, indent=2), encoding="utf-8")
    temporary.replace(path)


def create_envelope(sender, private_key, recipient, plaintext, recipient_public_key=None):
    plaintext = plaintext.strip()
    if not plaintext:
        raise ValueError("Write a message before sending.")
    if recipient == sender:
        raise ValueError("Choose another user as the recipient.")
    sender_path = _path_for("identities", sender, ".public.pem")
    if recipient_public_key is None:
        recipient_path = _path_for("identities", recipient, ".public.pem")
        if not recipient_path.is_file():
            raise ValueError("Recipient's public key is missing.")
        recipient_public_key = import_public_key(recipient_path.read_bytes())
    if not sender_path.is_file():
        raise ValueError("Sender's public key is missing.")

    aes_key = generate_key()
    encrypted = encrypt_message(plaintext, aes_key)
    envelope = {
        "id": base64.urlsafe_b64encode(secrets.token_bytes(12)).decode("ascii"),
        "sender": sender,
        "recipient": recipient,
        "sent_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "wrapped_key": _encode(wrap_key(aes_key, recipient_public_key)),
        "nonce": _encode(encrypted["nonce"]),
        "ciphertext": _encode(encrypted["ciphertext"]),
        "tag": _encode(encrypted["tag"]),
        "signature": _encode(sign_message(plaintext, private_key)),
    }
    return envelope


def send_message(sender, private_key, recipient, plaintext):
    envelope = create_envelope(sender, private_key, recipient, plaintext)
    inbox = _read_mailbox(recipient)
    inbox.append(envelope)
    _write_mailbox(recipient, inbox)
    outbox = _read_mailbox(sender, "sent")
    outbox.append(envelope)
    _write_mailbox(sender, outbox, "sent")
    return envelope


def decrypt_envelope(username, private_key, envelope, sender_public_key=None):
    aes_key = unwrap_key(_decode(envelope["wrapped_key"]), private_key)
    plaintext = decrypt_message({
        "nonce": _decode(envelope["nonce"]),
        "ciphertext": _decode(envelope["ciphertext"]),
        "tag": _decode(envelope["tag"]),
    }, aes_key).decode("utf-8")
    if sender_public_key is None:
        sender_path = _path_for("identities", envelope["sender"], ".public.pem")
        if not sender_path.is_file():
            raise ValueError("Sender's public key is missing.")
        sender_public_key = import_public_key(sender_path.read_bytes())
    valid = verify_signature(
        plaintext,
        _decode(envelope["signature"]),
        sender_public_key,
    )
    return {**envelope, "body": plaintext, "verified": valid}


def get_inbox(username, private_key):
    messages = []
    for envelope in _read_mailbox(username):
        try:
            messages.append(decrypt_envelope(username, private_key, envelope))
        except (KeyError, ValueError, UnicodeDecodeError, OSError):
            messages.append({**envelope, "body": "Unable to decrypt or authenticate this message.", "verified": False})
    return messages


def get_sent(username):
    return _read_mailbox(username, "sent")
