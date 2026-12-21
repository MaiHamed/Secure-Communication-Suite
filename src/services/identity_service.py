
import hashlib
import hmac
import json

from pathlib import Path

from src.crypto.rsa_crypto import (
    generate_keys,
    export_public_key,
    export_private_key,
    import_private_key,
)

from src.security.key_manager import save_key, load_key


# Default location for local cryptographic identities.
DEFAULT_KEY_DIR = Path("instance") / "client_keys"

# Default location for trusted public-key fingerprints.
DEFAULT_TRUST_DIR = Path("instance") / "trusted_keys"


def _username_id(username):
    """Create a safe filesystem identifier for a username."""

    if not isinstance(username, str) or not username.strip():
        raise ValueError("Invalid username.")

    return hashlib.sha256(
        username.strip().encode("utf-8")
    ).hexdigest()


def calculate_fingerprint(public_key):
    """Calculate the SHA-256 fingerprint of an RSA public key."""

    key_data = public_key.export_key(format="DER")

    return hashlib.sha256(key_data).hexdigest()


def load_or_create_identity(username, password, key_dir=None):
    """
    Load an existing RSA identity or generate a new one.

    The private key is encrypted locally using the user's password.
    """

    if not isinstance(password, str) or not password:
        raise ValueError("A password is required.")

    directory = Path(key_dir) if key_dir else DEFAULT_KEY_DIR

    directory.mkdir(parents=True, exist_ok=True)

    file_id = _username_id(username)

    private_key_path = directory / f"{file_id}.key"

    created = False

    if private_key_path.exists():

        # Recover the private key using the user's password.
        private_pem = load_key(
            str(private_key_path),
            password
        )

        private_key = import_private_key(private_pem)

        if not private_key.has_private():
            raise ValueError("Stored key is not a private key.")

    else:

        # Generate a new RSA key pair.
        private_key, public_key = generate_keys()

        # Export private key into memory.
        private_pem = export_private_key(private_key)

        # Store it encrypted using the existing key manager.
        save_key(
            private_pem,
            str(private_key_path),
            password
        )

        created = True

    # Reconstruct the public key from the private key.
    public_key = private_key.public_key()

    public_pem = export_public_key(
        public_key
    ).decode("ascii")

    fingerprint = calculate_fingerprint(public_key)

    return {
        "username": username,
        "private_key": private_key,
        "public_key": public_key,
        "public_key_pem": public_pem,
        "fingerprint": fingerprint,
        "created": created,
    }


def _load_trust_store(owner_username, data_dir=None):
    """Load fingerprints trusted by the local user."""

    directory = Path(data_dir) if data_dir else DEFAULT_TRUST_DIR

    directory.mkdir(parents=True, exist_ok=True)

    owner_id = _username_id(owner_username)

    trust_path = directory / f"{owner_id}.json"

    if not trust_path.exists():
        return {}, trust_path

    try:
        with open(trust_path, "r", encoding="utf-8") as file:
            trusted_keys = json.load(file)

    except (OSError, json.JSONDecodeError) as error:
        raise ValueError("Cannot read the local trust store.") from error

    if not isinstance(trusted_keys, dict):
        raise ValueError("Invalid local trust store format.")

    return trusted_keys, trust_path


def get_pinned_fingerprint(
    owner_username,
    contact_username,
    data_dir=None
):
    """Get a previously trusted fingerprint."""

    trusted_keys, _ = _load_trust_store(
        owner_username,
        data_dir
    )

    return trusted_keys.get(contact_username)


def pin_fingerprint(
    owner_username,
    contact_username,
    fingerprint,
    confirmation,
    data_dir=None
):
    """
    Trust a public-key fingerprint after out-of-band confirmation.

    The confirmation must exactly match the displayed fingerprint.
    """

    if not isinstance(fingerprint, str) or len(fingerprint) != 64:
        raise ValueError("Invalid SHA-256 fingerprint.")

    fingerprint = fingerprint.lower()

    if any(char not in "0123456789abcdef" for char in fingerprint):
        raise ValueError("Invalid SHA-256 fingerprint.")

    if not isinstance(confirmation, str) or not hmac.compare_digest(
        fingerprint,
        confirmation.strip().lower()
    ):
        raise ValueError("Fingerprint confirmation does not match.")

    trusted_keys, trust_path = _load_trust_store(
        owner_username,
        data_dir
    )

    existing = trusted_keys.get(contact_username)

    if existing is not None:

        if not hmac.compare_digest(existing, fingerprint):
            raise ValueError(
                "A different fingerprint is already trusted. "
                "Manual key rotation is required."
            )

        return False

    trusted_keys[contact_username] = fingerprint

    # Write atomically to avoid partially written trust files.
    temporary_path = trust_path.with_suffix(".tmp")

    with open(temporary_path, "w", encoding="utf-8") as file:
        json.dump(trusted_keys, file, indent=4)

    temporary_path.replace(trust_path)

    return True


def verify_pinned_fingerprint(
    owner_username,
    contact_username,
    fingerprint,
    data_dir=None
):
    """
    Compare a retrieved public-key fingerprint with the local pin.

    Returns False when the key has never been trusted.
    Raises ValueError when a previously trusted key changes.
    """

    pinned = get_pinned_fingerprint(
        owner_username,
        contact_username,
        data_dir
    )

    if pinned is None:
        return False

    if not hmac.compare_digest(
        pinned,
        fingerprint.lower()
    ):
        raise ValueError(
            f"The public key fingerprint for {contact_username} changed."
        )

    return True
