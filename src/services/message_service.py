
import base64
import binascii
import json

from src.crypto.aes_cipher import (
    generate_key,
    encrypt_message,
    decrypt_message,
)

from src.crypto.rsa_crypto import (
    wrap_key,
    unwrap_key,
    sign_message,
    verify_signature,
)

from src.crypto.hashing import calculate_hash, verify_integrity


MAX_MESSAGE_BYTES = 64 * 1024
MESSAGE_VERSION = 1


class MessageSecurityError(ValueError):
    """Raised when a message fails security verification."""


def _canonical_json(data):
    """Serialize JSON consistently for digital signatures."""

    return json.dumps(
        data,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False
    ).encode("utf-8")


def _encode(data):
    return base64.b64encode(data).decode("ascii")


def _decode(value, field_name):
    """Decode a validated Base64 field."""

    if not isinstance(value, str):
        raise MessageSecurityError(
            f"Invalid {field_name} format."
        )

    try:
        return base64.b64decode(value, validate=True)

    except (ValueError, binascii.Error) as error:
        raise MessageSecurityError(
            f"Invalid {field_name} encoding."
        ) from error


def create_message_package(
    message,
    sender_username,
    recipient_username,
    sender_private_key,
    recipient_public_key
):
    """
    Encrypt and sign a message for a recipient.

    Returns a JSON-serializable package suitable for transmission.
    """

    if not isinstance(message, str) or not message:
        raise ValueError("Message cannot be empty.")

    if len(message.encode("utf-8")) > MAX_MESSAGE_BYTES:
        raise ValueError("Message exceeds the maximum allowed size.")

    if not sender_username or not recipient_username:
        raise ValueError("Sender and recipient are required.")

    if sender_username == recipient_username:
        raise ValueError("Cannot send a message to yourself.")

    if not sender_private_key.has_private():
        raise ValueError("A sender private key is required.")

    if recipient_public_key.has_private():
        raise ValueError("A recipient public key is required.")

    # 1. Calculate the SHA-256 digest.
    message_digest = calculate_hash(message)

    # 2. Include the message and digest in the encrypted payload.
    payload = {
        "message": message,
        "sha256": message_digest
    }

    plaintext = _canonical_json(payload)

    # 3. Generate a new AES session key for this message.
    aes_key = generate_key(32)

    # 4. Encrypt the payload using AES-EAX.
    encrypted_data = encrypt_message(
        plaintext,
        aes_key
    )

    # 5. Encrypt the AES key using the recipient's RSA public key.
    encrypted_key = wrap_key(
        aes_key,
        recipient_public_key
    )

    # 6. Build the transmission package.
    package = {
        "version": MESSAGE_VERSION,
        "sender": sender_username,
        "recipient": recipient_username,
        "encrypted_key": _encode(encrypted_key),
        "nonce": _encode(encrypted_data["nonce"]),
        "ciphertext": _encode(encrypted_data["ciphertext"]),
        "tag": _encode(encrypted_data["tag"])
    }

    # 7. Sign the entire encrypted package.
    signature = sign_message(
        _canonical_json(package),
        sender_private_key
    )

    package["signature"] = _encode(signature)

    return package


def open_message_package(
    package,
    recipient_private_key,
    sender_public_key,
    expected_sender=None,
    expected_recipient=None
):
    """
    Verify and decrypt a received message package.

    The caller must verify the sender's pinned public-key fingerprint
    before passing sender_public_key to this function.
    """

    if not isinstance(package, dict):
        raise MessageSecurityError("Invalid message package.")

    try:

        # 1. Validate required fields.
        required_fields = {
            "version",
            "sender",
            "recipient",
            "encrypted_key",
            "nonce",
            "ciphertext",
            "tag",
            "signature"
        }

        if not required_fields.issubset(package):
            raise MessageSecurityError(
                "Message package is missing required fields."
            )

        if package["version"] != MESSAGE_VERSION:
            raise MessageSecurityError(
                "Unsupported message version."
            )

        sender = package["sender"]
        recipient = package["recipient"]

        if not isinstance(sender, str) or not isinstance(recipient, str):
            raise MessageSecurityError("Invalid sender or recipient.")

        if expected_sender is not None and sender != expected_sender:
            raise MessageSecurityError("Unexpected message sender.")

        if expected_recipient is not None and recipient != expected_recipient:
            raise MessageSecurityError("Unexpected message recipient.")

        if not recipient_private_key.has_private():
            raise MessageSecurityError(
                "Recipient private key is required."
            )

        # 2. Decode the signature.
        signature = _decode(
            package["signature"],
            "signature"
        )

        # Reconstruct the exact data Alice originally signed.
        unsigned_package = {
            key: value
            for key, value in package.items()
            if key != "signature"
        }

        # 3. Verify the sender's digital signature.
        signature_valid = verify_signature(
            _canonical_json(unsigned_package),
            signature,
            sender_public_key
        )

        if not signature_valid:
            raise MessageSecurityError(
                "Message signature verification failed."
            )

        # 4. Decode the encrypted fields.
        encrypted_key = _decode(
            package["encrypted_key"],
            "encrypted AES key"
        )

        encrypted_data = {
            "nonce": _decode(package["nonce"], "nonce"),
            "ciphertext": _decode(package["ciphertext"], "ciphertext"),
            "tag": _decode(package["tag"], "authentication tag")
        }

        # 5. Recover the AES session key.
        aes_key = unwrap_key(
            encrypted_key,
            recipient_private_key
        )

        # 6. Decrypt the message and verify the AES-EAX tag.
        plaintext = decrypt_message(
            encrypted_data,
            aes_key
        )

        # 7. Parse the decrypted payload.
        payload = json.loads(plaintext.decode("utf-8"))

        if not isinstance(payload, dict):
            raise MessageSecurityError("Invalid decrypted payload.")

        message = payload.get("message")
        original_digest = payload.get("sha256")

        if not isinstance(message, str):
            raise MessageSecurityError("Invalid message content.")

        if len(message.encode("utf-8")) > MAX_MESSAGE_BYTES:
            raise MessageSecurityError("Message exceeds the maximum size.")

        # 8. Verify the SHA-256 digest.
        if not verify_integrity(message, original_digest):
            raise MessageSecurityError(
                "Message SHA-256 verification failed."
            )

        return {
            "sender": sender,
            "recipient": recipient,
            "message": message,
            "verified": True
        }

    except MessageSecurityError:
        raise

    except (
        ValueError,
        TypeError,
        KeyError,
        UnicodeError,
        binascii.Error
    ) as error:

        raise MessageSecurityError(
            "Message could not be securely decrypted or verified."
        ) from error
