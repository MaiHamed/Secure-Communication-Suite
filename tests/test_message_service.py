
import base64
import json
import unittest

from src.crypto.rsa_crypto import (
    generate_keys,
    wrap_key,
    unwrap_key,
    sign_message
)

from src.crypto.aes_cipher import (
    encrypt_message,
    decrypt_message
)

from src.services.message_service import (
    create_message_package,
    open_message_package,
    MessageSecurityError,
    _canonical_json,
)


class TestMessageService(unittest.TestCase):

    def setUp(self):

        self.alice_private, self.alice_public = generate_keys()
        self.bob_private, self.bob_public = generate_keys()

    def create_package(self, message="Hello Bob!"):

        return create_message_package(
            message,
            "alice",
            "bob",
            self.alice_private,
            self.bob_public
        )

    def test_successful_message_exchange(self):

        package = self.create_package()

        result = open_message_package(
            package,
            self.bob_private,
            self.alice_public,
            expected_sender="alice",
            expected_recipient="bob"
        )

        self.assertEqual(result["message"], "Hello Bob!")
        self.assertEqual(result["sender"], "alice")
        self.assertEqual(result["recipient"], "bob")
        self.assertTrue(result["verified"])

    def test_unicode_message(self):

        message = "مرحبا يا Bob! 🔒"

        package = self.create_package(message)

        result = open_message_package(
            package,
            self.bob_private,
            self.alice_public
        )

        self.assertEqual(result["message"], message)

    def test_ciphertext_tampering_rejected(self):

        package = self.create_package()

        ciphertext = bytearray(
            base64.b64decode(package["ciphertext"])
        )

        ciphertext[0] ^= 1

        package["ciphertext"] = base64.b64encode(
            ciphertext
        ).decode("ascii")

        with self.assertRaises(MessageSecurityError):
            open_message_package(
                package,
                self.bob_private,
                self.alice_public
            )

    def test_signature_tampering_rejected(self):

        package = self.create_package()

        signature = bytearray(
            base64.b64decode(package["signature"])
        )

        signature[0] ^= 1

        package["signature"] = base64.b64encode(
            signature
        ).decode("ascii")

        with self.assertRaises(MessageSecurityError):
            open_message_package(
                package,
                self.bob_private,
                self.alice_public
            )

    def test_wrong_sender_public_key_rejected(self):

        package = self.create_package()

        wrong_private, wrong_public = generate_keys()

        with self.assertRaises(MessageSecurityError):
            open_message_package(
                package,
                self.bob_private,
                wrong_public
            )

    def test_wrong_recipient_private_key_rejected(self):

        package = self.create_package()

        wrong_private, wrong_public = generate_keys()

        with self.assertRaises(MessageSecurityError):
            open_message_package(
                package,
                wrong_private,
                self.alice_public
            )

    def test_unexpected_recipient_rejected(self):

        package = self.create_package()

        with self.assertRaises(MessageSecurityError):
            open_message_package(
                package,
                self.bob_private,
                self.alice_public,
                expected_recipient="charlie"
            )

    def test_invalid_package_rejected(self):

        package = self.create_package()

        del package["nonce"]

        with self.assertRaises(MessageSecurityError):
            open_message_package(
                package,
                self.bob_private,
                self.alice_public
            )

    def test_modified_sha256_digest_rejected(self):

        package = self.create_package()

        # Recover the known test AES key.
        # We do this to construct a correctly signed but invalid payload.
        encrypted_key = base64.b64decode(
            package["encrypted_key"]
        )

        aes_key = unwrap_key(
            encrypted_key,
            self.bob_private
        )

        encrypted_data = {
            "nonce": base64.b64decode(package["nonce"]),
            "ciphertext": base64.b64decode(package["ciphertext"]),
            "tag": base64.b64decode(package["tag"])
        }

        plaintext = decrypt_message(
            encrypted_data,
            aes_key
        )

        payload = json.loads(plaintext.decode("utf-8"))

        # Deliberately replace the original message digest.
        payload["sha256"] = "0" * 64

        modified_plaintext = json.dumps(
            payload,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False
        ).encode("utf-8")

        # Re-encrypt using the correct AES key.
        # The AES authentication tag will therefore be valid.
        modified_encrypted = encrypt_message(
            modified_plaintext,
            aes_key
        )

        package["nonce"] = base64.b64encode(
            modified_encrypted["nonce"]
        ).decode("ascii")

        package["ciphertext"] = base64.b64encode(
            modified_encrypted["ciphertext"]
        ).decode("ascii")

        package["tag"] = base64.b64encode(
            modified_encrypted["tag"]
        ).decode("ascii")

        # Alice signs this modified package.
        unsigned_package = {
            key: value
            for key, value in package.items()
            if key != "signature"
        }

        signature = sign_message(
            _canonical_json(unsigned_package),
            self.alice_private
        )

        package["signature"] = base64.b64encode(
            signature
        ).decode("ascii")

        # Signature and AES tag are valid, but the digest is incorrect.
        with self.assertRaisesRegex(
            MessageSecurityError,
            "SHA-256"
        ):
            open_message_package(
                package,
                self.bob_private,
                self.alice_public
            )
import base64
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from src.crypto.rsa_crypto import export_public_key, generate_keys
from src.services.message_service import create_envelope, decrypt_envelope


class TestEncryptedMessages(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.alice_private, cls.alice_public = generate_keys()
        cls.bob_private, cls.bob_public = generate_keys()

    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.data_dir = Path(self.temp_dir.name)
        identity_dir = self.data_dir / "identities"
        identity_dir.mkdir()
        (identity_dir / "alice.public.pem").write_bytes(export_public_key(self.alice_public))
        (identity_dir / "bob.public.pem").write_bytes(export_public_key(self.bob_public))
        self.data_patch = patch("src.services.message_service.DATA_DIR", self.data_dir)
        self.data_patch.start()

    def tearDown(self):
        self.data_patch.stop()
        self.temp_dir.cleanup()

    def test_recipient_decrypts_and_verifies_message(self):
        envelope = create_envelope("alice", self.alice_private, "bob", "hello Bob", self.bob_public)
        message = decrypt_envelope("bob", self.bob_private, envelope, self.alice_public)

        self.assertEqual(message["body"], "hello Bob")
        self.assertTrue(message["verified"])

    def test_changed_signature_is_detected(self):
        envelope = create_envelope("alice", self.alice_private, "bob", "hello Bob", self.bob_public)
        signature = bytearray(base64.b64decode(envelope["signature"]))
        signature[-1] ^= 1
        envelope["signature"] = base64.b64encode(signature).decode("ascii")

        message = decrypt_envelope("bob", self.bob_private, envelope, self.alice_public)

        self.assertEqual(message["body"], "hello Bob")
        self.assertFalse(message["verified"])

    def test_changed_ciphertext_is_rejected(self):
        envelope = create_envelope("alice", self.alice_private, "bob", "hello Bob", self.bob_public)
        ciphertext = bytearray(base64.b64decode(envelope["ciphertext"]))
        ciphertext[0] ^= 1
        envelope["ciphertext"] = base64.b64encode(ciphertext).decode("ascii")

        with self.assertRaisesRegex(ValueError, "Decryption failed"):
            decrypt_envelope("bob", self.bob_private, envelope, self.alice_public)


if __name__ == "__main__":
    unittest.main()
