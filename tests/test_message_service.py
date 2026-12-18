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
