
import os
import tempfile
import unittest

from pathlib import Path

from src.services.identity_service import (
    load_or_create_identity,
    calculate_fingerprint,
    pin_fingerprint,
    verify_pinned_fingerprint,
    get_pinned_fingerprint,
)


class TestIdentityService(unittest.TestCase):

    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.key_dir = Path(self.temp_dir.name) / "keys"
        self.trust_dir = Path(self.temp_dir.name) / "trusted"

    def tearDown(self):
        self.temp_dir.cleanup()

    def test_generate_new_identity(self):

        identity = load_or_create_identity(
            "alice",
            "alice_password",
            self.key_dir
        )

        self.assertTrue(identity["created"])
        self.assertTrue(identity["private_key"].has_private())
        self.assertEqual(identity["public_key"].size_in_bits(), 2048)
        self.assertEqual(len(identity["fingerprint"]), 64)

    def test_identity_is_reused(self):

        first = load_or_create_identity(
            "alice",
            "alice_password",
            self.key_dir
        )

        second = load_or_create_identity(
            "alice",
            "alice_password",
            self.key_dir
        )

        self.assertTrue(first["created"])
        self.assertFalse(second["created"])

        self.assertEqual(
            first["fingerprint"],
            second["fingerprint"]
        )

    def test_private_key_is_encrypted_at_rest(self):

        identity = load_or_create_identity(
            "alice",
            "alice_password",
            self.key_dir
        )

        file_id = identity["username"]
        import hashlib

        file_id = hashlib.sha256(
            file_id.encode("utf-8")
        ).hexdigest()

        key_file = self.key_dir / f"{file_id}.key"

        with open(key_file, "rb") as file:
            stored_data = file.read()

        private_pem = identity["private_key"].export_key()

        self.assertNotIn(private_pem, stored_data)
        self.assertNotIn(b"PRIVATE KEY", stored_data)

    def test_wrong_password_rejected(self):

        load_or_create_identity(
            "alice",
            "correct_password",
            self.key_dir
        )

        with self.assertRaises(ValueError):
            load_or_create_identity(
                "alice",
                "wrong_password",
                self.key_dir
            )

    def test_different_users_have_different_keys(self):

        alice = load_or_create_identity(
            "alice",
            "alice_password",
            self.key_dir
        )

        bob = load_or_create_identity(
            "bob",
            "bob_password",
            self.key_dir
        )

        self.assertNotEqual(
            alice["fingerprint"],
            bob["fingerprint"]
        )

    def test_fingerprint_calculation(self):

        identity = load_or_create_identity(
            "alice",
            "alice_password",
            self.key_dir
        )

        self.assertEqual(
            identity["fingerprint"],
            calculate_fingerprint(identity["public_key"])
        )

    def test_pin_and_verify_fingerprint(self):

        alice = load_or_create_identity(
            "alice",
            "alice_password",
            self.key_dir
        )

        bob = load_or_create_identity(
            "bob",
            "bob_password",
            self.key_dir
        )

        result = pin_fingerprint(
            "alice",
            "bob",
            bob["fingerprint"],
            bob["fingerprint"],
            self.trust_dir
        )

        self.assertTrue(result)

        self.assertTrue(
            verify_pinned_fingerprint(
                "alice",
                "bob",
                bob["fingerprint"],
                self.trust_dir
            )
        )

    def test_fingerprint_requires_confirmation(self):

        alice = load_or_create_identity(
            "alice",
            "alice_password",
            self.key_dir
        )

        with self.assertRaises(ValueError):
            pin_fingerprint(
                "alice",
                "bob",
                alice["fingerprint"],
                "incorrect_confirmation",
                self.trust_dir
            )

    def test_changed_fingerprint_rejected(self):

        alice = load_or_create_identity(
            "alice",
            "alice_password",
            self.key_dir
        )

        bob = load_or_create_identity(
            "bob",
            "bob_password",
            self.key_dir
        )

        pin_fingerprint(
            "alice",
            "bob",
            bob["fingerprint"],
            bob["fingerprint"],
            self.trust_dir
        )

        with self.assertRaises(ValueError):
            verify_pinned_fingerprint(
                "alice",
                "bob",
                alice["fingerprint"],
                self.trust_dir
            )


if __name__ == "__main__":
    unittest.main()
