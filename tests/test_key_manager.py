import unittest
import tempfile
import os

from Crypto.Random import get_random_bytes

from src.crypto.aes_cipher import generate_key, encrypt_message, decrypt_message
from src.security.key_manager import (
    derive_key,
    save_key,
    load_key,
    generate_dh_keys,
    get_shared_key
)


class TestKeyManager(unittest.TestCase):

    # password based keys

    def test_derive_key_same_password(self):
        salt = get_random_bytes(16)

        self.assertEqual(derive_key("pass123", salt), derive_key("pass123", salt))
        self.assertEqual(len(derive_key("pass123", salt)), 32)

    def test_derive_key_different_salt(self):
        key1 = derive_key("pass123", get_random_bytes(16))
        key2 = derive_key("pass123", get_random_bytes(16))

        self.assertNotEqual(key1, key2)

    # key storage

    def test_save_and_load_key(self):
        key = generate_key()

        with tempfile.TemporaryDirectory() as temp_dir:
            path = os.path.join(temp_dir, "alice.key")

            save_key(key, path, "pass123")

            self.assertEqual(load_key(path, "pass123"), key)

    def test_load_key_wrong_password(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            path = os.path.join(temp_dir, "alice.key")

            save_key(generate_key(), path, "pass123")

            with self.assertRaises(ValueError):
                load_key(path, "wrong")

    def test_key_not_saved_in_plain(self):
        key = generate_key()

        with tempfile.TemporaryDirectory() as temp_dir:
            path = os.path.join(temp_dir, "alice.key")

            save_key(key, path, "pass123")

            with open(path, "rb") as f:
                self.assertNotIn(key, f.read())

    def test_tampered_key_file(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            path = os.path.join(temp_dir, "alice.key")

            save_key(generate_key(), path, "pass123")

            # change the last byte of the key file
            with open(path, "r+b") as f:
                f.seek(-1, 2)
                last_byte = f.read(1)
                f.seek(-1, 2)
                f.write(bytes([last_byte[0] ^ 1]))

            with self.assertRaises(ValueError):
                load_key(path, "pass123")

    # key distribution (diffie-hellman)

    def test_dh_same_shared_key(self):
        alice_private, alice_public = generate_dh_keys()
        bob_private, bob_public = generate_dh_keys()

        alice_key = get_shared_key(alice_private, bob_public)
        bob_key = get_shared_key(bob_private, alice_public)

        self.assertEqual(alice_key, bob_key)
        self.assertEqual(len(alice_key), 32)

    def test_dh_new_key_every_session(self):
        alice_private, alice_public = generate_dh_keys()
        bob_private, bob_public = generate_dh_keys()
        first = get_shared_key(alice_private, bob_public)

        alice_private, alice_public = generate_dh_keys()
        bob_private, bob_public = generate_dh_keys()
        second = get_shared_key(alice_private, bob_public)

        self.assertNotEqual(first, second)

    def test_dh_key_works_with_aes(self):
        alice_private, alice_public = generate_dh_keys()
        bob_private, bob_public = generate_dh_keys()

        encrypted = encrypt_message("Hi Bob", get_shared_key(alice_private, bob_public))
        decrypted = decrypt_message(encrypted, get_shared_key(bob_private, alice_public))

        self.assertEqual(decrypted, b"Hi Bob")


if __name__ == "__main__":
    unittest.main()
