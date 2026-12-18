
import unittest

from src.crypto.aes_cipher import (
    generate_key,
    encrypt_message,
    decrypt_message
)

from src.crypto.rsa_crypto import (
    generate_keys,
    wrap_key,
    unwrap_key,
    sign_message,
    verify_signature
)

from src.crypto.hashing import calculate_hash


class TestIntegration(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.alice_private, cls.alice_public = generate_keys()
        cls.bob_private, cls.bob_public = generate_keys()
        cls.wrong_private, cls.wrong_public = generate_keys()

    def send_message(self, message):

        # Alice generates an AES key
        aes_key = generate_key(32)

        # Encrypt message using AES
        encrypted_message = encrypt_message(message, aes_key)

        # Encrypt AES key using Bob's RSA public key
        encrypted_aes_key = wrap_key(aes_key, self.bob_public)

        # Sign original message using Alice's private key
        signature = sign_message(message, self.alice_private)

        return encrypted_message, encrypted_aes_key, signature

    def receive_message(self, encrypted_message, encrypted_aes_key):

        # Bob recovers the AES key
        aes_key = unwrap_key(encrypted_aes_key, self.bob_private)

        # Bob decrypts the message
        decrypted = decrypt_message(encrypted_message, aes_key)

        return decrypted.decode("utf-8")

    def test_normal_communication(self):
        message = "Hello Bob!"

        encrypted, wrapped_key, signature = self.send_message(message)

        received = self.receive_message(encrypted, wrapped_key)

        self.assertEqual(received, message)

        self.assertTrue(
            verify_signature(received, signature, self.alice_public)
        )

        self.assertEqual(
            calculate_hash(received),
            calculate_hash(message)
        )

    def test_empty_message(self):
        message = ""

        encrypted, wrapped_key, signature = self.send_message(message)
        received = self.receive_message(encrypted, wrapped_key)

        self.assertEqual(received, message)
        self.assertTrue(
            verify_signature(received, signature, self.alice_public)
        )

    def test_arabic_message(self):
        message = "مرحبا يا بوب! 🔐"

        encrypted, wrapped_key, signature = self.send_message(message)
        received = self.receive_message(encrypted, wrapped_key)

        self.assertEqual(received, message)
        self.assertTrue(
            verify_signature(received, signature, self.alice_public)
        )

    def test_large_message(self):
        message = "A" * 1_000_000

        encrypted, wrapped_key, signature = self.send_message(message)
        received = self.receive_message(encrypted, wrapped_key)

        self.assertEqual(received, message)
        self.assertTrue(
            verify_signature(received, signature, self.alice_public)
        )

    def test_wrong_recipient_private_key(self):
        message = "Secret message"

        encrypted, wrapped_key, signature = self.send_message(message)

        with self.assertRaises(ValueError):
            unwrap_key(wrapped_key, self.wrong_private)

    def test_tampered_ciphertext(self):
        encrypted, wrapped_key, signature = self.send_message(
            "Secret message"
        )

        encrypted["ciphertext"] = (
            bytes([encrypted["ciphertext"][0] ^ 1])
            + encrypted["ciphertext"][1:]
        )

        aes_key = unwrap_key(wrapped_key, self.bob_private)

        with self.assertRaises(ValueError):
            decrypt_message(encrypted, aes_key)

    def test_tampered_signature(self):
        message = "Secret message"

        encrypted, wrapped_key, signature = self.send_message(message)
        received = self.receive_message(encrypted, wrapped_key)

        modified_signature = (
            bytes([signature[0] ^ 1]) + signature[1:]
        )

        self.assertFalse(
            verify_signature(
                received,
                modified_signature,
                self.alice_public
            )
        )

    def test_modified_message(self):
        message = "Original message"

        encrypted, wrapped_key, signature = self.send_message(message)
        received = self.receive_message(encrypted, wrapped_key)

        self.assertFalse(
            verify_signature(
                received + " modified",
                signature,
                self.alice_public
            )
        )


if __name__ == "__main__":
    unittest.main()
