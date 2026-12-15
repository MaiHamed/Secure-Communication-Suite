
import unittest

from src.crypto.aes_cipher import (
    generate_key,
    encrypt_message,
    decrypt_message
)


class TestAES(unittest.TestCase):

    def test_key_generation(self):
        key = generate_key(32)
        self.assertEqual(len(key), 32)

    def test_encryption_and_decryption(self):
        key = generate_key()
        message = "Hello Secure Communication!"

        encrypted = encrypt_message(message, key)
        decrypted = decrypt_message(encrypted, key)

        self.assertEqual(decrypted.decode("utf-8"), message)

    def test_wrong_key(self):
        key1 = generate_key()
        key2 = generate_key()

        encrypted = encrypt_message("Secret message", key1)

        with self.assertRaises(ValueError):
            decrypt_message(encrypted, key2)

    def test_tampered_ciphertext(self):
        key = generate_key()
        encrypted = encrypt_message("Secret message", key)

        encrypted["ciphertext"] = (
            bytes([encrypted["ciphertext"][0] ^ 1])
            + encrypted["ciphertext"][1:]
        )

        with self.assertRaises(ValueError):
            decrypt_message(encrypted, key)

    def test_invalid_key_size(self):
        with self.assertRaises(ValueError):
            generate_key(10)

    
    def test_empty_message(self):
        key = generate_key()
        encrypted = encrypt_message("", key)
        decrypted = decrypt_message(encrypted, key)

        self.assertEqual(decrypted, b"")

    def test_missing_encrypted_data_field(self):
        key = generate_key()
        invalid_data = {
            "nonce": b"some_nonce",
            "ciphertext": b"some_ciphertext"
            # Missing authentication tag
        }

        with self.assertRaises(ValueError):
            decrypt_message(invalid_data, key)

    def test_invalid_encrypted_data_type(self):
        key = generate_key()

        with self.assertRaises(ValueError):
            decrypt_message("not a dictionary", key)

    def test_invalid_nonce_type(self):
        key = generate_key()
        encrypted = encrypt_message("Secret message", key)

        encrypted["nonce"] = "invalid nonce"

        with self.assertRaises(ValueError):
            decrypt_message(encrypted, key)



if __name__ == "__main__":
    unittest.main()
