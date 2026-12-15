import unittest
import tempfile
import os

from src.crypto.aes_cipher import (
    generate_key,
    encrypt_message,
    decrypt_message,
    encrypt_file,
    decrypt_file
)


class TestAES(unittest.TestCase):

    # Existing text encryption tests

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

    # New file encryption tests

    def test_file_encryption_and_decryption(self):
        key = generate_key()

        with tempfile.TemporaryDirectory() as temp_dir:
            original = os.path.join(temp_dir, "original.txt")
            encrypted = os.path.join(temp_dir, "original.txt.enc")
            decrypted = os.path.join(temp_dir, "decrypted.txt")

            content = b"Secret file content for AES testing."

            with open(original, "wb") as f:
                f.write(content)

            encrypt_file(original, encrypted, key)
            decrypt_file(encrypted, decrypted, key)

            with open(decrypted, "rb") as f:
                result = f.read()

            self.assertEqual(result, content)

    def test_empty_file_encryption(self):
        key = generate_key()

        with tempfile.TemporaryDirectory() as temp_dir:
            original = os.path.join(temp_dir, "empty.txt")
            encrypted = os.path.join(temp_dir, "empty.txt.enc")
            decrypted = os.path.join(temp_dir, "decrypted.txt")

            with open(original, "wb") as f:
                f.write(b"")

            encrypt_file(original, encrypted, key)
            decrypt_file(encrypted, decrypted, key)

            with open(decrypted, "rb") as f:
                result = f.read()

            self.assertEqual(result, b"")

    def test_file_wrong_key(self):
        key1 = generate_key()
        key2 = generate_key()

        with tempfile.TemporaryDirectory() as temp_dir:
            original = os.path.join(temp_dir, "original.txt")
            encrypted = os.path.join(temp_dir, "original.txt.enc")
            decrypted = os.path.join(temp_dir, "decrypted.txt")

            with open(original, "wb") as f:
                f.write(b"Secret content")

            encrypt_file(original, encrypted, key1)

            with self.assertRaises(ValueError):
                decrypt_file(encrypted, decrypted, key2)

    def test_tampered_encrypted_file(self):
        key = generate_key()

        with tempfile.TemporaryDirectory() as temp_dir:
            original = os.path.join(temp_dir, "original.txt")
            encrypted = os.path.join(temp_dir, "original.txt.enc")
            decrypted = os.path.join(temp_dir, "decrypted.txt")

            with open(original, "wb") as f:
                f.write(b"Important secret information")

            encrypt_file(original, encrypted, key)

            # Change the last byte of the encrypted file
            with open(encrypted, "r+b") as f:
                f.seek(-1, 2)
                last_byte = f.read(1)
                f.seek(-1, 2)
                f.write(bytes([last_byte[0] ^ 1]))

            with self.assertRaises(ValueError):
                decrypt_file(encrypted, decrypted, key)

    def test_invalid_encrypted_file_format(self):
        key = generate_key()

        with tempfile.TemporaryDirectory() as temp_dir:
            invalid_file = os.path.join(temp_dir, "invalid.enc")
            decrypted = os.path.join(temp_dir, "decrypted.txt")

            with open(invalid_file, "wb") as f:
                f.write(b"This is not a valid encrypted file")

            with self.assertRaises(ValueError):
                decrypt_file(invalid_file, decrypted, key)

    def test_missing_input_file(self):
        key = generate_key()

        with tempfile.TemporaryDirectory() as temp_dir:
            missing_file = os.path.join(temp_dir, "missing.txt")
            encrypted = os.path.join(temp_dir, "missing.txt.enc")

            with self.assertRaises(FileNotFoundError):
                encrypt_file(missing_file, encrypted, key)

    # Error message and output-file behaviour

    def test_decrypt_message_failure_message(self):
        encrypted = encrypt_message("Secret", generate_key())

        with self.assertRaisesRegex(ValueError, "Decryption failed"):
            decrypt_message(encrypted, generate_key())

    def test_decrypt_file_failure_message_and_no_output(self):
        key1 = generate_key()
        key2 = generate_key()

        with tempfile.TemporaryDirectory() as temp_dir:
            original = os.path.join(temp_dir, "original.txt")
            encrypted = os.path.join(temp_dir, "original.txt.enc")
            decrypted = os.path.join(temp_dir, "decrypted.txt")

            with open(original, "wb") as f:
                f.write(b"Secret content")

            encrypt_file(original, encrypted, key1)

            with self.assertRaisesRegex(ValueError, "Decryption failed"):
                decrypt_file(encrypted, decrypted, key2)

            # Nothing should be written when verification fails.
            self.assertFalse(os.path.exists(decrypted))

    def test_wrong_file_header(self):
        key = generate_key()

        with tempfile.TemporaryDirectory() as temp_dir:
            bad_file = os.path.join(temp_dir, "bad.enc")
            output = os.path.join(temp_dir, "out.txt")

            with open(bad_file, "wb") as f:
                f.write(b"X" * 100)

            with self.assertRaisesRegex(ValueError, "Invalid encrypted file format"):
                decrypt_file(bad_file, output, key)

    def test_all_key_sizes(self):
        for size in (16, 24, 32):
            key = generate_key(size)
            encrypted = encrypt_message("hi", key)
            self.assertEqual(decrypt_message(encrypted, key), b"hi")

    def test_unicode_message(self):
        key = generate_key()
        message = "مرحبا، رسالة آمنة 🔒"

        encrypted = encrypt_message(message, key)
        self.assertEqual(decrypt_message(encrypted, key).decode("utf-8"), message)

    def test_unique_nonces(self):
        key = generate_key()
        first = encrypt_message("a", key)
        second = encrypt_message("a", key)

        self.assertNotEqual(first["nonce"], second["nonce"])

    def test_tampered_tag(self):
        key = generate_key()
        encrypted = encrypt_message("secret", key)
        encrypted["tag"] = bytes([encrypted["tag"][0] ^ 1]) + encrypted["tag"][1:]

        with self.assertRaises(ValueError):
            decrypt_message(encrypted, key)

    def test_invalid_key_type(self):
        with self.assertRaises(ValueError):
            encrypt_message("x", "not bytes")

    def test_invalid_plaintext_type(self):
        with self.assertRaises(TypeError):
            encrypt_message(123, generate_key())


if __name__ == "__main__":
    unittest.main()