
import unittest

from src.crypto.hashing import (
    calculate_hash,
    verify_integrity
)


class TestHashing(unittest.TestCase):

    def test_hash_generation(self):
        result = calculate_hash("Hello World")
        self.assertEqual(len(result), 64)

    def test_known_sha256_hash(self):
        # Known SHA-256 digest of "abc"
        expected = (
            "ba7816bf8f01cfea414140de5dae2223"
            "b00361a396177a9cb410ff61f20015ad"
        )

        self.assertEqual(calculate_hash("abc"), expected)

    def test_empty_message(self):
        result = calculate_hash("")
        self.assertEqual(len(result), 64)

    def test_bytes_input(self):
        self.assertEqual(
            calculate_hash(b"abc"),
            calculate_hash("abc")
        )

    def test_unicode_message(self):
        message = "مرحبا! 🔐"
        result = calculate_hash(message)

        self.assertEqual(len(result), 64)

    def test_large_message(self):
        message = "A" * 10_000_000
        result = calculate_hash(message)

        self.assertEqual(len(result), 64)

    def test_consistent_hashing(self):
        message = "Hello"

        self.assertEqual(
            calculate_hash(message),
            calculate_hash(message)
        )

    def test_different_messages(self):
        self.assertNotEqual(
            calculate_hash("Hello"),
            calculate_hash("Hello!")
        )

    def test_valid_integrity(self):
        message = "Original message"
        original_hash = calculate_hash(message)

        self.assertTrue(
            verify_integrity(message, original_hash)
        )

    def test_modified_message(self):
        original_hash = calculate_hash("Original message")

        self.assertFalse(
            verify_integrity("Modified message", original_hash)
        )

    def test_invalid_message_type(self):
        with self.assertRaises(TypeError):
            calculate_hash(12345)

    def test_invalid_hash_type(self):
        with self.assertRaises(TypeError):
            verify_integrity("Hello", 12345)


if __name__ == "__main__":
    unittest.main()
