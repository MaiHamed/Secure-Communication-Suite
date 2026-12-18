
import unittest

from src.crypto.rsa_crypto import (
    generate_keys,
    export_public_key,
    export_private_key,
    import_public_key,
    import_private_key,
    wrap_key,
    unwrap_key,
    sign_message,
    verify_signature
)


class TestRSA(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.private_key, cls.public_key = generate_keys()
        cls.other_private, cls.other_public = generate_keys()

    def test_key_generation(self):
        self.assertIsNotNone(self.private_key)
        self.assertIsNotNone(self.public_key)

    def test_invalid_key_size(self):
        with self.assertRaises(ValueError):
            generate_keys(1024)

    def test_public_key_export_import(self):
        exported = export_public_key(self.public_key)
        imported = import_public_key(exported)

        self.assertEqual(imported.n, self.public_key.n)

    def test_private_key_export_import(self):
        exported = export_private_key(self.private_key)
        imported = import_private_key(exported)

        self.assertEqual(imported.n, self.private_key.n)

    def test_protected_private_key(self):
        password = "SecurePassword123!"

        exported = export_private_key(
            self.private_key, password
        )

        imported = import_private_key(exported, password)

        self.assertEqual(imported.n, self.private_key.n)

    def test_wrong_private_key_password(self):
        password = "CorrectPassword123!"

        exported = export_private_key(
            self.private_key, password
        )

        with self.assertRaises(ValueError):
            import_private_key(exported, "WrongPassword")

    def test_wrap_and_unwrap_aes_key(self):
        aes_key = bytes(range(32))

        encrypted = wrap_key(aes_key, self.public_key)
        decrypted = unwrap_key(encrypted, self.private_key)

        self.assertEqual(decrypted, aes_key)

    def test_wrong_private_key(self):
        aes_key = bytes(range(32))
        encrypted = wrap_key(aes_key, self.public_key)

        with self.assertRaises(ValueError):
            unwrap_key(encrypted, self.other_private)

    def test_invalid_aes_key_size(self):
        with self.assertRaises(ValueError):
            wrap_key(b"short", self.public_key)

    def test_invalid_aes_key_type(self):
        with self.assertRaises(TypeError):
            wrap_key("not bytes", self.public_key)

    def test_signature_verification(self):
        message = "Hello Bob!"
        signature = sign_message(message, self.private_key)

        self.assertTrue(
            verify_signature(message, signature, self.public_key)
        )

    def test_modified_message(self):
        signature = sign_message("Original", self.private_key)

        self.assertFalse(
            verify_signature(
                "Modified", signature, self.public_key
            )
        )

    def test_wrong_public_key(self):
        message = "Hello Bob!"
        signature = sign_message(message, self.private_key)

        self.assertFalse(
            verify_signature(message, signature, self.other_public)
        )

    def test_modified_signature(self):
        message = "Hello Bob!"
        signature = sign_message(message, self.private_key)

        modified = bytes([signature[0] ^ 1]) + signature[1:]

        self.assertFalse(
            verify_signature(message, modified, self.public_key)
        )

    def test_empty_message_signature(self):
        signature = sign_message("", self.private_key)

        self.assertTrue(
            verify_signature("", signature, self.public_key)
        )

    def test_unicode_message_signature(self):
        message = "مرحبا! رسالة آمنة 🔐"
        signature = sign_message(message, self.private_key)

        self.assertTrue(
            verify_signature(message, signature, self.public_key)
        )

    def test_invalid_message_type(self):
        with self.assertRaises(TypeError):
            sign_message(12345, self.private_key)

    def test_invalid_signature_type(self):
        self.assertFalse(
            verify_signature("Hello", "not bytes", self.public_key)
        )


if __name__ == "__main__":
    unittest.main()
