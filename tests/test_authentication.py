import unittest
import tempfile
import os
import json

from src.security.authentication import register, login


class TestAuthentication(unittest.TestCase):

    def setUp(self):
        # every test gets its own empty users file
        self.temp_dir = tempfile.TemporaryDirectory()
        self.users_file = os.path.join(self.temp_dir.name, "users.json")

    def tearDown(self):
        self.temp_dir.cleanup()

    def test_register_and_login(self):
        self.assertTrue(register("alice", "pass123", self.users_file))
        self.assertTrue(login("alice", "pass123", self.users_file))

    def test_wrong_password(self):
        register("alice", "pass123", self.users_file)

        self.assertFalse(login("alice", "wrong", self.users_file))

    def test_unknown_user(self):
        self.assertFalse(login("bob", "pass123", self.users_file))

    def test_duplicate_username(self):
        register("alice", "pass123", self.users_file)

        self.assertFalse(register("alice", "other", self.users_file))
        self.assertTrue(login("alice", "pass123", self.users_file))

    def test_password_not_saved_in_plain(self):
        register("alice", "pass123", self.users_file)

        with open(self.users_file) as f:
            self.assertNotIn("pass123", f.read())

    def test_same_password_different_hash(self):
        register("alice", "pass123", self.users_file)
        register("bob", "pass123", self.users_file)

        with open(self.users_file) as f:
            users = json.load(f)

        # salt makes the two hashes different
        self.assertNotEqual(users["alice"]["hash"], users["bob"]["hash"])

    def test_unicode_password(self):
        register("mona", "كلمة سر 🔒", self.users_file)

        self.assertTrue(login("mona", "كلمة سر 🔒", self.users_file))
        self.assertFalse(login("mona", "كلمة سر", self.users_file))


if __name__ == "__main__":
    unittest.main()
