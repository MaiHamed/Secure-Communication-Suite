
import tempfile
import unittest

from src.crypto.rsa_crypto import (
    generate_keys,
    export_public_key,
    export_private_key
)

from src.services.secure_transport import create_app


class TestPublicKeyAPI(unittest.TestCase):

    def setUp(self):

        self.temp_dir = tempfile.TemporaryDirectory()

        self.app = create_app({
            "TESTING": True,
            "DATA_DIR": self.temp_dir.name
        })

        self.client = self.app.test_client()

        self.private_key, self.public_key = generate_keys()

        self.public_pem = export_public_key(
            self.public_key
        ).decode("ascii")

    def tearDown(self):
        self.temp_dir.cleanup()

    def login_user(self, username):

        self.client.post(
            "/api/register",
            json={
                "username": username,
                "password": "test_password"
            }
        )

        response = self.client.post(
            "/api/login",
            json={
                "username": username,
                "password": "test_password"
            }
        )

        self.assertEqual(response.status_code, 200)

        return response.get_json()["token"]

    def headers(self, token):
        return {"Authorization": f"Bearer {token}"}

    def test_publish_and_retrieve_public_key(self):

        token = self.login_user("alice")

        publish = self.client.post(
            "/api/keys/public",
            json={"public_key": self.public_pem},
            headers=self.headers(token)
        )

        self.assertEqual(publish.status_code, 201)

        fingerprint = publish.get_json()["fingerprint"]

        retrieve = self.client.get(
            "/api/keys/public/alice",
            headers=self.headers(token)
        )

        self.assertEqual(retrieve.status_code, 200)

        result = retrieve.get_json()

        self.assertEqual(result["username"], "alice")
        self.assertEqual(result["public_key"], self.public_pem)
        self.assertEqual(result["fingerprint"], fingerprint)

    def test_duplicate_public_key_rejected(self):

        token = self.login_user("alice")

        payload = {"public_key": self.public_pem}
        headers = self.headers(token)

        self.client.post(
            "/api/keys/public",
            json=payload,
            headers=headers
        )

        response = self.client.post(
            "/api/keys/public",
            json=payload,
            headers=headers
        )

        self.assertEqual(response.status_code, 409)

    def test_private_key_cannot_be_published(self):

        token = self.login_user("alice")

        private_pem = export_private_key(
            self.private_key
        ).decode("ascii")

        response = self.client.post(
            "/api/keys/public",
            json={"public_key": private_pem},
            headers=self.headers(token)
        )

        self.assertEqual(response.status_code, 400)

    def test_unauthenticated_publication_rejected(self):

        response = self.client.post(
            "/api/keys/public",
            json={"public_key": self.public_pem}
        )

        self.assertEqual(response.status_code, 401)

    def test_list_public_keys(self):

        token = self.login_user("alice")

        self.client.post(
            "/api/keys/public",
            json={"public_key": self.public_pem},
            headers=self.headers(token)
        )

        response = self.client.get(
            "/api/keys/public",
            headers=self.headers(token)
        )

        self.assertEqual(response.status_code, 200)

        usernames = [
            item["username"]
            for item in response.get_json()["public_keys"]
        ]

        self.assertIn("alice", usernames)


if __name__ == "__main__":
    unittest.main()
