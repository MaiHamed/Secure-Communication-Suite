
import tempfile
import unittest

from src.services.secure_transport import create_app


class TestAuthenticationAPI(unittest.TestCase):

    def setUp(self):

        self.temp_dir = tempfile.TemporaryDirectory()

        self.app = create_app({
            "TESTING": True,
            "DATA_DIR": self.temp_dir.name,
            "SESSION_TTL_SECONDS": 3600
        })

        self.client = self.app.test_client()

    def tearDown(self):
        self.temp_dir.cleanup()

    def test_register_user(self):

        response = self.client.post(
            "/api/register",
            json={
                "username": "alice",
                "password": "pass123"
            }
        )

        self.assertEqual(response.status_code, 201)

    def test_duplicate_registration(self):

        payload = {
            "username": "alice",
            "password": "pass123"
        }

        self.client.post("/api/register", json=payload)

        response = self.client.post(
            "/api/register",
            json=payload
        )

        self.assertEqual(response.status_code, 409)

    def test_login_and_access_session(self):

        self.client.post(
            "/api/register",
            json={
                "username": "alice",
                "password": "pass123"
            }
        )

        response = self.client.post(
            "/api/login",
            json={
                "username": "alice",
                "password": "pass123"
            }
        )

        self.assertEqual(response.status_code, 200)

        token = response.get_json()["token"]

        me_response = self.client.get(
            "/api/me",
            headers={
                "Authorization": f"Bearer {token}"
            }
        )

        self.assertEqual(me_response.status_code, 200)

        self.assertEqual(
            me_response.get_json()["username"],
            "alice"
        )

    def test_wrong_password(self):

        self.client.post(
            "/api/register",
            json={
                "username": "alice",
                "password": "pass123"
            }
        )

        response = self.client.post(
            "/api/login",
            json={
                "username": "alice",
                "password": "wrong"
            }
        )

        self.assertEqual(response.status_code, 401)

    def test_logout_invalidates_session(self):

        self.client.post(
            "/api/register",
            json={
                "username": "alice",
                "password": "pass123"
            }
        )

        login_response = self.client.post(
            "/api/login",
            json={
                "username": "alice",
                "password": "pass123"
            }
        )

        token = login_response.get_json()["token"]

        headers = {
            "Authorization": f"Bearer {token}"
        }

        logout_response = self.client.post(
            "/api/logout",
            headers=headers
        )

        self.assertEqual(logout_response.status_code, 200)

        me_response = self.client.get(
            "/api/me",
            headers=headers
        )

        self.assertEqual(me_response.status_code, 401)


if __name__ == "__main__":
    unittest.main()
