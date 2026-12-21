
import unittest

from src.services.secure_transport import create_app


class TestSecureTransport(unittest.TestCase):

    def setUp(self):
        self.app = create_app({
            "TESTING": True
        })

        self.client = self.app.test_client()

    def test_health_endpoint(self):

        response = self.client.get("/health")

        self.assertEqual(response.status_code, 200)

        self.assertEqual(
            response.get_json(),
            {
                "status": "ok",
                "service": "secure-communication-suite"
            }
        )


if __name__ == "__main__":
    unittest.main()
