import requests
from urllib.parse import quote

class APIError(Exception):
    """Raised when an API request fails."""

    def __init__(self, message, status_code=None):
        super().__init__(message)
        self.status_code = status_code


class APIClient:

    def __init__(
        self,
        base_url="http://127.0.0.1:5000",
        timeout=5
    ):
        self.base_url = base_url.rstrip("/")
        self.timeout = timeout

        self.session = requests.Session()
        self.token = None

    def _request(self, method, endpoint, authenticated=False, **kwargs):
        """Send an HTTP request and handle API errors."""

        url = f"{self.base_url}{endpoint}"

        headers = dict(kwargs.pop("headers", {}) or {})

        if authenticated:
            if not self.token:
                raise APIError("Please log in first.")

            headers["Authorization"] = f"Bearer {self.token}"

        try:
            response = self.session.request(
                method,
                url,
                headers=headers,
                timeout=self.timeout,
                **kwargs
            )

        except requests.RequestException as error:
            raise APIError(
                "Cannot connect to the server. "
                "Check whether the server is running."
            ) from error

        try:
            data = response.json()
        except ValueError:
            data = {}

        if not response.ok:
            message = (
                data.get("error", "Request failed.")
                if isinstance(data, dict)
                else "Request failed."
            )

            raise APIError(
                message,
                status_code=response.status_code
            )

        if not isinstance(data, dict):
            raise APIError("Unexpected server response.")

        return data

    def check_health(self):

        return self._request(
            "GET",
            "/health"
        )

    def register(self, username, password):

        return self._request(
            "POST",
            "/api/register",
            json={
                "username": username,
                "password": password
            }
        )

    def login(self, username, password):

        data = self._request(
            "POST",
            "/api/login",
            json={
                "username": username,
                "password": password
            }
        )

        token = data.get("token")

        if not isinstance(token, str) or not token:
            raise APIError("Server did not return a valid session token.")

        self.token = token

        return data

    def current_user(self):

        return self._request(
            "GET",
            "/api/me",
            authenticated=True
        )

    def logout(self):

        data = self._request(
            "POST",
            "/api/logout",
            authenticated=True
        )

        self.token = None

        return data

    def publish_public_key(self, public_key_pem):
        """Publish the current user's RSA public key."""

        if not isinstance(public_key_pem, str) or not public_key_pem:
            raise APIError("A valid public key is required.")

        return self._request(
            "POST",
            "/api/keys/public",
            authenticated=True,
            json={"public_key": public_key_pem}
        )

    def list_public_keys(self):
        """Retrieve the public-key directory."""

        return self._request(
            "GET",
            "/api/keys/public",
            authenticated=True
        )

    def get_public_key(self, username):
        """Retrieve a specific user's public key."""

        if not isinstance(username, str) or not username.strip():
            raise APIError("A valid username is required.")

        encoded_username = quote(username.strip(), safe="")

        return self._request(
            "GET",
            f"/api/keys/public/{encoded_username}",
            authenticated=True
        )
    def send_message(self, package):
        """Send an encrypted message package to another user."""

        if not isinstance(package, dict) or not package:
            raise APIError("A valid message package is required.")

        return self._request(
            "POST",
            "/api/messages",
            authenticated=True,
            json=package
        )

    def receive_messages(self):
        """Retrieve the current user's unacknowledged messages."""

        return self._request(
            "GET",
            "/api/messages/inbox",
            authenticated=True
        )

    def acknowledge_message(self, message_id):
        """Acknowledge a message received by the current user."""

        if (
            isinstance(message_id, bool)
            or not isinstance(message_id, int)
            or message_id <= 0
        ):
            raise APIError("A valid message ID is required.")

        return self._request(
            "POST",
            f"/api/messages/{message_id}/ack",
            authenticated=True
        )
    def close(self):

        self.session.close()
        self.token = None
