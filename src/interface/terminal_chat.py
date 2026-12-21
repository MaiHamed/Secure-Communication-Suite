import argparse
import base64
import getpass
import json
import secrets
import socket
import socketserver
import ssl
import threading
from pathlib import Path

from src.crypto.rsa_crypto import (
    export_public_key,
    import_public_key,
    sign_message,
    verify_signature,
)
from src.services.message_service import (
    DATA_DIR,
    USERNAME_PATTERN,
    authenticate,
    create_account,
    create_envelope,
    decrypt_envelope,
)
from src.services.secure_transport import create_client_context, create_server_context


DEFAULT_HOST = "127.0.0.1"
DEFAULT_PORT = 8765
IDENTITIES_FILE = DATA_DIR / "relay_identities.json"


def _b64(value):
    return base64.b64encode(value).decode("ascii")


def _unb64(value):
    return base64.b64decode(value, validate=True)


class RelayState:
    """Server-side public identities and queued encrypted envelopes."""

    def __init__(self, identities_file=IDENTITIES_FILE):
        self.identities_file = Path(identities_file)
        self.lock = threading.RLock()
        self.online = set()
        self.mailboxes = {}
        self.identities = {}
        if self.identities_file.is_file():
            self.identities = json.loads(self.identities_file.read_text(encoding="utf-8"))

    def save_identities(self):
        self.identities_file.parent.mkdir(parents=True, exist_ok=True)
        temporary = self.identities_file.with_suffix(".tmp")
        temporary.write_text(json.dumps(self.identities, indent=2), encoding="utf-8")
        temporary.replace(self.identities_file)


class RelayHandler(socketserver.StreamRequestHandler):
    def handle(self):
        username = None
        challenge = None
        while True:
            line = self.rfile.readline()
            if not line:
                break
            try:
                request = json.loads(line)
                response, username, challenge = self.process(request, username, challenge)
            except (ValueError, KeyError, TypeError) as error:
                response = {"ok": False, "error": str(error)}
            self.wfile.write((json.dumps(response) + "\n").encode("utf-8"))
            self.wfile.flush()
        if username:
            with self.server.state.lock:
                self.server.state.online.discard(username)

    def process(self, request, username, challenge):
        op = request.get("op")
        state = self.server.state
        with state.lock:
            if op == "challenge":
                candidate = request.get("username", "")
                if not USERNAME_PATTERN.fullmatch(candidate):
                    return {"ok": False, "error": "Invalid username."}, username, None
                challenge = secrets.token_bytes(32)
                return {
                    "ok": True,
                    "challenge": _b64(challenge),
                    "registered": candidate in state.identities,
                }, username, challenge

            if op in {"register", "login"}:
                candidate = request.get("username", "")
                if challenge is None or not USERNAME_PATTERN.fullmatch(candidate):
                    return {"ok": False, "error": "Request a fresh login challenge first."}, username, None
                if op == "register":
                    if candidate in state.identities:
                        return {"ok": False, "error": "That identity is already registered on this relay."}, username, None
                    public_pem = _unb64(request["public_key"])
                    public_key = import_public_key(public_pem)
                    if not verify_signature(challenge, _unb64(request["proof"]), public_key):
                        return {"ok": False, "error": "Identity proof failed."}, username, None
                    state.identities[candidate] = _b64(public_pem)
                    state.save_identities()
                else:
                    if candidate not in state.identities:
                        return {"ok": False, "error": "No relay identity exists for this user."}, username, None
                    public_key = import_public_key(_unb64(state.identities[candidate]))
                    if not verify_signature(challenge, _unb64(request["proof"]), public_key):
                        return {"ok": False, "error": "Identity proof failed; this private key does not match the relay account."}, username, None
                state.online.add(candidate)
                state.mailboxes.setdefault(candidate, [])
                return {"ok": True, "users": sorted(state.identities)}, candidate, None

            if username is None:
                return {"ok": False, "error": "Authenticate to the relay first."}, username, challenge
            if op == "users":
                return {"ok": True, "users": sorted(state.identities)}, username, challenge
            if op == "key":
                recipient = request.get("username", "")
                public_key = state.identities.get(recipient)
                if public_key is None:
                    return {"ok": False, "error": "Recipient is not registered on this relay."}, username, challenge
                return {"ok": True, "public_key": public_key}, username, challenge
            if op == "poll":
                messages = state.mailboxes.setdefault(username, [])
                state.mailboxes[username] = []
                return {"ok": True, "messages": messages}, username, challenge
            if op == "send":
                envelope = request.get("envelope", {})
                if envelope.get("sender") != username:
                    return {"ok": False, "error": "Sender does not match this authenticated client."}, username, challenge
                recipient = envelope.get("recipient", "")
                if recipient not in state.identities:
                    return {"ok": False, "error": "Recipient is not registered on this relay."}, username, challenge
                state.mailboxes.setdefault(recipient, []).append(envelope)
                return {"ok": True, "online": recipient in state.online}, username, challenge
            if op == "quit":
                state.online.discard(username)
                return {"ok": True}, None, challenge
        return {"ok": False, "error": "Unknown client request."}, username, challenge


class SecureRelayServer(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True

    def __init__(self, address, certfile, keyfile, state=None):
        super().__init__(address, RelayHandler)
        self.state = state or RelayState()
        self.tls_context = create_server_context(certfile, keyfile)

    def get_request(self):
        connection, address = super().get_request()
        secure_connection = self.tls_context.wrap_socket(
            connection, server_side=True, do_handshake_on_connect=False
        )
        return secure_connection, address


def run_server(host, port, certfile, keyfile):
    with SecureRelayServer((host, port), certfile, keyfile) as server:
        print(f"TLS message relay listening on {host}:{port}")
        print("The relay holds encrypted messages in memory until recipients check their inboxes.")
        print("Press Ctrl+C to stop the relay.")
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            print("\nRelay stopped.")


class TerminalClient:
    def __init__(self, username, private_key, host, port, ca_file):
        self.username = username
        self.private_key = private_key
        context = create_client_context(ca_file)
        raw_connection = socket.create_connection((host, port), timeout=10)
        self.connection = context.wrap_socket(raw_connection, server_hostname=host)
        self.reader = self.connection.makefile("r", encoding="utf-8")
        self.writer = self.connection.makefile("w", encoding="utf-8")

        challenge = self.request({"op": "challenge", "username": username})
        proof_bytes = _unb64(challenge["challenge"])
        if challenge["registered"]:
            operation = "login"
            payload = {"op": operation, "username": username}
        else:
            operation = "register"
            payload = {
                "op": operation,
                "username": username,
                "public_key": _b64(export_public_key(private_key.public_key())),
            }
        payload["proof"] = _b64(sign_message(proof_bytes, private_key))
        response = self.request(payload)
        print(f"Connected to TLS relay as {username}.")
        self.show_users(response.get("users", []))

    def request(self, payload):
        self.writer.write(json.dumps(payload) + "\n")
        self.writer.flush()
        line = self.reader.readline()
        if not line:
            raise ConnectionError("Relay closed the connection.")
        response = json.loads(line)
        if not response.get("ok"):
            raise RuntimeError(response.get("error", "Relay request failed."))
        return response

    @staticmethod
    def show_users(users):
        print("Relay accounts:", ", ".join(users) if users else "none")

    def check_inbox(self):
        messages = self.request({"op": "poll"}).get("messages", [])
        if not messages:
            print("Inbox is empty.")
            return
        for envelope in messages:
            try:
                key_data = _unb64(self.request({"op": "key", "username": envelope["sender"]})["public_key"])
                message = decrypt_envelope(
                    self.username, self.private_key, envelope, import_public_key(key_data)
                )
                status = "signature verified" if message["verified"] else "signature INVALID"
                print(f"\nFrom {message['sender']} ({status})\n{message['body']}\n")
            except (KeyError, ValueError, OSError, RuntimeError) as error:
                print(f"Could not decrypt a message: {error}")

    def send(self, recipient, text):
        key_data = _unb64(self.request({"op": "key", "username": recipient})["public_key"])
        recipient_key = import_public_key(key_data)
        envelope = create_envelope(
            self.username, self.private_key, recipient, text, recipient_key
        )
        response = self.request({"op": "send", "envelope": envelope})
        state = "online" if response.get("online") else "offline; queued on the relay"
        print(f"Encrypted message sent to {recipient} ({state}).")

    def close(self):
        try:
            self.request({"op": "quit"})
        except (OSError, RuntimeError, ValueError):
            pass
        finally:
            self.reader.close()
            self.writer.close()
            self.connection.close()


def run_client(host, port, ca_file):
    print("Secure Communication Suite — TLS terminal client")
    mode = input("[L]og in or [C]reate account? ").strip().lower()
    username = input("Username: ").strip()
    password = getpass.getpass("Password: ")
    try:
        if mode == "c":
            create_account(username, password)
            print("Local account created.")
        elif mode != "l":
            print("Choose L or C.")
            return
        identity = authenticate(username, password)
        client = TerminalClient(*identity, host, port, ca_file)
    except (ValueError, OSError, RuntimeError, ssl.SSLError, socket.error) as error:
        print(f"Could not start client: {error}")
        return

    print("Commands: /users, /inbox, /send USER message, /quit")
    try:
        while True:
            try:
                command = input(f"{username}> ").strip()
            except EOFError:
                break
            if command == "/quit":
                break
            if command == "/users":
                client.show_users(client.request({"op": "users"}).get("users", []))
            elif command == "/inbox":
                client.check_inbox()
            elif command.startswith("/send "):
                parts = command.split(maxsplit=2)
                if len(parts) < 3:
                    print("Usage: /send USER message text")
                    continue
                try:
                    client.send(parts[1], parts[2])
                except (ValueError, RuntimeError, OSError) as error:
                    print(f"Message not sent: {error}")
            else:
                print("Unknown command. Try /users, /inbox, /send USER message, or /quit.")
    finally:
        client.close()


def main(argv=None):
    parser = argparse.ArgumentParser(description="TLS terminal client and relay")
    commands = parser.add_subparsers(dest="mode", required=True)
    server_parser = commands.add_parser("server", help="start the TLS relay")
    server_parser.add_argument("--host", default=DEFAULT_HOST)
    server_parser.add_argument("--port", type=int, default=DEFAULT_PORT)
    server_parser.add_argument("--cert", required=True, help="server certificate PEM")
    server_parser.add_argument("--key", required=True, help="server private key PEM")
    client_parser = commands.add_parser("client", help="connect a terminal client")
    client_parser.add_argument("--host", default=DEFAULT_HOST)
    client_parser.add_argument("--port", type=int, default=DEFAULT_PORT)
    client_parser.add_argument("--ca", required=True, help="trusted server certificate or CA PEM")
    args = parser.parse_args(argv)
    if args.mode == "server":
        run_server(args.host, args.port, args.cert, args.key)
    else:
        run_client(args.host, args.port, args.ca)
