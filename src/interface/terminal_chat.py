import getpass
import json
import socket
import socketserver

from src.services.message_service import (
    DATA_DIR,
    authenticate,
    create_account,
    create_envelope,
    decrypt_envelope,
)


HOST = "127.0.0.1"
PORT = 8765


class RelayState:
    def __init__(self):
        self.online = set()
        self.mailboxes = {}


class RelayHandler(socketserver.StreamRequestHandler):
    def handle(self):
        username = None
        while True:
            line = self.rfile.readline()
            if not line:
                break
            try:
                request = json.loads(line)
                response = self.process(request, username)
                if request.get("op") == "join" and response.get("ok"):
                    username = request["username"]
                if request.get("op") == "quit":
                    username = None
                self.wfile.write((json.dumps(response) + "\n").encode("utf-8"))
                self.wfile.flush()
            except (ValueError, KeyError, TypeError) as error:
                self.wfile.write((json.dumps({"ok": False, "error": str(error)}) + "\n").encode("utf-8"))
                self.wfile.flush()
        if username:
            self.server.state.online.discard(username)

    def process(self, request, username):
        op = request.get("op")
        state = self.server.state
        if op == "join":
            candidate = request.get("username", "")
            key_file = DATA_DIR / "identities" / f"{candidate}.public.pem"
            if not key_file.is_file():
                return {"ok": False, "error": "No local account exists for that user."}
            state.online.add(candidate)
            state.mailboxes.setdefault(candidate, [])
            return {"ok": True, "users": sorted(state.online)}
        if username is None:
            return {"ok": False, "error": "Sign in to the client first."}
        if op == "users":
            return {"ok": True, "users": sorted(state.online)}
        if op == "poll":
            messages = state.mailboxes.setdefault(username, [])
            state.mailboxes[username] = []
            return {"ok": True, "messages": messages}
        if op == "send":
            envelope = request.get("envelope", {})
            if envelope.get("sender") != username:
                return {"ok": False, "error": "Sender does not match this client session."}
            recipient = envelope.get("recipient", "")
            if not (DATA_DIR / "identities" / f"{recipient}.public.pem").is_file():
                return {"ok": False, "error": "Recipient has no registered account on this device."}
            state.mailboxes.setdefault(recipient, []).append(envelope)
            return {"ok": True, "online": recipient in state.online}
        if op == "quit":
            state.online.discard(username)
            return {"ok": True}
        return {"ok": False, "error": "Unknown client request."}


class RelayServer(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True

    def __init__(self, address):
        super().__init__(address, RelayHandler)
        self.state = RelayState()


def run_server():
    with RelayServer((HOST, PORT)) as server:
        print(f"Local message relay listening on {HOST}:{PORT}")
        print("Messages are queued in memory until the recipient checks their inbox.")
        print("Press Ctrl+C to stop the server.")
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            print("\nRelay stopped.")


class TerminalClient:
    def __init__(self, username, private_key):
        self.username = username
        self.private_key = private_key
        self.connection = socket.create_connection((HOST, PORT), timeout=10)
        self.reader = self.connection.makefile("r", encoding="utf-8")
        self.writer = self.connection.makefile("w", encoding="utf-8")
        response = self.request({"op": "join", "username": username})
        if not response.get("ok"):
            raise RuntimeError(response.get("error", "Could not join relay."))
        print(f"Connected to local relay as {username}.")
        self.show_users(response.get("users", []))

    def request(self, payload):
        self.writer.write(json.dumps(payload) + "\n")
        self.writer.flush()
        response = json.loads(self.reader.readline())
        if not response.get("ok"):
            raise RuntimeError(response.get("error", "Relay request failed."))
        return response

    @staticmethod
    def show_users(users):
        print("Online:", ", ".join(users) if users else "nobody")

    def check_inbox(self):
        messages = self.request({"op": "poll"}).get("messages", [])
        if not messages:
            print("Inbox is empty.")
            return
        for envelope in messages:
            try:
                message = decrypt_envelope(self.username, self.private_key, envelope)
                status = "signature verified" if message["verified"] else "signature INVALID"
                print(f"\nFrom {message['sender']} ({status})\n{message['body']}\n")
            except (KeyError, ValueError, OSError) as error:
                print(f"Could not decrypt a message: {error}")

    def send(self, recipient, text):
        envelope = create_envelope(self.username, self.private_key, recipient, text)
        response = self.request({"op": "send", "envelope": envelope})
        state = "online" if response.get("online") else "offline; queued on the relay"
        print(f"Encrypted message sent to {recipient} ({state}).")

    def close(self):
        try:
            self.request({"op": "quit"})
        finally:
            self.reader.close()
            self.writer.close()
            self.connection.close()


def run_client():
    print("Secure Communication Suite — terminal client")
    mode = input("[L]og in or [C]reate account? ").strip().lower()
    username = input("Username: ").strip()
    password = getpass.getpass("Password: ")
    try:
        if mode == "c":
            create_account(username, password)
            print("Account created.")
        elif mode != "l":
            print("Choose L or C.")
            return
        identity = authenticate(username, password)
        client = TerminalClient(*identity)
    except (ValueError, OSError, RuntimeError, socket.error) as error:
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
    import argparse

    parser = argparse.ArgumentParser(description="Terminal client and local relay for Secure Communication Suite")
    parser.add_argument("mode", choices=("server", "client"), help="start the local relay or a terminal client")
    args = parser.parse_args(argv)
    run_server() if args.mode == "server" else run_client()
