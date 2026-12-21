from getpass import getpass

from src.services.api_client import APIClient, APIError

from src.services.identity_service import (
    load_or_create_identity,
    calculate_fingerprint,
    verify_pinned_fingerprint,
    pin_fingerprint,
)

from src.services.message_service import (
    create_message_package,
    open_message_package,
    MessageSecurityError,
)

from src.crypto.rsa_crypto import import_public_key

def print_header():
    print("\n" + "=" * 50)
    print("       SECURE COMMUNICATION SUITE")
    print("=" * 50)


def register_flow(api):
    print("\n--- CREATE ACCOUNT ---")

    username = input("Username: ").strip()
    password = getpass("Password: ")
    confirm_password = getpass("Confirm password: ")

    if not username or not password:
        print("\n[ERROR] Username and password are required.")
        return

    if password != confirm_password:
        print("\n[ERROR] Passwords do not match.")
        return

    try:
        result = api.register(username, password)
        print(f"\n[SUCCESS] {result['message']}")

    except APIError as error:
        print(f"\n[ERROR] {error}")


def initialize_user_identity(api, username, password):
    """Load the user's local identity and publish its public key if needed."""

    try:
        identity = load_or_create_identity(username, password)

        print("\n[IDENTITY] Local identity loaded successfully.")

        if identity["created"]:
            print("[IDENTITY] A new RSA key pair was generated.")

        # Check whether this user already has a public key on the server.
        try:
            server_key = api.get_public_key(username)

        except APIError as error:

            if error.status_code != 404:
                raise

            # No public key exists yet, so publish ours.
            result = api.publish_public_key(
                identity["public_key_pem"]
            )

            print("\n[IDENTITY] Public key published successfully.")
            print(f"Fingerprint: {identity['fingerprint']}")

            return identity

        # Compare the locally generated fingerprint with the server's key.
        server_public_key = import_public_key(
            server_key["public_key"].encode("ascii")
        )

        server_fingerprint = calculate_fingerprint(
            server_public_key
        )

        if server_fingerprint != identity["fingerprint"]:
            raise ValueError(
                "Your local identity does not match the public key "
                "registered on the server. Sending messages is blocked."
            )

        print("[IDENTITY] Public key verified against server registration.")

        return identity

    except (APIError, ValueError, OSError) as error:
        print(f"\n[IDENTITY ERROR] {error}")
        return None

def send_message_flow(api, username, identity):
    """Encrypt and send a message to another user."""

    print("\n--- SEND ENCRYPTED MESSAGE ---")

    recipient = input("Recipient username: ").strip()

    if not recipient:
        print("\n[ERROR] Recipient username is required.")
        return

    if recipient == username:
        print("\n[ERROR] You cannot send a message to yourself.")
        return

    try:
        # Retrieve the recipient's registered public key.
        result = api.get_public_key(recipient)

        recipient_public_key = import_public_key(
            result["public_key"].encode("ascii")
        )

        # Calculate its fingerprint independently.
        fingerprint = calculate_fingerprint(
            recipient_public_key
        )

        if fingerprint != result["fingerprint"]:
            print("\n[SECURITY ERROR] Server fingerprint mismatch.")
            return

        # Check whether this recipient's key is already trusted.
        trusted = verify_pinned_fingerprint(
            username,
            recipient,
            fingerprint
        )

        if not trusted:

            print("\n--- VERIFY RECIPIENT IDENTITY ---")
            print(f"Recipient: {recipient}")
            print(f"Fingerprint: {fingerprint}")

            print(
                "\nCompare this fingerprint with the recipient "
                "through a separate trusted communication channel."
            )

            confirmation = input(
                "\nEnter the complete fingerprint to trust this key: "
            ).strip()

            pin_fingerprint(
                username,
                recipient,
                fingerprint,
                confirmation
            )

            print("\n[SECURITY] Recipient identity pinned locally.")

        # Read the plaintext locally. It is never sent directly to the server.
        message = input("\nMessage: ")

        if not message:
            print("\n[ERROR] Message cannot be empty.")
            return

        # Encrypt and sign locally.
        package = create_message_package(
            message,
            username,
            recipient,
            identity["private_key"],
            recipient_public_key
        )

        # Send only the encrypted package to the server.
        result = api.send_message(package)

        print("\n[SUCCESS] Encrypted message sent.")
        print(f"Message ID: {result['message_id']}")

    except (APIError, ValueError, KeyError, OSError) as error:
        print(f"\n[ERROR] {error}")


def receive_messages_flow(api, username, identity):
    """Retrieve, verify, decrypt, and acknowledge received messages."""

    print("\n--- INBOX ---")

    try:
        result = api.receive_messages()
        messages = result.get("messages", [])

        if not messages:
            print("\nYour inbox is empty.")
            return

        print(f"\nYou have {len(messages)} message(s).\n")

        for item in messages:

            message_id = item["message_id"]
            package = item["package"]
            sender = item["sender"]

            print("-" * 50)
            print(f"Message ID: {message_id}")
            print(f"From: {sender}")

            try:
                # Retrieve the sender's registered public key.
                key_result = api.get_public_key(sender)

                sender_public_key = import_public_key(
                    key_result["public_key"].encode("ascii")
                )

                fingerprint = calculate_fingerprint(
                    sender_public_key
                )

                if fingerprint != key_result["fingerprint"]:
                    raise ValueError(
                        "Sender public-key fingerprint mismatch."
                    )

                # Verify the sender against our local trust store.
                trusted = verify_pinned_fingerprint(
                    username,
                    sender,
                    fingerprint
                )

                if not trusted:

                    print("\n--- VERIFY SENDER IDENTITY ---")
                    print(f"Sender: {sender}")
                    print(f"Fingerprint: {fingerprint}")

                    print(
                        "\nCompare this fingerprint with the sender "
                        "through a separate trusted communication channel."
                    )

                    confirmation = input(
                        "\nEnter the complete fingerprint to trust this key: "
                    ).strip()

                    pin_fingerprint(
                        username,
                        sender,
                        fingerprint,
                        confirmation
                    )

                # Verify signature and decrypt locally.
                opened = open_message_package(
                    package,
                    identity["private_key"],
                    sender_public_key,
                    expected_sender=sender,
                    expected_recipient=username
                )

                if not opened["verified"]:
                    raise MessageSecurityError(
                        "Message verification failed."
                    )

                print("\nMessage:")
                print(opened["message"])

                # Acknowledge only after successful verification/decryption.
                api.acknowledge_message(message_id)

                print("\n[SECURITY] Message verified and acknowledged.")

            except (
                APIError,
                MessageSecurityError,
                ValueError,
                KeyError,
                OSError
            ) as error:

                print(f"\n[SECURITY ERROR] Message not acknowledged: {error}")

    except APIError as error:
        print(f"\n[ERROR] Could not retrieve inbox: {error}")


def dashboard(api, username, identity):
    """Menu displayed after successful authentication."""
    while True:
        print("\n" + "=" * 50)
        print(f"              WELCOME, {username.upper()}")
        print("=" * 50)
        print("1. Check my session")
        print("2. Send encrypted message")
        print("3. Check inbox")
        print("4. Logout")
        print("5. Exit application")

        choice = input("\nSelect an option: ").strip()

        if choice == "1":
            try:
                result = api.current_user()
                print("\n[SUCCESS] Authenticated session")
                print(f"Username: {result['username']}")
            except APIError as error:
                print(f"\n[ERROR] {error}")
                if error.status_code == 401:
                    print("Your session is no longer valid.")
                    return False

        elif choice == "2":
            send_message_flow(api, username, identity)

        elif choice == "3":
            receive_messages_flow(api, username, identity)

        elif choice == "4":
            try:
                result = api.logout()
                print(f"\n[SUCCESS] {result['message']}")
                return False
            except APIError as error:
                print(f"\n[ERROR] Logout failed: {error}")

        elif choice == "5":
            try:
                api.logout()
                print("\nLogged out successfully.")
            except APIError:
                print(
                    "\n[WARNING] Could not contact the server "
                    "to invalidate your session. It will expire automatically."
                )
            return True

        else:
            print("\n[ERROR] Invalid option. Try again.")

def login_flow(api):
    print("\n--- LOGIN ---")

    username = input("Username: ").strip()
    password = getpass("Password: ")

    if not username or not password:
        print("\n[ERROR] Username and password are required.")
        return False

    try:
        result = api.login(username, password)

        print(f"\n[SUCCESS] {result['message']}")

        identity = initialize_user_identity(
            api,
            result["username"],
            password
        )

        if identity is None:
            api.logout()
            return False

        return dashboard(
            api,
            result["username"],
            identity
        )

    except APIError as error:
        print(f"\n[ERROR] {error}")
        return False

def run_cli():

    api = APIClient()

    try:
        # Verify server availability before displaying the menu.
        try:
            api.check_health()
            print("\n[CONNECTED] Server is available.")

        except APIError as error:
            print(f"\n[ERROR] Server unavailable: {error}")
            print("Please start the Flask server first.")
            return

        while True:

            print_header()

            print("1. Register")
            print("2. Login")
            print("3. Exit")

            choice = input("\nSelect an option: ").strip()

            if choice == "1":

                register_flow(api)

            elif choice == "2":

                should_exit = login_flow(api)

                if should_exit:
                    break

            elif choice == "3":

                print("\nThank you for using Secure Communication Suite.")
                break

            else:
                print("\n[ERROR] Invalid option. Try again.")

    except KeyboardInterrupt:
        print("\n\nApplication interrupted by user.")

    finally:
        api.close()
        print("Application closed.")

if __name__ == "__main__":
    run_cli()
