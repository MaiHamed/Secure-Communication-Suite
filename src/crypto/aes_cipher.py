from Crypto.Cipher import AES
from Crypto.Random import get_random_bytes


# AES-EAX file format constants
FILE_MAGIC = b"AES-EAX-FILE-V1"
NONCE_SIZE = 16
TAG_SIZE = 16

DECRYPTION_FAILED_MESSAGE = (
    "Decryption failed: wrong key or the data has been tampered with."
)


def _validate_key(key):
    if not isinstance(key, bytes) or len(key) not in (16, 24, 32):
        raise ValueError("Invalid AES key.")


def generate_key(key_size=32):
    if key_size not in (16, 24, 32):
        raise ValueError("AES key size must be 16, 24, or 32 bytes.")

    return get_random_bytes(key_size)


def encrypt_message(plaintext, key):
    _validate_key(key)

    if isinstance(plaintext, str):
        plaintext = plaintext.encode("utf-8")

    if not isinstance(plaintext, bytes):
        raise TypeError("Plaintext must be a string or bytes.")

    # Create a new cipher with a fresh nonce for every message.
    cipher = AES.new(key, AES.MODE_EAX)

    ciphertext, tag = cipher.encrypt_and_digest(plaintext)

    return {
        "nonce": cipher.nonce,
        "ciphertext": ciphertext,
        "tag": tag
    }


def decrypt_message(encrypted_data, key):
    _validate_key(key)

    if not isinstance(encrypted_data, dict):
        raise ValueError("Invalid encrypted data.")

    try:
        nonce = encrypted_data["nonce"]
        ciphertext = encrypted_data["ciphertext"]
        tag = encrypted_data["tag"]

        if not all(isinstance(x, bytes) for x in
                   (nonce, ciphertext, tag)):
            raise ValueError("Invalid encrypted data format.")

        cipher = AES.new(key, AES.MODE_EAX, nonce=nonce)

    except (KeyError, TypeError) as error:
        raise ValueError("Invalid encrypted data.") from error

    try:
        return cipher.decrypt_and_verify(ciphertext, tag)
    except ValueError as error:
        raise ValueError(DECRYPTION_FAILED_MESSAGE) from error


def encrypt_file(input_path, output_path, key):
    """
    Encrypt a file using AES-EAX.

    The encrypted file contains:
    Magic header + nonce + authentication tag + ciphertext.
    """
    _validate_key(key)

    with open(input_path, "rb") as file:
        plaintext = file.read()

    # Generate a fresh nonce for every file encryption.
    nonce = get_random_bytes(NONCE_SIZE)

    cipher = AES.new(
        key,
        AES.MODE_EAX,
        nonce=nonce,
        mac_len=TAG_SIZE
    )

    ciphertext, tag = cipher.encrypt_and_digest(plaintext)

    with open(output_path, "wb") as file:
        file.write(FILE_MAGIC)
        file.write(nonce)
        file.write(tag)
        file.write(ciphertext)

    return output_path


def decrypt_file(input_path, output_path, key):
    """
    Decrypt an AES-EAX encrypted file.

    The authentication tag is verified before plaintext
    is written to the output file.
    """
    _validate_key(key)

    with open(input_path, "rb") as file:
        encrypted_data = file.read()

    header_size = len(FILE_MAGIC)

    minimum_size = header_size + NONCE_SIZE + TAG_SIZE

    if len(encrypted_data) < minimum_size:
        raise ValueError("Invalid or corrupted encrypted file.")

    if encrypted_data[:header_size] != FILE_MAGIC:
        raise ValueError("Invalid encrypted file format.")

    nonce_start = header_size
    tag_start = nonce_start + NONCE_SIZE
    ciphertext_start = tag_start + TAG_SIZE

    nonce = encrypted_data[nonce_start:tag_start]
    tag = encrypted_data[tag_start:ciphertext_start]
    ciphertext = encrypted_data[ciphertext_start:]

    cipher = AES.new(
        key,
        AES.MODE_EAX,
        nonce=nonce,
        mac_len=TAG_SIZE
    )

    # Verify authenticity before writing decrypted data.
    try:
        plaintext = cipher.decrypt_and_verify(ciphertext, tag)
    except ValueError as error:
        raise ValueError(DECRYPTION_FAILED_MESSAGE) from error

    with open(output_path, "wb") as file:
        file.write(plaintext)

    return output_path


# Example usage
if __name__ == "__main__":

    key = generate_key(32)

    # Text encryption demonstration
    message = "Hello! This is a secure communication test."

    print("Original message:", message)

    encrypted = encrypt_message(message, key)

    print("Encrypted message:", encrypted["ciphertext"])
    print("Nonce:", encrypted["nonce"])
    print("Authentication tag:", encrypted["tag"])

    decrypted = decrypt_message(encrypted, key)

    print("Decrypted message:", decrypted.decode("utf-8"))

    # File encryption demonstration
    print("\n--- File Encryption Demo ---")

    try:
        encrypt_file("report.pdf", "report.pdf.enc", key)
        print("File encrypted successfully!")

        decrypt_file(
            "report.pdf.enc",
            "report_decrypted.pdf",
            key
        )
        print("File decrypted successfully!")

    except FileNotFoundError:
        print("Demo file report.pdf was not found.")