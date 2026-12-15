from Crypto.Cipher import AES
from Crypto.Random import get_random_bytes


def generate_key(key_size=32):
    if key_size not in (16, 24, 32):
        raise ValueError("AES key size must be 16, 24, or 32 bytes.")

    return get_random_bytes(key_size)


def encrypt_message(plaintext, key):
    if not isinstance(key, bytes) or len(key) not in (16, 24, 32):
        raise ValueError("Invalid AES key.")

    if isinstance(plaintext, str):
        plaintext = plaintext.encode("utf-8")

    if not isinstance(plaintext, bytes):
        raise TypeError("Plaintext must be a string or bytes.")

    # Create a new cipher for every message.
    cipher = AES.new(key, AES.MODE_EAX)

    ciphertext, tag = cipher.encrypt_and_digest(plaintext)

    return {
        "nonce": cipher.nonce,
        "ciphertext": ciphertext,
        "tag": tag
    }


def decrypt_message(encrypted_data, key):
    if not isinstance(key, bytes) or len(key) not in (16, 24, 32):
        raise ValueError("Invalid AES key.")

    try:
        nonce = encrypted_data["nonce"]
        ciphertext = encrypted_data["ciphertext"]
        tag = encrypted_data["tag"]

        if not all(isinstance(x, bytes) for x in
                   (nonce, ciphertext, tag)):
            raise ValueError("Invalid encrypted data format.")

        cipher = AES.new(key, AES.MODE_EAX, nonce=nonce)

        plaintext = cipher.decrypt_and_verify(ciphertext, tag)

        return plaintext

    except (KeyError, TypeError) as error:
        raise ValueError("Invalid encrypted data.") from error


# Example usage
if __name__ == "__main__":

    key = generate_key(32)

    message = "Hello! This is a secure communication test."

    print("Original message:", message)

    encrypted = encrypt_message(message, key)

    print("Encrypted message:", encrypted["ciphertext"])
    print("Nonce:", encrypted["nonce"])
    print("Authentication tag:", encrypted["tag"])

    decrypted = decrypt_message(encrypted, key)

    print("Decrypted message:", decrypted.decode("utf-8"))
