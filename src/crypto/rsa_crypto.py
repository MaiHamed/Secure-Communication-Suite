
from Crypto.PublicKey import RSA
from Crypto.Cipher import PKCS1_OAEP
from Crypto.Signature import pss
from Crypto.Hash import SHA256


# RSA configuration
RSA_KEY_SIZE = 2048


# 1. Generate RSA public and private keys
def generate_keys(key_size=RSA_KEY_SIZE):

    if key_size < 2048 or key_size % 256 != 0:
        raise ValueError("RSA key size must be at least 2048 bits.")

    key = RSA.generate(key_size)

    private_key = key
    public_key = key.public_key()

    return private_key, public_key


# 2. Export public key
def export_public_key(public_key):

    return public_key.export_key(format="PEM")


# 3. Export private key
def export_private_key(private_key, password=None):

    if password:
        return private_key.export_key(
            format="PEM",
            passphrase=password,
            protection="PBKDF2WithHMAC-SHA512AndAES256-CBC"
        )

    return private_key.export_key(format="PEM")


# 4. Import public key
def import_public_key(key_data):

    return RSA.import_key(key_data)


# 5. Import private key
def import_private_key(key_data, password=None):

    return RSA.import_key(key_data, passphrase=password)


# 6. Wrap AES key using recipient's public key
def wrap_key(aes_key, public_key):

    if not isinstance(aes_key, bytes):
        raise TypeError("AES key must be bytes.")

    if len(aes_key) not in (16, 24, 32):
        raise ValueError("Invalid AES key length.")

    cipher = PKCS1_OAEP.new(
        public_key,
        hashAlgo=SHA256
    )

    return cipher.encrypt(aes_key)


# 7. Unwrap AES key using recipient's private key
def unwrap_key(encrypted_key, private_key):

    cipher = PKCS1_OAEP.new(
        private_key,
        hashAlgo=SHA256
    )

    try:
        return cipher.decrypt(encrypted_key)

    except (ValueError, TypeError) as error:
        raise ValueError(
            "AES key recovery failed."
        ) from error


# 8. Sign a message using sender's private key
def sign_message(message, private_key):

    if isinstance(message, str):
        message = message.encode("utf-8")

    if not isinstance(message, bytes):
        raise TypeError("Message must be a string or bytes.")

    message_hash = SHA256.new(message)

    signer = pss.new(private_key)

    return signer.sign(message_hash)


# 9. Verify a digital signature using sender's public key
def verify_signature(message, signature, public_key):

    if isinstance(message, str):
        message = message.encode("utf-8")

    if not isinstance(message, bytes):
        raise TypeError("Message must be a string or bytes.")

    if not isinstance(signature, bytes):
        return False

    message_hash = SHA256.new(message)

    verifier = pss.new(public_key)

    try:
        verifier.verify(message_hash, signature)
        return True

    except (ValueError, TypeError):
        return False
