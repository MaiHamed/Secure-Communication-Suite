
import hashlib


# 1. Calculate SHA-256 hash
def calculate_hash(message):

    if isinstance(message, str):
        message = message.encode("utf-8")

    if not isinstance(message, bytes):
        raise TypeError("Message must be a string or bytes.")

    return hashlib.sha256(message).hexdigest()


# 2. Verify message integrity using a trusted original hash
def verify_integrity(message, original_hash):

    if not isinstance(original_hash, str):
        raise TypeError("Original hash must be a string.")

    new_hash = calculate_hash(message)

    return new_hash == original_hash
