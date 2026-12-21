
from src.crypto.aes_cipher import generate_key, encrypt_message, decrypt_message

from src.crypto.rsa_crypto import (
    generate_keys,
    wrap_key,
    unwrap_key,
    sign_message,
    verify_signature
)

from src.crypto.hashing import calculate_hash


# ==========================================
# 1. Generate Alice's and Bob's RSA keys
# ==========================================

alice_private, alice_public = generate_keys()
bob_private, bob_public = generate_keys()


# ==========================================
# 2. Alice creates her message
# ==========================================

message = "Hello Bob! This is a secure message."

print("Original message:", message)


# ==========================================
# 3. Generate AES key and encrypt message
# ==========================================

aes_key = generate_key(32)

encrypted_message = encrypt_message(message, aes_key)

print("\nAES encryption successful!")


# ==========================================
# 4. Alice wraps AES key using Bob's public key
# ==========================================

encrypted_aes_key = wrap_key(aes_key, bob_public)

print("AES key wrapped successfully!")


# ==========================================
# 5. Alice signs the original message
# ==========================================

signature = sign_message(message, alice_private)

print("Digital signature generated!")


# ==========================================
# 6. Alice sends the data to Bob
# ==========================================

# Simulating data transmission
received_encrypted_message = encrypted_message
received_encrypted_aes_key = encrypted_aes_key
received_signature = signature


# ==========================================
# 7. Bob unwraps the AES key
# ==========================================

recovered_aes_key = unwrap_key(
    received_encrypted_aes_key,
    bob_private
)

print("\nAES key recovered successfully!")


# ==========================================
# 8. Bob decrypts the message
# ==========================================

decrypted_message = decrypt_message(
    received_encrypted_message,
    recovered_aes_key
)

decrypted_message = decrypted_message.decode("utf-8")

print("Decrypted message:", decrypted_message)


# ==========================================
# 9. Bob verifies Alice's signature
# ==========================================

is_valid = verify_signature(
    decrypted_message,
    received_signature,
    alice_public
)

print("\nSignature verification:", is_valid)


# ==========================================
# 10. Display SHA-256 hash
# ==========================================

message_hash = calculate_hash(decrypted_message)

print("SHA-256 hash:", message_hash)


# ==========================================
# Final result
# ==========================================

if is_valid:
    print("\nSUCCESS: Message is authentic and verified!")

else:
    print("\nWARNING: Message signature is invalid!")
