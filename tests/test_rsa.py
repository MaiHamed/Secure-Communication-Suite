
from src.crypto.rsa_crypto import (
    generate_keys,
    export_public_key,
    export_private_key,
    import_public_key,
    import_private_key,
    wrap_key,
    unwrap_key,
    sign_message,
    verify_signature
)


print("===== RSA MODULE TESTS =====")

# 1. Generate RSA keys
alice_private, alice_public = generate_keys()
print("\n1. RSA key generation: SUCCESS")

# 2. Export and import keys
public_data = export_public_key(alice_public)
private_data = export_private_key(alice_private)

imported_public = import_public_key(public_data)
imported_private = import_private_key(private_data)

print("2. Key export/import: SUCCESS")

# 3. Encrypt and decrypt an AES key
aes_key = b"ThisIsA32ByteAESKeyForTesting123"

encrypted_key = wrap_key(aes_key, imported_public)
decrypted_key = unwrap_key(encrypted_key, imported_private)

print("3. RSA key wrapping:", "SUCCESS" if decrypted_key == aes_key else "FAILED")

# 4. Sign a message
message = "Hello! This is a test message."

signature = sign_message(message, alice_private)

print("4. Digital signature generation: SUCCESS")

# 5. Verify the signature
valid = verify_signature(message, signature, alice_public)

print("5. Signature verification:", "SUCCESS" if valid else "FAILED")

# 6. Test modified message
modified_message = "This message has been modified."

invalid = verify_signature(modified_message, signature, alice_public)

print("6. Modified message detection:", "SUCCESS" if not invalid else "FAILED")

print("\n===== RSA TESTS COMPLETED =====")
