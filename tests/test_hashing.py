
from src.crypto.hashing import (
    calculate_hash,
    verify_integrity
)


print("===== HASHING MODULE TESTS =====")

# 1. Hash a message
message = "Hello! This is a test message."

message_hash = calculate_hash(message)

print("\n1. SHA-256 hash generation: SUCCESS")
print("Hash:", message_hash)

# 2. Check hash length
print(
    "2. Hash length:",
    "SUCCESS" if len(message_hash) == 64 else "FAILED"
)

# 3. Check consistency
second_hash = calculate_hash(message)

print(
    "3. Consistent hashing:",
    "SUCCESS" if message_hash == second_hash else "FAILED"
)

# 4. Verify original message
valid = verify_integrity(message, message_hash)

print(
    "4. Original message integrity:",
    "SUCCESS" if valid else "FAILED"
)

# 5. Detect modified message
modified_message = "This message has been modified."

invalid = verify_integrity(modified_message, message_hash)

print(
    "5. Modified message detection:",
    "SUCCESS" if not invalid else "FAILED"
)

print("\n===== HASHING TESTS COMPLETED =====")
