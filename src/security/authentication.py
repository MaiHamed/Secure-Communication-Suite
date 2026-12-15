import hmac
import json
import os

from Crypto.Random import get_random_bytes

from src.security.key_manager import derive_key


# read all users from the file (empty if no one registered yet)
def _load_users(users_file):
    if not os.path.exists(users_file):
        return {}

    with open(users_file) as file:
        return json.load(file)


# save the new user's salt and password hash (the password itself is never saved)
def register(username, password, users_file="users.json"):
    users = _load_users(users_file)

    if username in users:
        return False

    salt = get_random_bytes(16)
    users[username] = {"salt": salt.hex(), "hash": derive_key(password, salt).hex()}

    with open(users_file, "w") as file:
        json.dump(users, file)

    return True


# hash the entered password with the user's salt and compare with the saved hash
def login(username, password, users_file="users.json"):
    users = _load_users(users_file)

    if username not in users:
        return False

    salt = bytes.fromhex(users[username]["salt"])
    return hmac.compare_digest(derive_key(password, salt).hex(), users[username]["hash"])
