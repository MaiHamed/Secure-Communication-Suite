from Crypto.Hash import SHA256
from Crypto.Protocol.KDF import PBKDF2
from Crypto.Random import get_random_bytes
from Crypto.Random.random import randint

from src.crypto.aes_cipher import encrypt_message, decrypt_message


# diffie-hellman public values everyone uses (2048-bit prime from RFC 3526)
Q = int(
    "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD1"
    "29024E088A67CC74020BBEA63B139B22514A08798E3404DD"
    "EF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245"
    "E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED"
    "EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3D"
    "C2007CB8A163BF0598DA48361C55D39A69163FA8FD24CF5F"
    "83655D23DCA3AD961C62F356208552BB9ED529077096966D"
    "670C354E4ABC9804F1746C08CA18217C32905E462E36CE3B"
    "E39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9"
    "DE2BCBF6955817183995497CEA956AE515D2261898FA0510"
    "15728E5A8AACAA68FFFFFFFFFFFFFFFF",
    16,
)
ALPHA = 2


# hash a password to 256-bit key (same password + salt gives same key)
def derive_key(password, salt):
    return PBKDF2(password.encode(), salt, 32, count=600000, hmac_hash_module=SHA256)


# save key encrypted with the password (file = salt + nonce + tag + ciphertext)
def save_key(key, path, password):
    salt = get_random_bytes(16)
    encrypted = encrypt_message(key, derive_key(password, salt))

    with open(path, "wb") as file:
        file.write(
            salt + encrypted["nonce"] + encrypted["tag"] + encrypted["ciphertext"]
        )


# read the key file back (wrong password gives ValueError)
def load_key(path, password):
    with open(path, "rb") as file:
        data = file.read()

    encrypted = {"nonce": data[16:32], "tag": data[32:48], "ciphertext": data[48:]}
    return decrypt_message(encrypted, derive_key(password, data[:16]))


# generate private key + compute public key to be sent to other side
def generate_dh_keys():
    private_key = randint(2, Q - 2)
    return private_key, pow(ALPHA, private_key, Q)


# both sides get the same K, then hash it into an AES key
def get_shared_key(private_key, other_public_key):
    k = pow(other_public_key, private_key, Q)
    return SHA256.new(k.to_bytes(256, "big")).digest()
