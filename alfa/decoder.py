import json
import os
from cryptography.fernet import Fernet
from cryptography.hazmat.primitives import serialization, hashes
from cryptography.hazmat.primitives.asymmetric import padding


PRIVATE_KEY_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "private.pem")
PRIVATE_META_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "private.meta")

def load_private_key():
    with open(PRIVATE_KEY_FILE, "rb") as f:
        key_data = f.read()

    with open(PRIVATE_META_FILE, "rb") as f:
        password = f.read()

    return serialization.load_pem_private_key(
        key_data,
        password=password
    )


def find_matching_aes_key(private_key, encrypted_keys):
    for rid, enc_key_hex in encrypted_keys.items():
        try:
            encrypted_key = bytes.fromhex(enc_key_hex)

            aes_key = private_key.decrypt(
                encrypted_key,
                padding.OAEP(
                    mgf=padding.MGF1(algorithm=hashes.SHA256()),
                    algorithm=hashes.SHA256(),
                    label=None
                )
            )

            print(f"[+] Matched key entry: {rid}")
            return aes_key

        except Exception:
            continue

    raise Exception("No matching key found for this private key")


def decrypt_file(input_path, output_path):
    private_key = load_private_key()

    with open(input_path, "r") as f:
        package = json.load(f)

    # 1. Find correct AES key automatically
    aes_key = find_matching_aes_key(private_key, package["keys"])

    # 2. Decrypt data
    encrypted_data = bytes.fromhex(package["data"])
    cipher = Fernet(aes_key)

    try:
        decrypted = cipher.decrypt(encrypted_data)
    except Exception:
        raise Exception("Decryption failed (data may be corrupted or tampered)")

    with open(output_path, "wb") as f:
        f.write(decrypted)

    print(f"[+] Decryption successful → {output_path}")


if __name__ == "__main__":
    ENCRYPTED = os.path.join(os.path.dirname(os.path.abspath(__file__)), "encrypted.enc")
    DECRYPTED = os.path.join(os.path.dirname(os.path.abspath(__file__)), "decrypted.txt")
    decrypt_file(ENCRYPTED, DECRYPTED)
    