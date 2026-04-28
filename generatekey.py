import os
import secrets
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives import serialization

NAME = "alfa"

def generate_keys():
    private_key = rsa.generate_private_key(
        public_exponent=65537,
        key_size=2048
    )

    public_key = private_key.public_key()

    # Generate random password
    password = secrets.token_bytes(32)

    # Save encrypted private key
    with open(f"private.pem", "wb") as f:
        f.write(private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.BestAvailableEncryption(password)
        ))

    # Save public key
    with open(f"{NAME}_public.pem", "wb") as f:
        f.write(public_key.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo
        ))

    # Store password separately (auto-load)
    with open(f"{NAME}.meta", "wb") as f:
        f.write(password)

    print(f"Generated keys for {NAME}")


if __name__ == "__main__":
    generate_keys()