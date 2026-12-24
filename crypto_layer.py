import os
from pathlib import Path
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


def generate_rsa_keypair(username: str, keys_dir: Path) -> Path:
    keys_dir.mkdir(parents=True, exist_ok=True)
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    public_key = private_key.public_key()

    priv_path = keys_dir / f"{username}_private.pem"
    pub_path = keys_dir / f"{username}_public.pem"

    priv_path.write_bytes(
        private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        )
    )
    pub_path.write_bytes(
        public_key.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )
    )
    return pub_path


def load_public_key(username: str, keys_dir: Path):
    return serialization.load_pem_public_key((keys_dir / f"{username}_public.pem").read_bytes())


def load_private_key(username: str, keys_dir: Path):
    return serialization.load_pem_private_key(
        (keys_dir / f"{username}_private.pem").read_bytes(), password=None
    )


def encrypt_file_aes_gcm(plaintext: bytes) -> tuple[bytes, bytes, bytes]:
    aes_key = AESGCM.generate_key(bit_length=256)
    nonce = os.urandom(12)
    ciphertext = AESGCM(aes_key).encrypt(nonce, plaintext, None)
    return aes_key, nonce, ciphertext


def decrypt_file_aes_gcm(aes_key: bytes, nonce: bytes, ciphertext: bytes) -> bytes:
    return AESGCM(aes_key).decrypt(nonce, ciphertext, None)


def wrap_key(aes_key: bytes, public_key) -> bytes:
    return public_key.encrypt(
        aes_key,
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None,
        ),
    )


def unwrap_key(wrapped_key: bytes, private_key) -> bytes:
    return private_key.decrypt(
        wrapped_key,
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None,
        ),
    )
