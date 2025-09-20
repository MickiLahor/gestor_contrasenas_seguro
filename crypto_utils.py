from __future__ import annotations
import os
from dataclasses import dataclass
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

SCRYPT_N = 2**15
SCRYPT_R = 8
SCRYPT_P = 1
MASTER_KEY_LEN = 32


def derive_master_key(password: bytes, salt: bytes) -> bytes:
    kdf = Scrypt(salt=salt, length=MASTER_KEY_LEN, n=SCRYPT_N, r=SCRYPT_R, p=SCRYPT_P)
    return kdf.derive(password)


def hkdf_expand(key: bytes, info: bytes, length: int = 32) -> bytes:
    hkdf = HKDF(algorithm=hashes.SHA256(), length=length, salt=None, info=info)
    return hkdf.derive(key)


@dataclass
class CipherBundle:
    nonce: bytes
    ciphertext: bytes
    tag: bytes


def encrypt(plain: bytes, key: bytes, aad: bytes = b"") -> CipherBundle:
    aes_key = hkdf_expand(key, b"aes-gcm")
    nonce = os.urandom(12)
    aead = AESGCM(aes_key)
    ct = aead.encrypt(nonce, plain, aad)
    return CipherBundle(nonce=nonce, ciphertext=ct, tag=b"")


def decrypt(bundle: CipherBundle, key: bytes, aad: bytes = b"") -> bytes:
    aes_key = hkdf_expand(key, b"aes-gcm")
    aead = AESGCM(aes_key)
    return aead.decrypt(bundle.nonce, bundle.ciphertext, aad)


# Utils base64 urlsafe
from base64 import urlsafe_b64encode, urlsafe_b64decode


def b64e(b: bytes) -> str:
    return urlsafe_b64encode(b).decode("utf-8")


def b64d(s: str) -> bytes:
    return urlsafe_b64decode(s.encode("utf-8"))


