"""Stockage local chiffré de la clé privée RSA.

Format du fichier ::

    "SMKS1" | log2(N) u8 | r u8 | p u8 | sel[16] | nonce[12] | AES-256-GCM(PKCS8 DER)

La clé AES est dérivée de la phrase de passe par scrypt. L'en-tête complet est
passé en AAD : toute modification des paramètres est détectée. Le fichier est
créé avec les permissions 0600.
"""

from __future__ import annotations

import os
import struct

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

from .errors import KeystoreError

MAGIC = b"SMKS1"
_HEADER = struct.Struct(">BBB")
SALT_SIZE = 16
NONCE_SIZE = 12
DEFAULT_LOG_N = 15  # N = 32768 -> ~32 MiB de mémoire avec r = 8
MAX_LOG_N = 20


def _derive(passphrase: str, salt: bytes, log_n: int, r: int, p: int) -> bytes:
    return Scrypt(salt=salt, length=32, n=1 << log_n, r=r, p=p).derive(passphrase.encode())


def save_private_key(
    path: str, key: rsa.RSAPrivateKey, passphrase: str, log_n: int = DEFAULT_LOG_N
) -> None:
    if not passphrase:
        raise KeystoreError("une phrase de passe non vide est requise")
    r, p = 8, 1
    salt, nonce = os.urandom(SALT_SIZE), os.urandom(NONCE_SIZE)
    header = MAGIC + _HEADER.pack(log_n, r, p) + salt + nonce
    der = key.private_bytes(
        serialization.Encoding.DER,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
    blob = header + AESGCM(_derive(passphrase, salt, log_n, r, p)).encrypt(nonce, der, header)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "wb") as fh:
        fh.write(blob)


def load_private_key(path: str, passphrase: str) -> rsa.RSAPrivateKey:
    try:
        with open(path, "rb") as fh:
            blob = fh.read()
    except OSError as exc:
        raise KeystoreError(f"lecture impossible : {exc}") from exc
    hlen = len(MAGIC) + _HEADER.size + SALT_SIZE + NONCE_SIZE
    if len(blob) <= hlen or not blob.startswith(MAGIC):
        raise KeystoreError("fichier de clés invalide")
    header = blob[:hlen]
    log_n, r, p = _HEADER.unpack_from(header, len(MAGIC))
    if not (1 <= log_n <= MAX_LOG_N and 1 <= r <= 16 and 1 <= p <= 4):
        raise KeystoreError("paramètres scrypt invalides")
    off = len(MAGIC) + _HEADER.size
    salt, nonce = header[off : off + SALT_SIZE], header[off + SALT_SIZE :]
    try:
        der = AESGCM(_derive(passphrase, salt, log_n, r, p)).decrypt(nonce, blob[hlen:], header)
    except InvalidTag as exc:
        raise KeystoreError("mauvaise phrase de passe ou fichier altéré") from exc
    key = serialization.load_der_private_key(der, password=None)
    if not isinstance(key, rsa.RSAPrivateKey):
        raise KeystoreError("la clé stockée n'est pas une clé RSA")
    return key
