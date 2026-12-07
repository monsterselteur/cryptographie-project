"""Primitives cryptographiques (fine couche au-dessus de `cryptography`).

Choix :
  * RSA-OAEP (SHA-256, MGF1-SHA-256) pour transporter la clé AES de session.
    Le *label* OAEP est l'identifiant de session : le blob ne peut pas être
    réutilisé dans une autre session.
  * RSA-PSS (SHA-256, sel de 32 octets) pour signer les paquets.
  * AES-256-GCM pour le contenu, avec données associées (AAD).
  * X25519 + HKDF-SHA-256 pour le mode à confidentialité persistante (ECDHE).
"""

from __future__ import annotations

import hashlib
import struct

from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa, x25519
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from .errors import DecryptionError, InvalidPrekeyError, InvalidSignatureError

AES_KEY_SIZE = 32  # AES-256
GCM_NONCE_SIZE = 12
X25519_KEY_SIZE = 32
DEFAULT_RSA_BITS = 3072


# --------------------------------------------------------------------------- RSA
def generate_rsa_key(bits: int = DEFAULT_RSA_BITS) -> rsa.RSAPrivateKey:
    return rsa.generate_private_key(public_exponent=65537, key_size=bits)


def public_key_to_pem(public_key: rsa.RSAPublicKey) -> bytes:
    return public_key.public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    )


def public_key_from_pem(pem: bytes) -> rsa.RSAPublicKey:
    try:
        key = serialization.load_pem_public_key(pem)
    except ValueError as exc:
        raise ValueError("clé publique PEM invalide") from exc
    if not isinstance(key, rsa.RSAPublicKey):
        raise ValueError("la clé publique n'est pas une clé RSA")
    return key


def fingerprint(public_key: rsa.RSAPublicKey) -> str:
    """Empreinte SHA-256 de la clé (à comparer hors bande entre utilisateurs)."""
    der = public_key.public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    return hashlib.sha256(der).hexdigest()


def _oaep(label: bytes) -> padding.OAEP:
    return padding.OAEP(
        mgf=padding.MGF1(algorithm=hashes.SHA256()),
        algorithm=hashes.SHA256(),
        label=label,
    )


def rsa_oaep_wrap(public_key: rsa.RSAPublicKey, key: bytes, label: bytes) -> bytes:
    return public_key.encrypt(key, _oaep(label))


def rsa_oaep_unwrap(private_key: rsa.RSAPrivateKey, wrapped: bytes, label: bytes) -> bytes:
    try:
        return private_key.decrypt(wrapped, _oaep(label))
    except ValueError as exc:
        # Message volontairement non détaillé (pas d'oracle sur OAEP).
        raise DecryptionError("déchiffrement RSA-OAEP impossible") from exc


def _pss() -> padding.PSS:
    return padding.PSS(
        mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.DIGEST_LENGTH
    )


def rsa_pss_sign(private_key: rsa.RSAPrivateKey, data: bytes) -> bytes:
    return private_key.sign(data, _pss(), hashes.SHA256())


def rsa_pss_verify(public_key: rsa.RSAPublicKey, signature: bytes, data: bytes) -> None:
    try:
        public_key.verify(signature, data, _pss(), hashes.SHA256())
    except (InvalidSignature, ValueError) as exc:
        raise InvalidSignatureError("signature RSA-PSS invalide") from exc


# --------------------------------------------------------------------------- AES-GCM
def aes_gcm_seal(key: bytes, nonce: bytes, plaintext: bytes, aad: bytes) -> bytes:
    return AESGCM(key).encrypt(nonce, plaintext, aad)


def aes_gcm_open(key: bytes, nonce: bytes, ciphertext: bytes, aad: bytes) -> bytes:
    try:
        return AESGCM(key).decrypt(nonce, ciphertext, aad)
    except InvalidTag as exc:
        raise DecryptionError("tag AES-GCM invalide (contenu ou métadonnées altérés)") from exc


# --------------------------------------------------------------------------- ECDHE
def x25519_generate() -> x25519.X25519PrivateKey:
    return x25519.X25519PrivateKey.generate()


def x25519_public_bytes(key: x25519.X25519PrivateKey | x25519.X25519PublicKey) -> bytes:
    if isinstance(key, x25519.X25519PrivateKey):
        key = key.public_key()
    return key.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)


def x25519_exchange(private_key: x25519.X25519PrivateKey, peer_public: bytes) -> bytes:
    if len(peer_public) != X25519_KEY_SIZE:
        raise InvalidPrekeyError("clé publique X25519 de taille invalide")
    try:
        return private_key.exchange(x25519.X25519PublicKey.from_public_bytes(peer_public))
    except ValueError as exc:  # point d'ordre faible -> secret partagé nul
        raise InvalidPrekeyError("échange X25519 invalide") from exc


def _lp(data: bytes) -> bytes:
    return struct.pack(">I", len(data)) + data


def derive_ecdhe_key(
    shared_secret: bytes,
    session_id: bytes,
    sender: str,
    recipient: str,
    prekey_id: bytes,
    ephemeral_public: bytes,
    prekey_public: bytes,
) -> bytes:
    """Dérive la clé AES de session ; tout le contexte est lié via `info`."""
    info = b"securemsg-v1 ecdhe aes-256-gcm" + b"".join(
        _lp(part)
        for part in (
            sender.encode(),
            recipient.encode(),
            prekey_id,
            ephemeral_public,
            prekey_public,
        )
    )
    return HKDF(
        algorithm=hashes.SHA256(), length=AES_KEY_SIZE, salt=session_id, info=info
    ).derive(shared_secret)
