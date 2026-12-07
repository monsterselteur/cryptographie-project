"""Format binaire des paquets et des « prekeys » signées.

Paquet (tous les entiers en gros-boutiste, `lp(x)` = longueur u32 + x) ::

    "SMSG" | version u8 | mode u8 | lp(expéditeur) | lp(destinataire)
           | session_id[16] | compteur u64 | horodatage_ms u64      <- en-tête
           | lp(key_material) | lp(nonce[12]) | lp(ciphertext) | lp(signature)

* `key_material` n'est présent que dans le 1er paquet d'une session :
    - mode RSA   : clé AES chiffrée par RSA-OAEP ;
    - mode ECDHE : prekey_id[16] | clé publique éphémère X25519[32].
* Signature RSA-PSS : sur `SIG_DOMAIN | en-tête | key_material | nonce | ciphertext`.
* AAD AES-GCM       : `AAD_DOMAIN | en-tête | key_material`.
  Les métadonnées (qui, à qui, session, compteur, date) sont donc liées au
  chiffrement *et* à la signature.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass

from .crypto import GCM_NONCE_SIZE, X25519_KEY_SIZE
from .errors import MalformedPacketError

MAGIC = b"SMSG"
PREKEY_MAGIC = b"SPKB"
VERSION = 1
MODE_RSA = 1
MODE_ECDHE = 2
SESSION_ID_SIZE = 16
PREKEY_ID_SIZE = 16
GCM_TAG_SIZE = 16
MAX_PACKET_SIZE = 1 << 20
MAX_NAME_SIZE = 255

SIG_DOMAIN = b"SECUREMSG-PACKET-SIG-v1\x00"
AAD_DOMAIN = b"SECUREMSG-PACKET-AAD-v1\x00"
PREKEY_SIG_DOMAIN = b"SECUREMSG-PREKEY-SIG-v1\x00"


def lp(data: bytes) -> bytes:
    return struct.pack(">I", len(data)) + data


class _Reader:
    def __init__(self, data: bytes) -> None:
        if len(data) > MAX_PACKET_SIZE:
            raise MalformedPacketError("paquet trop grand")
        self._data = data
        self._pos = 0

    def take(self, n: int) -> bytes:
        if n < 0 or self._pos + n > len(self._data):
            raise MalformedPacketError("paquet tronqué")
        chunk = self._data[self._pos : self._pos + n]
        self._pos += n
        return chunk

    def unpack(self, fmt: str) -> tuple:
        return struct.unpack(fmt, self.take(struct.calcsize(fmt)))

    def lp(self) -> bytes:
        (n,) = self.unpack(">I")
        return self.take(n)

    def name(self) -> str:
        raw = self.lp()
        if not 0 < len(raw) <= MAX_NAME_SIZE:
            raise MalformedPacketError("identité de taille invalide")
        try:
            return raw.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise MalformedPacketError("identité non UTF-8") from exc

    def finish(self) -> None:
        if self._pos != len(self._data):
            raise MalformedPacketError("octets superflus à la fin du paquet")


def _encode_name(name: str) -> bytes:
    raw = name.encode("utf-8")
    if not 0 < len(raw) <= MAX_NAME_SIZE:
        raise ValueError("identité vide ou trop longue")
    return lp(raw)


@dataclass(frozen=True)
class Packet:
    mode: int
    sender: str
    recipient: str
    session_id: bytes
    counter: int
    timestamp_ms: int
    key_material: bytes
    nonce: bytes
    ciphertext: bytes
    signature: bytes = b""

    # -- parties canoniques ------------------------------------------------
    def header_bytes(self) -> bytes:
        return (
            struct.pack(">BB", VERSION, self.mode)
            + _encode_name(self.sender)
            + _encode_name(self.recipient)
            + self.session_id
            + struct.pack(">QQ", self.counter, self.timestamp_ms)
        )

    def aad(self) -> bytes:
        return AAD_DOMAIN + self.header_bytes() + lp(self.key_material)

    def signed_bytes(self) -> bytes:
        return (
            SIG_DOMAIN
            + self.header_bytes()
            + lp(self.key_material)
            + lp(self.nonce)
            + lp(self.ciphertext)
        )

    # -- (dé)sérialisation -------------------------------------------------
    def to_bytes(self) -> bytes:
        return (
            MAGIC
            + self.header_bytes()
            + lp(self.key_material)
            + lp(self.nonce)
            + lp(self.ciphertext)
            + lp(self.signature)
        )

    @classmethod
    def from_bytes(cls, data: bytes) -> "Packet":
        r = _Reader(data)
        if r.take(len(MAGIC)) != MAGIC:
            raise MalformedPacketError("magic invalide")
        version, mode = r.unpack(">BB")
        if version != VERSION:
            raise MalformedPacketError(f"version {version} non supportée")
        if mode not in (MODE_RSA, MODE_ECDHE):
            raise MalformedPacketError(f"mode {mode} inconnu")
        sender = r.name()
        recipient = r.name()
        session_id = r.take(SESSION_ID_SIZE)
        counter, timestamp_ms = r.unpack(">QQ")
        key_material = r.lp()
        nonce = r.lp()
        ciphertext = r.lp()
        signature = r.lp()
        r.finish()
        if len(nonce) != GCM_NONCE_SIZE:
            raise MalformedPacketError("nonce de taille invalide")
        if len(ciphertext) < GCM_TAG_SIZE:
            raise MalformedPacketError("ciphertext trop court")
        if not signature:
            raise MalformedPacketError("signature absente")
        return cls(
            mode, sender, recipient, session_id, counter, timestamp_ms,
            key_material, nonce, ciphertext, signature,
        )  # fmt: skip

    @property
    def size(self) -> int:
        return len(self.to_bytes())


def ecdhe_key_material(prekey_id: bytes, ephemeral_public: bytes) -> bytes:
    return prekey_id + ephemeral_public


def parse_ecdhe_key_material(material: bytes) -> tuple[bytes, bytes]:
    if len(material) != PREKEY_ID_SIZE + X25519_KEY_SIZE:
        raise MalformedPacketError("key_material ECDHE de taille invalide")
    return material[:PREKEY_ID_SIZE], material[PREKEY_ID_SIZE:]


@dataclass(frozen=True)
class PreKeyBundle:
    """Clé publique X25519 à usage unique, signée par l'identité RSA du destinataire."""

    user_id: str
    prekey_id: bytes
    public_key: bytes
    created_ms: int
    signature: bytes = b""

    def signed_bytes(self) -> bytes:
        return (
            PREKEY_SIG_DOMAIN
            + _encode_name(self.user_id)
            + self.prekey_id
            + self.public_key
            + struct.pack(">Q", self.created_ms)
        )

    def to_bytes(self) -> bytes:
        return (
            PREKEY_MAGIC
            + _encode_name(self.user_id)
            + self.prekey_id
            + self.public_key
            + struct.pack(">Q", self.created_ms)
            + lp(self.signature)
        )

    @classmethod
    def from_bytes(cls, data: bytes) -> "PreKeyBundle":
        r = _Reader(data)
        if r.take(len(PREKEY_MAGIC)) != PREKEY_MAGIC:
            raise MalformedPacketError("magic de prekey invalide")
        user_id = r.name()
        prekey_id = r.take(PREKEY_ID_SIZE)
        public_key = r.take(X25519_KEY_SIZE)
        (created_ms,) = r.unpack(">Q")
        signature = r.lp()
        r.finish()
        return cls(user_id, prekey_id, public_key, created_ms, signature)
