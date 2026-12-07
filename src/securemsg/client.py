"""Client de messagerie sécurisée : envoi, réception, sessions, rotation, rejeu.

Vue d'ensemble d'une session (un sens de communication, Alice -> Bob) ::

    session_id  : 16 octets aléatoires, choisis par l'expéditeur
    clé AES-256 : établie dans le 1er paquet (RSA-OAEP *ou* ECDHE)
    compteur    : 0, 1, 2, ... (un par message) ; nonce GCM = 0^32 || compteur
    rotation    : après N messages ou T secondes, nouvelle session = nouvelle clé

Vérifications du destinataire, dans l'ordre (rien n'est déchiffré avant la fin
des vérifications peu coûteuses, et l'état anti-rejeu n'est modifié qu'après un
déchiffrement réussi) ::

    1. format  2. destinataire  3. signature RSA-PSS  4. fraîcheur (horodatage)
    5. nonce   6. session / dérivation de clé  7. fenêtre anti-rejeu
    8. déchiffrement AES-GCM (AAD = en-tête)  9. validation de l'état
"""

from __future__ import annotations

import os
import time
from dataclasses import dataclass
from typing import Callable, Optional

from cryptography.hazmat.primitives.asymmetric import rsa, x25519

from . import crypto
from .errors import (
    DecryptionError,
    InvalidPrekeyError,
    KeyChangedError,
    MalformedPacketError,
    SecureMsgError,
    StalePacketError,
    UnknownSessionError,
    WrongRecipientError,
)
from .packet import (
    MODE_ECDHE,
    MODE_RSA,
    PREKEY_ID_SIZE,
    SESSION_ID_SIZE,
    Packet,
    PreKeyBundle,
    ecdhe_key_material,
    parse_ecdhe_key_material,
)
from .relay import RelayServer
from .replay import ReplayWindow

MAX_COUNTER = (1 << 32) - 1


def _now_ms() -> int:
    return time.time_ns() // 1_000_000


def _nonce_for(counter: int) -> bytes:
    # Sûr car chaque session a sa propre clé AES : (clé, nonce) n'est jamais réutilisé.
    return b"\x00" * 4 + counter.to_bytes(8, "big")


@dataclass
class ReceivedMessage:
    sender: str
    plaintext: bytes
    counter: int
    session_id: bytes
    timestamp_ms: int
    packet_size: int


@dataclass
class _OutSession:
    session_id: bytes
    key: bytes
    mode: int
    key_material: bytes
    created_ms: int
    counter: int = 0
    announced: bool = False  # key_material déjà envoyé ?


@dataclass
class _InSession:
    session_id: bytes
    peer: str
    mode: int
    key: Optional[bytes]  # None = session retirée (clé effacée)
    window: ReplayWindow


class Client:
    def __init__(
        self,
        user_id: str,
        private_key: rsa.RSAPrivateKey,
        relay: RelayServer,
        *,
        mode: int = MODE_RSA,
        rotate_after_messages: Optional[int] = 100,
        rotate_after_seconds: Optional[float] = 3600,
        max_skew_seconds: float = 300,
        replay_window: int = 64,
        clock: Callable[[], int] = _now_ms,
        register: bool = True,
    ) -> None:
        if mode not in (MODE_RSA, MODE_ECDHE):
            raise ValueError("mode invalide")
        self.user_id = user_id
        self._priv = private_key
        self._pub = private_key.public_key()
        self._pub_pem = crypto.public_key_to_pem(self._pub)
        self.relay = relay
        self.mode = mode
        self.rotate_after_messages = rotate_after_messages
        self.rotate_after_seconds = rotate_after_seconds
        self.max_skew_ms = int(max_skew_seconds * 1000)
        self.replay_window_size = replay_window
        self._clock = clock

        self._contacts: dict[str, bytes] = {}  # identité -> clé publique PEM épinglée
        self._out: dict[str, _OutSession] = {}
        self._in: dict[tuple[str, bytes], _InSession] = {}
        self._latest_in: dict[str, tuple[str, bytes]] = {}
        self._prekeys: dict[bytes, x25519.X25519PrivateKey] = {}

        if register:
            relay.register(user_id, self._pub_pem)

    # ------------------------------------------------------------- identités
    @property
    def fingerprint(self) -> str:
        return crypto.fingerprint(self._pub)

    def pin_contact(self, user_id: str, public_key_pem: bytes) -> None:
        """Épingle une clé obtenue hors bande (empreinte vérifiée en personne)."""
        self._contacts[user_id] = public_key_pem

    def forget_contact(self, user_id: str) -> None:
        self._contacts.pop(user_id, None)

    def _peer_key(self, user_id: str, refresh: bool = False):
        """TOFU : épingle la clé à la 1re utilisation, détecte tout changement ensuite."""
        pinned = self._contacts.get(user_id)
        if pinned is None or refresh:
            current = self.relay.get_public_key(user_id)
            if pinned is None:
                self._contacts[user_id] = pinned = current
            elif current != pinned:
                raise KeyChangedError(
                    f"la clé publique de « {user_id} » a changé : substitution possible"
                )
        return crypto.public_key_from_pem(pinned)

    # --------------------------------------------------------------- prekeys
    def publish_prekeys(self, count: int = 20) -> None:
        """Génère `count` clés X25519 à usage unique, signées par notre clé RSA."""
        bundles = []
        for _ in range(count):
            priv = crypto.x25519_generate()
            bundle = PreKeyBundle(
                self.user_id, os.urandom(PREKEY_ID_SIZE),
                crypto.x25519_public_bytes(priv), self._clock(),
            )  # fmt: skip
            sig = crypto.rsa_pss_sign(self._priv, bundle.signed_bytes())
            self._prekeys[bundle.prekey_id] = priv
            bundles.append(
                PreKeyBundle(
                    bundle.user_id, bundle.prekey_id, bundle.public_key,
                    bundle.created_ms, sig,
                ).to_bytes()
            )  # fmt: skip
        self.relay.publish_prekeys(self.user_id, bundles)

    # ----------------------------------------------------------------- envoi
    def _needs_rotation(self, s: _OutSession) -> bool:
        if s.counter >= MAX_COUNTER:
            return True
        if self.rotate_after_messages is not None and s.counter >= self.rotate_after_messages:
            return True
        if self.rotate_after_seconds is not None:
            return self._clock() - s.created_ms >= self.rotate_after_seconds * 1000
        return False

    def _new_out_session(self, recipient: str) -> _OutSession:
        peer_pub = self._peer_key(recipient, refresh=True)
        session_id = os.urandom(SESSION_ID_SIZE)
        now = self._clock()
        if self.mode == MODE_RSA:
            key = os.urandom(crypto.AES_KEY_SIZE)
            material = crypto.rsa_oaep_wrap(peer_pub, key, session_id)
        else:
            bundle = PreKeyBundle.from_bytes(self.relay.fetch_prekey(recipient))
            if bundle.user_id != recipient:
                raise InvalidPrekeyError("prekey destinée à une autre identité")
            crypto.rsa_pss_verify(peer_pub, bundle.signature, bundle.signed_bytes())
            eph = crypto.x25519_generate()
            eph_pub = crypto.x25519_public_bytes(eph)
            shared = crypto.x25519_exchange(eph, bundle.public_key)
            key = crypto.derive_ecdhe_key(
                shared, session_id, self.user_id, recipient,
                bundle.prekey_id, eph_pub, bundle.public_key,
            )  # fmt: skip
            material = ecdhe_key_material(bundle.prekey_id, eph_pub)
            del eph, shared  # la clé éphémère n'est jamais conservée
        return _OutSession(session_id, key, self.mode, material, now)

    def build_packet(self, recipient: str, plaintext: bytes) -> Packet:
        """Construit (sans l'envoyer) le paquet chiffré et signé."""
        session = self._out.get(recipient)
        if session is None or self._needs_rotation(session):
            session = self._out[recipient] = self._new_out_session(recipient)
        counter = session.counter
        material = b"" if session.announced else session.key_material
        unsigned = Packet(
            session.mode, self.user_id, recipient, session.session_id, counter,
            self._clock(), material, _nonce_for(counter), b"",
        )  # fmt: skip
        ciphertext = crypto.aes_gcm_seal(
            session.key, unsigned.nonce, plaintext, unsigned.aad()
        )
        body = Packet(
            unsigned.mode, unsigned.sender, unsigned.recipient, unsigned.session_id,
            unsigned.counter, unsigned.timestamp_ms, unsigned.key_material,
            unsigned.nonce, ciphertext,
        )  # fmt: skip
        signature = crypto.rsa_pss_sign(self._priv, body.signed_bytes())
        session.counter += 1
        session.announced = True
        return Packet(
            body.mode, body.sender, body.recipient, body.session_id, body.counter,
            body.timestamp_ms, body.key_material, body.nonce, body.ciphertext, signature,
        )  # fmt: skip

    def send_message(self, recipient: str, plaintext: bytes | str) -> Packet:
        if isinstance(plaintext, str):
            plaintext = plaintext.encode()
        packet = self.build_packet(recipient, plaintext)
        self.relay.send(packet.to_bytes())
        return packet

    # ----------------------------------------------------------- réception
    def receive_packet(self, raw: bytes) -> ReceivedMessage:
        packet = Packet.from_bytes(raw)  # 1. format
        if packet.recipient != self.user_id:  # 2. destinataire
            raise WrongRecipientError(
                f"paquet destiné à « {packet.recipient} », pas à « {self.user_id} »"
            )
        if packet.sender == self.user_id:
            raise WrongRecipientError("paquet réfléchi : expéditeur == destinataire")

        peer_pub = self._peer_key(packet.sender)  # 3. signature
        crypto.rsa_pss_verify(peer_pub, packet.signature, packet.signed_bytes())

        skew = abs(self._clock() - packet.timestamp_ms)  # 4. fraîcheur
        if skew > self.max_skew_ms:
            raise StalePacketError(
                f"horodatage hors fenêtre ({skew / 1000:.1f}s > {self.max_skew_ms / 1000:.1f}s)"
            )
        if packet.nonce != _nonce_for(packet.counter):  # 5. nonce
            raise MalformedPacketError("nonce incohérent avec le compteur")

        sid = (packet.sender, packet.session_id)  # 6. session
        session = self._in.get(sid)
        pending_prekey: Optional[bytes] = None
        if session is None:
            if not packet.key_material:
                raise UnknownSessionError("session inconnue (paquet d'ouverture manquant)")
            key, pending_prekey = self._establish(packet)
            session = _InSession(
                packet.session_id, packet.sender, packet.mode, key,
                ReplayWindow(self.replay_window_size),
            )  # fmt: skip
        elif packet.mode != session.mode:
            raise MalformedPacketError("mode différent de celui de la session")

        session.window.check(packet.counter)  # 7. anti-rejeu
        if session.key is None:
            raise UnknownSessionError("session retirée par la rotation (clé effacée)")

        plaintext = crypto.aes_gcm_open(  # 8. déchiffrement
            session.key, packet.nonce, packet.ciphertext, packet.aad()
        )

        session.window.commit(packet.counter)  # 9. validation de l'état
        if sid not in self._in:
            self._in[sid] = session
            self._retire_previous(packet.sender, sid)
            if pending_prekey is not None:
                self._prekeys.pop(pending_prekey, None)  # usage unique -> FS
        return ReceivedMessage(
            packet.sender, plaintext, packet.counter, packet.session_id,
            packet.timestamp_ms, len(raw),
        )  # fmt: skip

    def _establish(self, packet: Packet) -> tuple[bytes, Optional[bytes]]:
        """Retrouve la clé AES de session ; renvoie (clé, prekey_id à consommer)."""
        if packet.mode == MODE_RSA:
            key = crypto.rsa_oaep_unwrap(self._priv, packet.key_material, packet.session_id)
            if len(key) != crypto.AES_KEY_SIZE:
                raise DecryptionError("clé de session de taille invalide")
            return key, None
        prekey_id, eph_pub = parse_ecdhe_key_material(packet.key_material)
        priv = self._prekeys.get(prekey_id)
        if priv is None:
            raise InvalidPrekeyError("prekey inconnue ou déjà consommée")
        shared = crypto.x25519_exchange(priv, eph_pub)
        key = crypto.derive_ecdhe_key(
            shared, packet.session_id, packet.sender, self.user_id,
            prekey_id, eph_pub, crypto.x25519_public_bytes(priv),
        )  # fmt: skip
        return key, prekey_id

    def _retire_previous(self, peer: str, new_sid: tuple[str, bytes]) -> None:
        """Efface la clé de l'ancienne session (la fenêtre anti-rejeu est conservée)."""
        old = self._latest_in.get(peer)
        if old is not None and old != new_sid and old in self._in:
            self._in[old].key = None
        self._latest_in[peer] = new_sid

    def poll(self) -> tuple[list[ReceivedMessage], list[tuple[bytes, SecureMsgError]]]:
        """Relève la boîte aux lettres. Renvoie (messages valides, paquets rejetés)."""
        accepted: list[ReceivedMessage] = []
        rejected: list[tuple[bytes, SecureMsgError]] = []
        for raw in self.relay.fetch(self.user_id):
            try:
                accepted.append(self.receive_packet(raw))
            except SecureMsgError as exc:
                rejected.append((raw, exc))
            except ValueError as exc:  # entrée malformée non prévue : jamais de crash
                rejected.append((raw, MalformedPacketError(str(exc))))
        return accepted, rejected

    # ----------------------------------------------------------- utilitaires
    def current_session_id(self, recipient: str) -> Optional[bytes]:
        s = self._out.get(recipient)
        return s.session_id if s else None

