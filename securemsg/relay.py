"""Serveur intermédiaire (relais) — non fiable par conception.

Il fait trois choses : annuaire de clés publiques, dépôt de prekeys ECDHE
signées, boîtes aux lettres. Il ne détient aucun secret et ne voit que des
paquets chiffrés et signés. Il lit uniquement le champ « destinataire » pour
router.

Les attributs `wire_log`, `interceptor` et `inject()` servent à modéliser un
attaquant réseau / un relais malveillant dans les tests et la démonstration.
"""

from __future__ import annotations

import threading
from collections import deque
from typing import Callable, Optional

from .crypto import public_key_from_pem, rsa_pss_verify
from .errors import (
    IdentityAlreadyRegisteredError,
    InvalidPrekeyError,
    MalformedPacketError,
    NoPrekeyAvailableError,
    SecureMsgError,
    UnknownIdentityError,
)
from .packet import MAX_NAME_SIZE, Packet, PreKeyBundle

MAX_PREKEYS_PER_USER = 200
MAX_MAILBOX = 10_000


class RelayServer:
    def __init__(
        self, interceptor: Optional[Callable[[bytes], list[bytes]]] = None
    ) -> None:
        self._lock = threading.RLock()
        self._keys: dict[str, bytes] = {}
        self._mail: dict[str, deque[bytes]] = {}
        self._prekeys: dict[str, deque[bytes]] = {}
        self.wire_log: list[bytes] = []
        self.interceptor = interceptor

    # -- annuaire ------------------------------------------------------------
    def register(self, user_id: str, public_key_pem: bytes) -> None:
        if not 0 < len(user_id.encode()) <= MAX_NAME_SIZE:
            raise SecureMsgError("identité invalide")
        try:
            public_key_from_pem(public_key_pem)
        except ValueError as exc:
            raise SecureMsgError(str(exc)) from exc
        with self._lock:
            known = self._keys.get(user_id)
            if known is not None and known != public_key_pem:
                raise IdentityAlreadyRegisteredError(f"« {user_id} » est déjà enregistré")
            self._keys[user_id] = public_key_pem

    def get_public_key(self, user_id: str) -> bytes:
        with self._lock:
            try:
                return self._keys[user_id]
            except KeyError:
                raise UnknownIdentityError(f"identité inconnue : {user_id}") from None

    # -- prekeys ECDHE ---------------------------------------------------------
    def publish_prekeys(self, user_id: str, bundles: list[bytes]) -> None:
        pub = public_key_from_pem(self.get_public_key(user_id))
        parsed = []
        for raw in bundles:
            bundle = PreKeyBundle.from_bytes(raw)
            if bundle.user_id != user_id:
                raise InvalidPrekeyError("prekey publiée pour une autre identité")
            rsa_pss_verify(pub, bundle.signature, bundle.signed_bytes())
            parsed.append(raw)
        with self._lock:
            queue = self._prekeys.setdefault(user_id, deque())
            if len(queue) + len(parsed) > MAX_PREKEYS_PER_USER:
                raise InvalidPrekeyError("trop de prekeys en dépôt")
            queue.extend(parsed)

    def fetch_prekey(self, user_id: str) -> bytes:
        """Retire et renvoie une prekey : chaque prekey n'est servie qu'une fois."""
        with self._lock:
            queue = self._prekeys.get(user_id)
            if not queue:
                raise NoPrekeyAvailableError(f"plus de prekey pour {user_id}")
            return queue.popleft()

    def prekey_count(self, user_id: str) -> int:
        with self._lock:
            return len(self._prekeys.get(user_id, ()))

    # -- messages --------------------------------------------------------------
    def send(self, raw: bytes) -> None:
        Packet.from_bytes(raw)  # rejette ce qui n'est pas un paquet bien formé
        with self._lock:
            self.wire_log.append(raw)
            deliveries = self.interceptor(raw) if self.interceptor else [raw]
            for item in deliveries:
                self.inject(item)

    def inject(self, raw: bytes) -> None:
        """Dépose un paquet dans la boîte du destinataire (attaquant actif)."""
        try:
            recipient = Packet.from_bytes(raw).recipient
        except MalformedPacketError:
            return
        with self._lock:
            box = self._mail.setdefault(recipient, deque())
            if len(box) >= MAX_MAILBOX:
                raise SecureMsgError("boîte aux lettres pleine")
            box.append(raw)

    def fetch(self, user_id: str) -> list[bytes]:
        with self._lock:
            box = self._mail.get(user_id)
            if not box:
                return []
            items = list(box)
            box.clear()
            return items
