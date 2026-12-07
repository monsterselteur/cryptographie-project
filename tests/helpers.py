"""Utilitaires de test : clés RSA 2048 en cache (génération lente) et horloge simulée."""

from __future__ import annotations

from functools import lru_cache

from securemsg import crypto
from securemsg.client import Client
from securemsg.packet import MODE_RSA
from securemsg.relay import RelayServer


@lru_cache(maxsize=None)
def rsa_key(name: str):
    return crypto.generate_rsa_key(2048)


class FakeClock:
    def __init__(self, start_ms: int = 1_800_000_000_000) -> None:
        self.now = start_ms

    def __call__(self) -> int:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += int(seconds * 1000)


def make_world(mode: int = MODE_RSA, names=("alice", "bob"), **client_kwargs):
    """Crée un relais, une horloge partagée et un client par nom."""
    clock = FakeClock()
    relay = RelayServer()
    clients = {
        n: Client(n, rsa_key(n), relay, mode=mode, clock=clock, **client_kwargs)
        for n in names
    }
    return relay, clock, clients
