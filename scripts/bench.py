"""Banc d'essai : coût en temps et en taille de RSA-OAEP vs ECDHE, et de la rotation.

Usage : uv run python scripts/bench.py [--bits 3072] [--iters 20] [--out docs/results.md]

Trois mesures :
  A. Établissement d'une session (1er paquet) : expéditeur + destinataire.
  B. Message courant (paquet suivant dans une session) selon la taille du contenu.
  C. Coût total de 100 messages selon la fréquence de rotation des clés.
Les tailles de paquets sont celles du format binaire réel (en-têtes inclus).
"""

from __future__ import annotations

import argparse
import statistics
import time

from securemsg import crypto
from securemsg.client import Client
from securemsg.packet import MODE_ECDHE, MODE_RSA, Packet
from securemsg.relay import RelayServer

MODE_NAMES = {MODE_RSA: "RSA-OAEP", MODE_ECDHE: "ECDHE (X25519)"}


def ms(seconds: float) -> float:
    return seconds * 1000


def setup(mode: int, keys, prekeys: int = 0, **kw):
    relay = RelayServer()
    alice = Client("alice", keys[0], relay, mode=mode, **kw)
    bob = Client("bob", keys[1], relay, mode=mode, **kw)
    left = prekeys
    while left > 0:  # le relais limite le dépôt de prekeys
        n = min(left, 100)
        bob.publish_prekeys(n)
        left -= n
    return relay, alice, bob


def bench_establishment(keys, iters: int):
    rows = []
    for mode in (MODE_RSA, MODE_ECDHE):
        send_t, recv_t, size = [], [], 0
        relay, alice, bob = setup(mode, keys, prekeys=iters if mode == MODE_ECDHE else 0)
        for _ in range(iters):
            alice._out.clear()  # force une nouvelle session
            t0 = time.perf_counter()
            pkt = alice.build_packet("bob", b"x" * 64)
            t1 = time.perf_counter()
            raw = pkt.to_bytes()
            bob.receive_packet(raw)
            t2 = time.perf_counter()
            send_t.append(t1 - t0)
            recv_t.append(t2 - t1)
            size = len(raw)
        rows.append((MODE_NAMES[mode], statistics.median(send_t), statistics.median(recv_t), size))
    return rows


def bench_steady(keys, iters: int):
    rows = []
    for size in (64, 1024, 65536):
        payload = b"x" * size
        for mode in (MODE_RSA, MODE_ECDHE):
            relay, alice, bob = setup(
                mode, keys, prekeys=1, rotate_after_messages=None, rotate_after_seconds=None
            )
            bob.receive_packet(alice.build_packet("bob", b"open").to_bytes())
            send_t, recv_t, wire = [], [], 0
            for _ in range(iters):
                t0 = time.perf_counter()
                pkt = alice.build_packet("bob", payload)
                t1 = time.perf_counter()
                raw = pkt.to_bytes()
                bob.receive_packet(raw)
                t2 = time.perf_counter()
                send_t.append(t1 - t0)
                recv_t.append(t2 - t1)
                wire = len(raw)
            rows.append(
                (size, MODE_NAMES[mode], statistics.median(send_t), statistics.median(recv_t), wire)
            )
    return rows


def bench_rotation(keys, n_messages: int = 100):
    rows = []
    for rot in (None, 100, 10, 1):
        for mode in (MODE_RSA, MODE_ECDHE):
            sessions = 1 if rot is None else -(-n_messages // rot)
            relay, alice, bob = setup(
                mode, keys, prekeys=sessions if mode == MODE_ECDHE else 0,
                rotate_after_messages=rot, rotate_after_seconds=None,
            )  # fmt: skip
            total_bytes = 0
            t0 = time.perf_counter()
            for _ in range(n_messages):
                raw = alice.build_packet("bob", b"x" * 256).to_bytes()
                bob.receive_packet(raw)
                total_bytes += len(raw)
            elapsed = time.perf_counter() - t0
            rows.append((rot or "jamais", MODE_NAMES[mode], elapsed, total_bytes, sessions))
    return rows


def render(bits: int, iters: int, est, steady, rot) -> str:
    out = [f"# Résultats du banc d'essai (RSA-{bits}, médiane sur {iters} itérations)\n"]
    out += [
        "## A. Établissement de session (1er paquet, contenu de 64 o)\n",
        "| Méthode | Expéditeur (ms) | Destinataire (ms) | Taille du paquet (o) |",
        "|---|---:|---:|---:|",
    ]
    out += [f"| {n} | {ms(s):.2f} | {ms(r):.2f} | {sz} |" for n, s, r, sz in est]
    out += [
        "\n## B. Message courant (session déjà établie)\n",
        "| Contenu (o) | Méthode | Chiffrer+signer (ms) | Vérifier+déchiffrer (ms) | Paquet (o) |",
        "|---:|---|---:|---:|---:|",
    ]
    out += [f"| {sz} | {n} | {ms(s):.2f} | {ms(r):.2f} | {w} |" for sz, n, s, r, w in steady]
    out += [
        "\n## C. 100 messages de 256 o selon la fréquence de rotation\n",
        "| Rotation tous les… msg | Méthode | Sessions | Temps total (ms) | Octets transmis |",
        "|---:|---|---:|---:|---:|",
    ]
    out += [f"| {r} | {n} | {s} | {ms(t):.1f} | {b} |" for r, n, t, b, s in rot]
    return "\n".join(out) + "\n"


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--bits", type=int, default=3072)
    ap.add_argument("--iters", type=int, default=20)
    ap.add_argument("--out")
    args = ap.parse_args()
    print(f"Génération de deux clés RSA-{args.bits}…")
    keys = (crypto.generate_rsa_key(args.bits), crypto.generate_rsa_key(args.bits))
    report = render(
        args.bits, args.iters,
        bench_establishment(keys, args.iters),
        bench_steady(keys, args.iters),
        bench_rotation(keys),
    )  # fmt: skip
    print(report)
    if args.out:
        with open(args.out, "w", encoding="utf-8") as fh:
            fh.write(report)


if __name__ == "__main__":
    main()
