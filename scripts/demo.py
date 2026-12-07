"""Démonstration commentée : fonctionnement normal puis attaques.

Usage : uv run python scripts/demo.py
"""

from __future__ import annotations

import dataclasses

from securemsg import crypto
from securemsg.client import Client
from securemsg.errors import SecureMsgError
from securemsg.packet import MODE_ECDHE, MODE_RSA, Packet
from securemsg.relay import RelayServer


def title(text: str) -> None:
    print(f"\n{'=' * 70}\n{text}\n{'=' * 70}")


def attempt(label: str, client: Client, raw: bytes) -> None:
    try:
        msg = client.receive_packet(raw)
        print(f"  [ACCEPTÉ ] {label}: {msg.plaintext!r}")
    except SecureMsgError as exc:
        print(f"  [REJETÉ  ] {label}: {type(exc).__name__} — {exc}")


def main() -> None:
    print("Génération des clés RSA-2048 (3072 recommandé en production)…")
    keys = {n: crypto.generate_rsa_key(2048) for n in ("alice", "bob", "mallory")}

    relay = RelayServer()
    alice = Client("alice", keys["alice"], relay, rotate_after_messages=3)
    bob = Client("bob", keys["bob"], relay)
    mallory = Client("mallory", keys["mallory"], relay)

    title("1. Échange normal (RSA-OAEP + AES-GCM + RSA-PSS)")
    print(f"  Empreinte de Bob : {bob.fingerprint[:32]}…")
    for text in ("Salut Bob !", "Rendez-vous à 14h", "Apporte les documents"):
        alice.send_message("bob", text)
    got, rejected = bob.poll()
    for m in got:
        print(f"  Bob a reçu (compteur {m.counter}): {m.plaintext.decode()}")
    print(f"  Ce que le relais voit (début du 1er paquet): {relay.wire_log[0][:48].hex()}…")

    title("2. ATTAQUE PAR REJEU : Mallory retransmet un paquet intercepté")
    captured = relay.wire_log[1]
    relay.inject(captured)
    relay.inject(captured)
    got, rejected = bob.poll()
    print(f"  Messages acceptés : {len(got)} ; rejetés : {len(rejected)}")
    for _, exc in rejected:
        print(f"    -> {type(exc).__name__}: {exc}")

    title("3. FALSIFICATION : un octet du chiffré est modifié")
    alice.send_message("bob", "Virement de 100 $")
    raw = bytearray(relay.wire_log[-1])
    relay.fetch("bob")
    raw[-300] ^= 0x01
    attempt("paquet altéré", bob, bytes(raw))

    title("4. FALSIFICATION DES MÉTADONNÉES : le compteur est modifié")
    alice.send_message("bob", "Message de test")
    pkt = Packet.from_bytes(relay.wire_log[-1])
    relay.fetch("bob")
    attempt("compteur modifié", bob, dataclasses.replace(pkt, counter=pkt.counter + 9).to_bytes())

    title("5. USURPATION : Mallory se fait passer pour Alice")
    mallory.pin_contact("bob", relay.get_public_key("bob"))
    forged = dataclasses.replace(
        mallory.build_packet("bob", b"Ici Alice, envoie l'argent"), sender="alice"
    )
    attempt("paquet usurpé", bob, forged.to_bytes())

    title("6. REDIRECTION : le relais livre à Mallory un paquet destiné à Bob")
    alice.send_message("bob", "Pour Bob seulement")
    attempt("paquet pour Bob lu par Mallory", mallory, relay.wire_log[-1])

    title("7. ROTATION : une nouvelle clé de session tous les 3 messages")
    ids = {Packet.from_bytes(r).session_id.hex()[:8] for r in relay.wire_log}
    print(f"  {len(relay.wire_log)} paquets envoyés sous {len(ids)} sessions distinctes: {sorted(ids)}")

    title("8. CONFIDENTIALITÉ PERSISTANTE : mode ECDHE")
    relay2 = RelayServer()
    a2 = Client("alice", keys["alice"], relay2, mode=MODE_ECDHE)
    b2 = Client("bob", keys["bob"], relay2, mode=MODE_ECDHE)
    b2.publish_prekeys(5)
    a2.send_message("bob", "Message protégé par ECDHE")
    print(f"  Bob déchiffre : {b2.poll()[0][0].plaintext.decode()!r}")
    p = Packet.from_bytes(relay2.wire_log[0])
    print(f"  Prekey utilisée encore connue de Bob ? {p.key_material[:16] in b2._prekeys}")
    print("  -> vol ultérieur de la clé RSA de Bob : les anciens messages restent illisibles.")
    print("  (même avec la clé RSA, il faudrait la clé X25519 de la prekey, déjà effacée)")

    title("9. Comparaison avec RSA-OAEP : la clé RSA de Bob suffit à tout relire")
    p = Packet.from_bytes(relay.wire_log[0])  # 1er paquet de la section 1
    key = crypto.rsa_oaep_unwrap(keys["bob"], p.key_material, p.session_id)
    print(f"  Clé AES retrouvée : {key.hex()[:16]}… -> "
          f"{crypto.aes_gcm_open(key, p.nonce, p.ciphertext, p.aad())!r}")
    print("  (c'est précisément ce que l'extension ECDHE empêche)")


if __name__ == "__main__":
    main()
