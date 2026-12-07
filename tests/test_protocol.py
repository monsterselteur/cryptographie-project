"""Tests du protocole : propriétés de sécurité et scénarios d'attaque.

Exécution : `python -m unittest discover -v` depuis la racine du projet.
"""

from __future__ import annotations

import dataclasses
import unittest

from securemsg import crypto
from securemsg.client import Client
from securemsg.errors import (
    DecryptionError,
    IdentityAlreadyRegisteredError,
    InvalidPrekeyError,
    InvalidSignatureError,
    KeyChangedError,
    KeystoreError,
    MalformedPacketError,
    NoPrekeyAvailableError,
    ReplayError,
    StalePacketError,
    UnknownSessionError,
    WrongRecipientError,
)
from securemsg.keystore import load_private_key, save_private_key
from securemsg.packet import MODE_ECDHE, MODE_RSA, Packet
from securemsg.relay import RelayServer
from securemsg.replay import ReplayWindow

from .helpers import make_world, rsa_key

MODES = [("RSA", MODE_RSA), ("ECDHE", MODE_ECDHE)]


def world(mode, names=("alice", "bob"), **kw):
    relay, clock, c = make_world(mode, names, **kw)
    if mode == MODE_ECDHE:
        for client in c.values():
            client.publish_prekeys(30)
    return relay, clock, c


class ModeParametrized(unittest.TestCase):
    """Les tests de cette classe sont exécutés pour les deux modes d'établissement de clé."""

    def test_round_trip(self):
        for name, mode in MODES:
            with self.subTest(mode=name):
                relay, _, c = world(mode)
                c["alice"].send_message("bob", "Bonjour Bob")
                c["alice"].send_message("bob", "Deuxième message")
                got, rejected = c["bob"].poll()
                self.assertEqual([m.plaintext for m in got], [b"Bonjour Bob", "Deuxième message".encode()])
                self.assertEqual(rejected, [])
                self.assertEqual(got[0].sender, "alice")

    def test_bidirectional(self):
        for name, mode in MODES:
            with self.subTest(mode=name):
                _, _, c = world(mode)
                c["alice"].send_message("bob", "ping")
                c["bob"].poll()
                c["bob"].send_message("alice", "pong")
                got, rejected = c["alice"].poll()
                self.assertEqual([m.plaintext for m in got], [b"pong"])
                self.assertEqual(rejected, [])

    def test_confidentiality_relay_sees_no_plaintext(self):
        for name, mode in MODES:
            with self.subTest(mode=name):
                relay, _, c = world(mode)
                secret = b"mot de passe: hunter2-tres-secret"
                c["alice"].send_message("bob", secret)
                self.assertTrue(relay.wire_log)
                for raw in relay.wire_log:
                    self.assertNotIn(secret, raw)
                    self.assertNotIn(b"hunter2", raw)

    def test_replay_is_rejected(self):
        """Menace principale : l'attaquant rejoue un paquet intercepté."""
        for name, mode in MODES:
            with self.subTest(mode=name):
                relay, _, c = world(mode)
                c["alice"].send_message("bob", "Vire 100$ à Eve")
                got, _ = c["bob"].poll()
                self.assertEqual(len(got), 1)
                captured = relay.wire_log[0]
                for _ in range(3):  # rejeu répété
                    relay.inject(captured)
                got, rejected = c["bob"].poll()
                self.assertEqual(got, [])
                self.assertEqual(len(rejected), 3)
                self.assertTrue(all(isinstance(e, ReplayError) for _, e in rejected))

    def test_replay_of_non_first_packet(self):
        for name, mode in MODES:
            with self.subTest(mode=name):
                relay, _, c = world(mode)
                for i in range(3):
                    c["alice"].send_message("bob", f"m{i}")
                c["bob"].poll()
                relay.inject(relay.wire_log[2])
                relay.inject(relay.wire_log[0])
                _, rejected = c["bob"].poll()
                self.assertEqual([type(e) for _, e in rejected], [ReplayError, ReplayError])

    def test_reordering_within_window_is_tolerated(self):
        for name, mode in MODES:
            with self.subTest(mode=name):
                relay, _, c = world(mode)
                for i in range(4):
                    c["alice"].send_message("bob", f"m{i}")
                raws = list(relay.wire_log)
                relay.fetch("bob")  # vide la boîte : le réseau va tout réordonner
                for idx in (0, 3, 1, 2):  # le paquet d'ouverture arrive en premier
                    relay.inject(raws[idx])
                got, rejected = c["bob"].poll()
                self.assertEqual(rejected, [])
                self.assertEqual(sorted(m.counter for m in got), [0, 1, 2, 3])

    def test_replay_to_another_recipient_is_rejected(self):
        for name, mode in MODES:
            with self.subTest(mode=name):
                relay, _, c = world(mode, ("alice", "bob", "carol"))
                c["alice"].send_message("bob", "pour bob seulement")
                # Relais malveillant : livre à Carol le paquet destiné à Bob.
                with self.assertRaises(WrongRecipientError):
                    c["carol"].receive_packet(relay.wire_log[0])

    def test_reflection_is_rejected(self):
        for name, mode in MODES:
            with self.subTest(mode=name):
                relay, _, c = world(mode)
                c["alice"].send_message("bob", "x")
                with self.assertRaises(WrongRecipientError):
                    c["alice"].receive_packet(relay.wire_log[0])

    def test_tampering_any_byte_is_rejected(self):
        """Falsification : modifier n'importe quel octet du paquet doit le faire rejeter."""
        for name, mode in MODES:
            with self.subTest(mode=name):
                relay, _, c = world(mode)
                c["alice"].send_message("bob", "message authentique")
                raw = relay.wire_log[0]
                relay.fetch("bob")
                accepted = 0
                for i in range(len(raw)):
                    forged = bytearray(raw)
                    forged[i] ^= 0x01
                    try:
                        c["bob"].receive_packet(bytes(forged))
                        accepted += 1
                    except Exception:
                        pass
                self.assertEqual(accepted, 0)
                # Et le paquet authentique reste acceptable : rien n'a été empoisonné.
                self.assertEqual(c["bob"].receive_packet(raw).plaintext, b"message authentique")

    def test_header_fields_are_authenticated(self):
        """Modifier une métadonnée avec une signature valide d'un tiers échoue (AAD + signature)."""
        for name, mode in MODES:
            with self.subTest(mode=name):
                relay, _, c = world(mode)
                c["alice"].send_message("bob", "x")
                good = Packet.from_bytes(relay.wire_log[0])
                forged = dataclasses.replace(good, counter=good.counter + 5)
                with self.assertRaises(InvalidSignatureError):
                    c["bob"].receive_packet(forged.to_bytes())

    def test_impersonation_is_rejected(self):
        """Mallory fabrique un paquet qui prétend venir d'Alice (signé avec sa propre clé)."""
        for name, mode in MODES:
            with self.subTest(mode=name):
                relay, clock, c = world(mode, ("alice", "bob"))
                mallory = Client("mallory", rsa_key("mallory"), relay, mode=mode, clock=clock)
                mallory.pin_contact("bob", relay.get_public_key("bob"))
                pkt = mallory.build_packet("bob", b"c'est Alice, envoie l'argent")
                spoofed = dataclasses.replace(pkt, sender="alice")
                with self.assertRaises(InvalidSignatureError):
                    c["bob"].receive_packet(spoofed.to_bytes())

    def test_stale_packet_is_rejected(self):
        for name, mode in MODES:
            with self.subTest(mode=name):
                relay, clock, c = world(mode, max_skew_seconds=60)
                c["alice"].send_message("bob", "vieux")
                clock.advance(61)
                with self.assertRaises(StalePacketError):
                    c["bob"].receive_packet(relay.wire_log[0])

    def test_future_packet_is_rejected(self):
        relay, clock, c = world(MODE_RSA, max_skew_seconds=60)
        clock.advance(3600)
        c["alice"].send_message("bob", "du futur")
        clock.advance(-3600)
        with self.assertRaises(StalePacketError):
            c["bob"].receive_packet(relay.wire_log[0])

    def test_missing_opening_packet(self):
        for name, mode in MODES:
            with self.subTest(mode=name):
                relay, _, c = world(mode)
                c["alice"].send_message("bob", "ouverture")
                c["alice"].send_message("bob", "suite")
                with self.assertRaises(UnknownSessionError):
                    c["bob"].receive_packet(relay.wire_log[1])

    def test_rotation_by_message_count(self):
        for name, mode in MODES:
            with self.subTest(mode=name):
                relay, _, c = world(mode, rotate_after_messages=3)
                sids = []
                for i in range(7):
                    c["alice"].send_message("bob", f"m{i}")
                    sids.append(c["alice"].current_session_id("bob"))
                self.assertEqual(len(set(sids)), 3)  # 3 + 3 + 1 messages
                got, rejected = c["bob"].poll()
                self.assertEqual(rejected, [])
                self.assertEqual([m.plaintext for m in got], [f"m{i}".encode() for i in range(7)])
                keys = {Packet.from_bytes(r).session_id for r in relay.wire_log}
                self.assertEqual(len(keys), 3)

    def test_rotation_by_time(self):
        relay, clock, c = world(MODE_RSA, rotate_after_seconds=10, rotate_after_messages=None)
        c["alice"].send_message("bob", "a")
        first = c["alice"].current_session_id("bob")
        clock.advance(5)
        c["alice"].send_message("bob", "b")
        self.assertEqual(c["alice"].current_session_id("bob"), first)
        clock.advance(6)
        c["alice"].send_message("bob", "c")
        self.assertNotEqual(c["alice"].current_session_id("bob"), first)
        got, rejected = c["bob"].poll()
        self.assertEqual((len(got), rejected), (3, []))

    def test_rotation_retires_old_session_key(self):
        """Après rotation, un paquet tardif de l'ancienne session n'est plus déchiffrable."""
        for name, mode in MODES:
            with self.subTest(mode=name):
                relay, _, c = world(mode, rotate_after_messages=2)
                for i in range(3):  # sessions : {m0,m1} puis {m2}
                    c["alice"].send_message("bob", f"m{i}")
                raws = list(relay.wire_log)
                relay.fetch("bob")
                c["bob"].receive_packet(raws[0])
                c["bob"].receive_packet(raws[2])  # ouvre la 2e session -> retire la 1re
                with self.assertRaises(UnknownSessionError):
                    c["bob"].receive_packet(raws[1])
                with self.assertRaises(ReplayError):  # le rejeu reste détecté
                    c["bob"].receive_packet(raws[0])

    def test_nonces_never_repeat_with_same_key(self):
        for name, mode in MODES:
            with self.subTest(mode=name):
                relay, _, c = world(mode, rotate_after_messages=5)
                for i in range(12):
                    c["alice"].send_message("bob", "x")
                seen = set()
                for raw in relay.wire_log:
                    p = Packet.from_bytes(raw)
                    pair = (p.session_id, p.nonce)
                    self.assertNotIn(pair, seen)
                    seen.add(pair)

    def test_garbage_input_does_not_crash(self):
        relay, _, c = world(MODE_RSA)
        c["alice"].send_message("bob", "x")
        good = relay.wire_log[0]
        for junk in (b"", b"SMSG", b"\x00" * 64, good[:-1], good + b"\x00", good[:20]):
            with self.assertRaises(MalformedPacketError):
                c["bob"].receive_packet(junk)


class EcdheSpecific(unittest.TestCase):
    def test_prekey_is_single_use(self):
        relay, _, c = world(MODE_ECDHE)
        before = relay.prekey_count("bob")
        c["alice"].send_message("bob", "x")
        self.assertEqual(relay.prekey_count("bob"), before - 1)

    def test_prekey_exhaustion(self):
        relay, clock, c = make_world(MODE_ECDHE)
        with self.assertRaises(NoPrekeyAvailableError):
            c["alice"].send_message("bob", "pas de prekey publiée")

    def test_forward_secrecy_after_rsa_key_compromise(self):
        """Avec ECDHE, la fuite ultérieure des clés RSA ne dévoile pas les anciens messages ;
        avec RSA-OAEP, si."""
        for name, mode, expect_recovered in (("RSA", MODE_RSA, True), ("ECDHE", MODE_ECDHE, False)):
            with self.subTest(mode=name):
                relay, _, c = world(mode)
                secret = b"secret historique"
                c["alice"].send_message("bob", secret)
                c["bob"].poll()
                p = Packet.from_bytes(relay.wire_log[0])
                bob_rsa = rsa_key("bob")  # l'attaquant obtient la clé privée RSA de Bob plus tard
                recovered = None
                if mode == MODE_RSA:
                    key = crypto.rsa_oaep_unwrap(bob_rsa, p.key_material, p.session_id)
                    recovered = crypto.aes_gcm_open(key, p.nonce, p.ciphertext, p.aad())
                else:
                    # La clé privée X25519 de la prekey a été effacée côté Bob :
                    # rien dans la clé RSA ne permet de retrouver le secret partagé.
                    prekey_id = p.key_material[:16]
                    self.assertNotIn(prekey_id, c["bob"]._prekeys)
                self.assertEqual(recovered == secret, expect_recovered)

    def test_replayed_first_packet_cannot_reopen_session(self):
        relay, _, c = world(MODE_ECDHE)
        c["alice"].send_message("bob", "x")
        raw = relay.wire_log[0]
        c["bob"].poll()
        with self.assertRaises(ReplayError):
            c["bob"].receive_packet(raw)

    def test_forged_prekey_is_rejected(self):
        relay, clock, c = world(MODE_ECDHE)
        relay2 = RelayServer()
        mallory = Client("bob", rsa_key("mallory"), relay2, mode=MODE_ECDHE, clock=clock)
        mallory.publish_prekeys(1)
        fake = relay2.fetch_prekey("bob")
        # Le relais malveillant sert à Alice une prekey signée par la mauvaise clé.
        relay._prekeys["bob"].clear()
        relay._prekeys["bob"].append(fake)
        with self.assertRaises(InvalidSignatureError):
            c["alice"].send_message("bob", "x")

    def test_relay_rejects_prekey_for_other_identity(self):
        relay, _, c = world(MODE_ECDHE)
        c["bob"].publish_prekeys(1)
        stolen = relay.fetch_prekey("bob")
        with self.assertRaises(InvalidPrekeyError):
            relay.publish_prekeys("alice", [stolen])


class KeyManagement(unittest.TestCase):
    def test_key_substitution_by_relay_is_detected(self):
        relay, clock, c = make_world(MODE_RSA)
        c["alice"].send_message("bob", "premier contact")  # Alice épingle la clé de Bob
        relay._keys["bob"] = crypto.public_key_to_pem(rsa_key("mallory").public_key())
        c["alice"]._out.clear()  # force une nouvelle session (donc une nouvelle consultation)
        with self.assertRaises(KeyChangedError):
            c["alice"].send_message("bob", "y")

    def test_identity_cannot_be_overwritten(self):
        relay, clock, c = make_world(MODE_RSA)
        with self.assertRaises(IdentityAlreadyRegisteredError):
            relay.register("bob", crypto.public_key_to_pem(rsa_key("mallory").public_key()))

    def test_oaep_label_binds_session(self):
        """Un blob OAEP ne se déchiffre pas sous un autre identifiant de session."""
        pub = rsa_key("bob").public_key()
        key = b"k" * 32
        blob = crypto.rsa_oaep_wrap(pub, key, b"session-A")
        self.assertEqual(crypto.rsa_oaep_unwrap(rsa_key("bob"), blob, b"session-A"), key)
        with self.assertRaises(DecryptionError):
            crypto.rsa_oaep_unwrap(rsa_key("bob"), blob, b"session-B")

    def test_keystore_round_trip_and_wrong_passphrase(self):
        import os
        import stat
        import tempfile

        key = rsa_key("alice")
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "alice.key")
            save_private_key(path, key, "correct horse", log_n=10)
            loaded = load_private_key(path, "correct horse")
            self.assertEqual(loaded.private_numbers(), key.private_numbers())
            with self.assertRaises(KeystoreError):
                load_private_key(path, "mauvaise")
            with open(path, "rb") as fh:
                blob = bytearray(fh.read())
            blob[-1] ^= 1
            with open(path, "wb") as fh:
                fh.write(blob)
            with self.assertRaises(KeystoreError):
                load_private_key(path, "correct horse")
            self.assertNotIn(b"PRIVATE", bytes(blob))
        if os.name == "posix":
            with tempfile.TemporaryDirectory() as d:
                path = os.path.join(d, "k")
                save_private_key(path, key, "pw", log_n=10)
                self.assertEqual(stat.S_IMODE(os.stat(path).st_mode), 0o600)


class ReplayWindowTests(unittest.TestCase):
    def accept(self, w, n):
        w.check(n)
        w.commit(n)

    def test_basic(self):
        w = ReplayWindow(8)
        for n in (0, 1, 2):
            self.accept(w, n)
        for n in (0, 1, 2):
            with self.assertRaises(ReplayError):
                w.check(n)

    def test_out_of_order_and_too_old(self):
        w = ReplayWindow(4)
        self.accept(w, 10)
        self.accept(w, 8)  # dans la fenêtre, jamais vu
        with self.assertRaises(ReplayError):
            w.check(8)
        with self.assertRaises(ReplayError):
            w.check(6)  # trop ancien (10 - 6 = 4 >= taille)
        self.accept(w, 7)

    def test_large_jump(self):
        w = ReplayWindow(4)
        self.accept(w, 0)
        self.accept(w, 1000)
        with self.assertRaises(ReplayError):
            w.check(0)
        with self.assertRaises(ReplayError):
            w.check(1000)

    def test_check_does_not_mutate(self):
        w = ReplayWindow(4)
        w.check(5)
        w.check(5)  # pas de commit : toujours accepté


if __name__ == "__main__":
    unittest.main()
