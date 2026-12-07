# Messagerie sécurisée hybride — 8INF874

Implémentation (Python 3.10+, bibliothèque `cryptography`) du projet 1 du cours, tel que décrit dans [`docs/proposition_projet.pdf`](docs/proposition_projet.pdf) (énoncé : [`docs/Projets_de_session.pdf`](docs/Projets_de_session.pdf)).

```
uv sync                                          # installe le projet et ses dépendances
uv run python -m unittest discover -v            # 33 tests (propriétés de sécurité + attaques)
uv run python scripts/demo.py                    # démonstration commentée des attaques
uv run python scripts/bench.py --out docs/results.md   # mesures de coût
```

Sans `uv` : `pip install -e .` puis les mêmes commandes sans le préfixe `uv run`.

## Structure du dépôt

```
src/securemsg/   code de la messagerie (paquet installable)
tests/           tests des propriétés de sécurité et des attaques
scripts/         demo.py (démonstration) et bench.py (mesures)
docs/            proposition, énoncé du cours et résultats des mesures
```

## Architecture

```
 ┌────────┐   paquet chiffré + signé    ┌─────────────────────┐   paquet    ┌────────┐
 │ Alice  │ ──────────────────────────► │  Relais (non fiable)│ ──────────► │  Bob   │
 │ Client │                             │  annuaire de clés   │             │ Client │
 └────────┘ ◄── prekeys signées ─────── │  prekeys, boîtes    │ ◄── prekeys └────────┘
                                        └─────────────────────┘
```

| Fichier | Rôle |
|---|---|
| `src/securemsg/crypto.py` | Primitives : RSA-OAEP, RSA-PSS, AES-256-GCM, X25519 + HKDF |
| `src/securemsg/packet.py` | Format binaire, données signées et AAD, prekeys signées |
| `src/securemsg/client.py` | Sessions, rotation, vérifications à la réception |
| `src/securemsg/replay.py` | Fenêtre glissante anti-rejeu (64 compteurs par défaut) |
| `src/securemsg/relay.py` | Serveur intermédiaire ; ne détient aucun secret |
| `src/securemsg/keystore.py` | Clé privée RSA chiffrée sur disque (scrypt + AES-GCM, mode 0600) |

Le relais est volontairement modélisé comme un attaquant : `wire_log` (écoute), `inject()` (rejeu/injection), `interceptor` (modification).

## Primitives et justification

| Besoin | Choix | Pourquoi |
|---|---|---|
| Confidentialité + intégrité du contenu | AES-256-GCM | AEAD : le tag détecte toute altération ; le AAD lie les métadonnées |
| Transport de la clé de session | RSA-OAEP (SHA-256) | Rembourrage probabiliste IND-CCA2 ; le **label OAEP = `session_id`** lie le blob à sa session |
| Authenticité de l'expéditeur | RSA-PSS (SHA-256, sel 32 o) | Signature probabiliste à preuve de sécurité ; signe tout le paquet (« sign-the-ciphertext ») |
| Confidentialité persistante (extension) | X25519 + HKDF-SHA-256 | Secret éphémère à usage unique ; HKDF lie identités, prekey et clé éphémère à la clé |
| Clé privée au repos | scrypt + AES-GCM | Dérivation coûteuse en mémoire ; l'en-tête est authentifié (AAD) |

### Format du paquet

```
"SMSG" | version | mode | expéditeur | destinataire | session_id[16] | compteur u64 | horodatage u64   ← en-tête
       | key_material (1er paquet seulement) | nonce[12] | ciphertext+tag | signature RSA-PSS
```

* **Signature** : `SIG_DOMAIN ‖ en-tête ‖ key_material ‖ nonce ‖ ciphertext` (séparation de domaine).
* **AAD GCM** : `AAD_DOMAIN ‖ en-tête ‖ key_material`. Toutes les métadonnées sont donc authentifiées deux fois ; une métadonnée modifiée ne peut pas rester inaperçue.
* **Nonce GCM** : `0³² ‖ compteur`. Sûr car chaque session a sa propre clé AES : le couple (clé, nonce) n'est jamais réutilisé. Le destinataire vérifie que le nonce correspond au compteur.

## Menace testée : le rejeu

Défense à quatre niveaux (`Client.receive_packet`) :

1. **Signature** — empêche de forger ou de modifier compteur, horodatage ou session.
2. **Horodatage** — rejette tout paquet hors de ±5 min (`max_skew_seconds`). Cela borne aussi la mémoire utile de l'anti-rejeu et protège après un redémarrage du client.
3. **Compteur par session + fenêtre glissante** — rejette doublons et paquets trop anciens, tolère le désordre dans la fenêtre. Mémoire constante.
4. **Ordre sûr** : `check()` avant le déchiffrement, `commit()` seulement après un déchiffrement réussi. Un paquet forgé ne peut pas « brûler » un compteur légitime.

Autres attaques couvertes par les tests : falsification (test exhaustif d'un bit retourné à chaque position), usurpation, redirection vers un autre destinataire, réflexion vers l'expéditeur, substitution de clé publique par le relais (épinglage TOFU, `KeyChangedError`), prekey forgée, usurpation d'identité dans l'annuaire, entrées malformées.

## Extension : rotation des clés et comparaison RSA-OAEP vs ECDHE

* **Rotation** : nouvelle session (`session_id`, clé AES, compteur à 0) après N messages ou T secondes (`rotate_after_messages`, `rotate_after_seconds`). À la réception de la nouvelle session, la clé de l'ancienne est effacée ; sa fenêtre anti-rejeu est conservée pour que les rejeux restent détectés.
* **Mode ECDHE** (`mode=MODE_ECDHE`) : le destinataire dépose des prekeys X25519 signées (RSA-PSS) sur le relais ; l'expéditeur en consomme une, génère une clé éphémère et dérive la clé AES. Le destinataire efface la clé privée de la prekey dès le premier message traité, et l'expéditeur ne conserve jamais sa clé éphémère.

### Résultats mesurés (RSA-3072, voir [`docs/results.md`](docs/results.md))

| | RSA-OAEP | ECDHE |
|---|---:|---:|
| Établissement — expéditeur | 2,3 ms | 2,3 ms (vérif. prekey + X25519) |
| Établissement — destinataire | 2,4 ms (déchiffrement RSA) | 0,7 ms |
| 1er paquet | 930 o | 594 o |
| 100 messages, rotation à chaque message | 420 ms | 280 ms |
| Confidentialité persistante | **non** | **oui** |

Constats :
* Le coût d'un message courant est **identique** dans les deux modes (~2,3 ms, dominé par la signature RSA-PSS ; l'AES-GCM est négligeable même à 64 Kio) : la rotation n'a pas de coût par message, seulement à l'établissement.
* Avec rotation tous les 10 messages, le surcoût est de 2 à 6 % ; rotation à chaque message : +90 % (RSA) contre +27 % (ECDHE).
* ECDHE économise ~336 o par établissement et ~1,6 ms côté destinataire, mais exige des prekeys (infrastructure et épuisement possible → `NoPrekeyAvailableError`, sans repli silencieux vers RSA).
* **La rotation seule n'apporte pas la confidentialité persistante en mode RSA** : la clé RSA du destinataire permet de rouvrir *toutes* les sessions passées (démontré dans `test_forward_secrecy_after_rsa_key_compromise` et la démo). Elle ne fait que limiter le volume de données sous une même clé. Seul ECDHE avec effacement des clés éphémères offre la confidentialité persistante.

## Limites assumées

* Le premier paquet d'une session transporte la clé ; s'il est perdu ou arrive après les suivants, ceux-ci sont rejetés (`UnknownSessionError`). Un vrai système ajouterait des accusés de réception ou renverrait `key_material`.
* L'état anti-rejeu est en mémoire (perdu au redémarrage) ; l'horodatage limite l'exposition à la fenêtre de ±5 min.
* Pas de mécanisme de révocation de clé d'identité ni de PKI : confiance au premier usage (TOFU) ; vérifier l'empreinte hors bande avec `pin_contact()`.
* Le relais voit les métadonnées (qui parle à qui, quand, taille). Le signataire d'un message n'est pas déniable.
* Pas de vérification de l'effacement mémoire en Python (le ramasse-miettes ne garantit pas le zéroïsage).
* Le relais est un objet en mémoire (pas de réseau) : le projet cible les propriétés cryptographiques, pas la messagerie complète.
