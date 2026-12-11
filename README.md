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
scripts/         demo.py (démonstration), bench.py (mesures), build_presentation.py
docs/            proposition, énoncé du cours, résultats des mesures et presentation.pptx
```

La présentation se régénère avec `uv run --with python-pptx python scripts/build_presentation.py` (`python-pptx` n'est pas une dépendance du projet).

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

## Démonstration commentée : `scripts/demo.py`

```
uv run python scripts/demo.py
```

Le script génère trois identités (Alice, Bob, Mallory), les branche sur un même relais, puis déroule 9 scénarios. Il affiche `[REJETÉ]` ou `[ACCEPTÉ]` avec le type d'exception pour chaque tentative. Les clés RSA sont en 2048 bits pour que la démo reste rapide. Les identifiants de session et les empreintes changent à chaque exécution, mais les verdicts sont toujours les mêmes.

**Mise en place** : Alice utilise `rotate_after_messages=3` (une nouvelle clé de session tous les 3 messages). Mallory est un utilisateur inscrit comme les autres, et c'est elle qui joue l'attaquant. Le relais est lui aussi considéré comme hostile : `wire_log` permet d'espionner et `inject()` de rejouer ou d'injecter des paquets.

| # | Scénario | Ce que fait l'attaquant | Verdict | Défense en cause |
|---|---|---|---|---|
| 1 | Échange normal | rien (fonctionnement nominal) | 3 messages reçus | tout le protocole |
| 2 | **Rejeu** | retransmet 2 fois un paquet intercepté | `ReplayError` ×2 | fenêtre anti-rejeu |
| 3 | Falsification du contenu | inverse 1 bit dans la partie chiffrée | `InvalidSignatureError` | RSA-PSS (puis tag GCM) |
| 4 | Falsification des métadonnées | change le compteur du paquet | `InvalidSignatureError` | RSA-PSS (puis AAD GCM) |
| 5 | Usurpation | signe avec sa clé en se disant « Alice » | `InvalidSignatureError` | clé publique d'Alice épinglée |
| 6 | Redirection | le relais livre à Mallory un paquet pour Bob | `WrongRecipientError` | champ destinataire authentifié |
| 7 | Rotation | (observation) | 6 paquets sous 2 sessions | `rotate_after_messages` |
| 8 | Confidentialité persistante | (observation, mode ECDHE) | prekey effacée | ECDHE à usage unique |
| 9 | Contre-exemple RSA-OAEP | vol de la clé RSA de Bob | message ancien relu | absence de FS en mode RSA |

### 1. Échange normal

Alice envoie trois messages à Bob. Le script affiche l'empreinte SHA-256 de la clé de Bob, la valeur qu'on comparerait hors bande pour valider une identité. Bob appelle `poll()` et reçoit les trois messages avec leurs compteurs 0, 1 et 2.

Le script montre aussi les premiers octets du paquet tel que le relais le voit : `534d5347` (`SMSG`), la version, le mode, puis « alice » et « bob » **en clair**. Le contenu et la clé AES sont illisibles pour le relais, mais pas les métadonnées (voir « Limites assumées »).

### 2. Rejeu (la menace principale)

Mallory prend le paquet de compteur 1, déjà livré, et le fait réinjecter deux fois par le relais. Le paquet est authentique : sa signature est valide et son horodatage est récent. Seule la fenêtre anti-rejeu le rejette (`compteur 1 déjà reçu (rejeu)`), les deux fois. Aucune des deux tentatives ne produit un message affiché deux fois.

### 3. Falsification du contenu

Alice envoie « Virement de 100 $ » et le script inverse un bit près de la fin du paquet, dans la zone nonce/ciphertext. Le paquet est rejeté par `InvalidSignatureError`. La signature est vérifiée avant le déchiffrement, donc c'est elle qui intervient en premier, et AES-GCM n'est même pas appelé. Le tag GCM reste une seconde barrière, utile si la signature était valide mais le contenu incohérent.

### 4. Falsification des métadonnées

Le script reconstruit le paquet suivant avec `counter + 9`. Cette modification permettrait d'essayer de contourner la fenêtre anti-rejeu, ou de désordonner les messages. Le compteur fait partie des données signées et de l'AAD, donc la signature ne correspond plus et le paquet est rejeté. Cela montre que le compteur ne peut pas être manipulé sans clé privée d'Alice.

### 5. Usurpation d'identité

Mallory connaît la clé publique de Bob (`pin_contact`) et fabrique donc un paquet chiffré valide pour lui. Elle remplace ensuite l'expéditeur par `alice`. Bob vérifie la signature avec la clé **épinglée d'Alice** : le paquet a été signé avec la clé de Mallory, il est rejeté. Chiffrer vers Bob ne demande aucun secret, c'est pourquoi la signature est indispensable.

### 6. Redirection par un relais malveillant

Le relais remet à Mallory un paquet destiné à Bob. Elle ne pourrait de toute façon pas le lire, mais le client refuse même de le traiter : `WrongRecipientError`. Le destinataire fait partie de l'en-tête signé, donc le relais ne peut pas le réécrire pour faire passer le paquet pour un autre.

### 7. Rotation des clés de session

Les 6 paquets envoyés par Alice jusqu'ici se répartissent en 2 sessions (3 messages chacune), avec un `session_id` différent. À partir du 4e message, Alice a donc négocié une nouvelle clé AES. Une fuite de la clé d'une session ne compromet que les messages de cette session.

### 8. Confidentialité persistante (mode ECDHE)

Une nouvelle paire Alice/Bob est créée avec `MODE_ECDHE`. Bob publie 5 prekeys signées, Alice en consomme une, et Bob déchiffre le message. Le script vérifie ensuite que l'identifiant de la prekey utilisée **n'est plus dans** `b2._prekeys` : Bob a effacé la clé privée X25519 correspondante. La conclusion affichée n'est pas calculée par le script, elle découle de cette vérification : sans cette clé, un vol ultérieur de la clé RSA ne permet pas de retrouver la clé AES. Le test `test_forward_secrecy_after_rsa_key_compromise` couvre le même cas dans les deux modes.

### 9. Contre-exemple : RSA-OAEP sans confidentialité persistante

Le script reprend le **premier paquet de la section 1** (mode RSA) et utilise la clé privée RSA de Bob, comme le ferait un attaquant qui l'aurait volée plus tard. Il déchiffre le blob RSA-OAEP (le label est le `session_id`), obtient la clé AES, puis relit « Salut Bob ! ». Cette comparaison avec le scénario 8 justifie l'extension ECDHE : en mode RSA, la rotation limite la quantité de données par clé mais ne protège pas les anciennes sessions.

## Limites assumées

* Le premier paquet d'une session transporte la clé ; s'il est perdu ou arrive après les suivants, ceux-ci sont rejetés (`UnknownSessionError`). Un vrai système ajouterait des accusés de réception ou renverrait `key_material`.
* L'état anti-rejeu est en mémoire (perdu au redémarrage) ; l'horodatage limite l'exposition à la fenêtre de ±5 min.
* Pas de mécanisme de révocation de clé d'identité ni de PKI : confiance au premier usage (TOFU) ; vérifier l'empreinte hors bande avec `pin_contact()`.
* Le relais voit les métadonnées (qui parle à qui, quand, taille). Le signataire d'un message n'est pas déniable.
* Pas de vérification de l'effacement mémoire en Python (le ramasse-miettes ne garantit pas le zéroïsage).
* Le relais est un objet en mémoire (pas de réseau) : le projet cible les propriétés cryptographiques, pas la messagerie complète.
