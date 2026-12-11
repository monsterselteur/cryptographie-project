# Rapport de projet : messagerie sécurisée hybride

| | |
|---|---|
| **Cours** | 8INF874 – Cryptographie, UQAC, Automne 2026 |
| **Projet** | Projet 1 : messagerie sécurisée hybride |
| **Auteur** | Hugo Aumond |
| **Date** | 10 décembre 2026 |
| **Dépôt** | `src/securemsg/` (code), `tests/` (33 tests), `scripts/` (démo, mesures, présentation), `docs/` (proposition, énoncé, résultats, présentation) |

Ce document décrit le projet (objectifs, conception, choix cryptographiques, validation, mesures) et son développement (démarche, décisions, difficultés). L'énoncé est dans [`docs/Projets_de_session.pdf`](docs/Projets_de_session.pdf), la proposition initiale dans [`docs/proposition_projet.pdf`](docs/proposition_projet.pdf), les mesures brutes dans [`docs/results.md`](docs/results.md) et les diapositives dans [`docs/presentation.pptx`](docs/presentation.pptx).

## Démarrage rapide

```
uv sync                                                # installe le projet et ses dépendances
uv run python -m unittest discover -v                  # 33 tests (propriétés de sécurité et attaques)
uv run python scripts/demo.py                          # démonstration commentée (9 scénarios)
uv run python scripts/bench.py --out docs/results.md   # mesures de coût
```

Sans `uv` : `pip install -e .`, puis les mêmes commandes sans le préfixe `uv run`. La présentation se régénère avec `uv run --with python-pptx python scripts/build_presentation.py` (`python-pptx` n'est pas une dépendance du projet).

## Table des matières

1. [Résumé](#1-résumé)
2. [Contexte et objectifs](#2-contexte-et-objectifs)
3. [Modèle de menace](#3-modèle-de-menace)
4. [Architecture](#4-architecture)
5. [Choix cryptographiques](#5-choix-cryptographiques)
6. [Le protocole en détail](#6-le-protocole-en-détail)
7. [La menace principale : le rejeu](#7-la-menace-principale--le-rejeu)
8. [Validation](#8-validation)
9. [Évaluation de performance](#9-évaluation-de-performance)
10. [Développement](#10-développement)
11. [Limites](#11-limites)
12. [Pistes d'amélioration](#12-pistes-damélioration)
13. [Conclusion](#13-conclusion)
14. [Annexes](#14-annexes)

---

## 1. Résumé

Le projet est une messagerie sécurisée simplifiée, écrite en Python avec la bibliothèque `cryptography`. Chaque utilisateur possède une paire de clés RSA. Pour chaque session, l'expéditeur tire une clé AES-256 aléatoire, chiffre les messages avec AES-GCM, protège la clé avec RSA-OAEP (clé publique du destinataire) et signe chaque paquet avec RSA-PSS. Un serveur intermédiaire (le relais) transmet les paquets sans jamais pouvoir les lire, et il est traité comme un attaquant dans tous les tests.

La menace étudiée est le **rejeu**. Elle est bloquée par quatre mécanismes combinés : signature des métadonnées, horodatage borné, compteur par session avec fenêtre glissante, et mise à jour de l'état seulement après un déchiffrement réussi.

Les extensions réalisées sont : la rotation périodique des clés de session, un second mode d'établissement de clé par ECDHE (X25519 + HKDF) avec confidentialité persistante, une comparaison expérimentale RSA-OAEP contre ECDHE, la liaison des métadonnées au chiffrement par les données associées (AAD), le stockage chiffré de la clé privée (scrypt + AES-GCM) et l'épinglage des clés publiques au premier usage.

Résultats principaux :

- Les **33 tests** passent. Ils couvrent le rejeu, la falsification (un bit inversé à chaque position du paquet), l'usurpation, la redirection, la réflexion, la substitution de clé par le relais, les prekeys forgées et les entrées malformées.
- Un message courant coûte environ **2,3 ms** en mode RSA comme en mode ECDHE (RSA-3072). Il est dominé par la signature.
- À l'établissement d'une session, ECDHE est moins coûteux : environ 0,6 ms contre 2,0 ms de surcoût par session, et 336 octets de moins dans le premier paquet.
- **La rotation seule ne donne pas la confidentialité persistante** en mode RSA : la clé RSA du destinataire rouvre toutes les sessions passées. Seul ECDHE, avec effacement des clés éphémères, la fournit.

## 2. Contexte et objectifs

### 2.1 Ce que demande l'énoncé

L'énoncé du projet 1 (« Messagerie sécurisée hybride ») impose un noyau obligatoire :

1. une paire de clés RSA par identité ;
2. une clé AES de session aléatoire et le chiffrement du contenu en AES-GCM ;
3. RSA-OAEP pour protéger la clé AES avec la clé publique du destinataire ;
4. RSA-PSS pour signer le message chiffré (ou le paquet) et vérifier l'expéditeur ;
5. une gestion correcte des nonces et au moins un scénario d'attaque (falsification, rejeu, usurpation ou mauvaise gestion des clés).

Il demande aussi au moins une extension originale, et rappelle que l'objectif n'est pas de reproduire une messagerie complète, mais de justifier les choix cryptographiques et de démontrer leurs propriétés par des tests.

### 2.2 Notre proposition

La proposition initiale annonçait un client expéditeur, un client destinataire et un serveur intermédiaire qui ne voit pas le contenu, la menace de rejeu (nonce ou compteur unique par message et vérification côté destinataire), et comme extension une rotation périodique des clés de session comparée à un échange ECDH/ECDHE, avec des mesures de confidentialité, d'authenticité, de résistance au rejeu et de coût.

### 2.3 Couverture des exigences

| Exigence de l'énoncé | Réalisation | Où |
|---|---|---|
| Paire RSA par identité | RSA-3072, exposant 65537 | `crypto.generate_rsa_key` |
| Clé AES de session aléatoire + AES-GCM | 32 octets de `os.urandom`, AES-256-GCM | `client._new_out_session`, `crypto.aes_gcm_seal` |
| RSA-OAEP pour la clé AES | SHA-256, MGF1-SHA-256, label = `session_id` | `crypto.rsa_oaep_wrap` |
| RSA-PSS sur le paquet | SHA-256, sel de 32 octets, signature sur tout le paquet | `crypto.rsa_pss_sign`, `Packet.signed_bytes` |
| Gestion des nonces | nonce = `0³² ‖ compteur`, une clé par session | `client._nonce_for` |
| Au moins une attaque | rejeu (principale), falsification, usurpation, redirection, réflexion, substitution de clé | `tests/`, `scripts/demo.py` |

Les extensions retenues recouvrent sept des huit pistes proposées par l'énoncé :

| Piste de l'énoncé | Statut |
|---|---|
| Forward secrecy par échange éphémère (ECDHE) | réalisé (mode `MODE_ECDHE`) |
| Protection explicite contre le rejeu | réalisé (compteur, horodatage, fenêtre glissante) |
| Comparaison RSA-OAEP contre ECDH/ECDHE | réalisé (`scripts/bench.py`) |
| Données associées (AAD) | réalisé |
| Rotation périodique des clés de session | réalisé |
| Stockage local sécurisé des clés privées | réalisé (`keystore.py`) |
| Mesure de la latence, de la taille et du coût | réalisé |
| Version multi-utilisateur ou conversation de groupe | partiel : plusieurs identités sur un même relais, pas de conversation de groupe |

## 3. Modèle de menace

### 3.1 Acteurs et capacités

- **Alice et Bob** : utilisateurs honnêtes, chacun avec sa clé privée.
- **Mallory** : utilisatrice légitime et malveillante. Elle a sa propre paire de clés, connaît les clés publiques des autres et peut fabriquer des paquets.
- **Le relais** : non fiable. Il peut écouter tout le trafic, retenir, réordonner, dupliquer, modifier ou injecter des paquets, livrer un paquet à la mauvaise personne, et mentir sur les clés publiques et les prekeys.

### 3.2 Menaces considérées et contre-mesures

| Menace | Exemple | Contre-mesure principale | Exception levée |
|---|---|---|---|
| Écoute | le relais lit les messages | AES-256-GCM | (aucune lecture possible) |
| Falsification du contenu | un bit modifié | signature RSA-PSS, puis tag GCM | `InvalidSignatureError` |
| Falsification des métadonnées | compteur ou date modifiés | signature et AAD | `InvalidSignatureError` |
| **Rejeu** | un paquet valide retransmis | fenêtre anti-rejeu, horodatage | `ReplayError`, `StalePacketError` |
| Usurpation | Mallory se dit Alice | clé publique épinglée d'Alice | `InvalidSignatureError` |
| Redirection | paquet pour Bob livré à Carol | destinataire dans l'en-tête signé | `WrongRecipientError` |
| Réflexion | paquet d'Alice renvoyé à Alice | refus expéditeur = destinataire | `WrongRecipientError` |
| Substitution de clé publique | le relais remplace la clé de Bob | épinglage au premier usage | `KeyChangedError` |
| Prekey forgée | le relais sert une fausse clé éphémère | prekeys signées par l'identité | `InvalidSignatureError` |
| Écrasement d'identité | enregistrer une autre clé pour « bob » | l'annuaire refuse le changement | `IdentityAlreadyRegisteredError` |
| Vol ultérieur de la clé RSA | clé privée de Bob volée plus tard | ECDHE et effacement des clés éphémères | (voir 6.6) |
| Entrées malformées | octets aléatoires, paquet tronqué | analyse stricte du format | `MalformedPacketError` |

### 3.3 Hypothèses

- La clé publique d'un contact est authentique lors de la première utilisation (confiance au premier usage, ou vérification hors bande de l'empreinte).
- Les horloges des clients sont synchronisées à quelques minutes près (la tolérance par défaut est de 5 minutes).
- Le générateur aléatoire du système (`os.urandom`) et la bibliothèque `cryptography` sont corrects.

### 3.4 Hors périmètre

La compromission de l'appareil d'un utilisateur (clés en mémoire), les canaux auxiliaires, le déni de service (traité très partiellement), l'anonymat et la protection des métadonnées, le déni plausible, et un attaquant quantique.

### 3.5 Propriétés visées

P1 confidentialité · P2 intégrité · P3 authenticité de l'expéditeur · P4 liaison au destinataire · P5 résistance au rejeu · P6 fraîcheur · P7 confidentialité persistante (mode ECDHE seulement) · P8 détection de substitution de clé.

## 4. Architecture

```
 ┌────────┐   paquet chiffré + signé    ┌─────────────────────┐   paquet    ┌────────┐
 │ Alice  │ ──────────────────────────► │  Relais (non fiable)│ ──────────► │  Bob   │
 │ Client │                             │  annuaire de clés   │             │ Client │
 └────────┘ ◄── prekeys signées ─────── │  prekeys, boîtes    │ ◄── prekeys └────────┘
                                        └─────────────────────┘
```

Le relais n'a aucun secret. Il fournit l'annuaire des clés publiques, le dépôt des prekeys ECDHE signées et une boîte aux lettres par utilisateur. Il lit uniquement le champ « destinataire » pour router. Il est volontairement modélisé comme un attaquant : `wire_log` enregistre tout ce qui passe (écoute), `inject()` dépose un paquet quelconque (rejeu, injection) et `interceptor` permet de modifier ou de dupliquer les paquets en transit.

### 4.1 Modules

| Fichier | Rôle | Lignes |
|---|---|---:|
| `src/securemsg/crypto.py` | Primitives : RSA-OAEP, RSA-PSS, AES-256-GCM, X25519, HKDF | 155 |
| `src/securemsg/packet.py` | Format binaire, données signées, AAD, prekeys signées | 219 |
| `src/securemsg/client.py` | Sessions, rotation, envoi, réception et vérifications | 340 |
| `src/securemsg/replay.py` | Fenêtre glissante anti-rejeu (64 compteurs par défaut) | 47 |
| `src/securemsg/relay.py` | Relais : annuaire, prekeys, boîtes aux lettres | 121 |
| `src/securemsg/keystore.py` | Clé privée RSA chiffrée sur disque (scrypt + AES-GCM) | 78 |
| `src/securemsg/errors.py` | Une exception par cause de rejet | 62 |

Le code source fait environ 1 030 lignes, les tests environ 465. Aucune primitive cryptographique n'est réimplémentée : tout passe par `cryptography` (OpenSSL).

### 4.2 Un choix structurant : une exception par cause de rejet

Un test qui vérifie seulement « le paquet est rejeté » peut passer pour la mauvaise raison (par exemple un paquet rejeté pour un octet mal formé alors qu'on voulait tester la fenêtre anti-rejeu). Chaque cause de rejet a donc sa propre exception (liste en annexe B), et les tests vérifient **laquelle** est levée.

### 4.3 Sessions unidirectionnelles

Une session correspond à un sens de communication (Alice vers Bob). Alice a une session sortante par destinataire, Bob une session entrante par couple (expéditeur, `session_id`). Si Bob répond, il ouvre sa propre session vers Alice, avec sa propre clé.

## 5. Choix cryptographiques

| Besoin | Choix | Raison |
|---|---|---|
| Confidentialité et intégrité du contenu | AES-256-GCM | Chiffrement authentifié : le tag détecte toute altération, l'AAD lie les métadonnées |
| Transport de la clé de session | RSA-OAEP (SHA-256, MGF1-SHA-256) | Rembourrage probabiliste ; le label OAEP est le `session_id` |
| Authenticité de l'expéditeur | RSA-PSS (SHA-256, sel de 32 octets) | Signature probabiliste à sécurité prouvée, signe tout le paquet |
| Confidentialité persistante (extension) | X25519 + HKDF-SHA-256 | Secret éphémère à usage unique, clé liée au contexte |
| Clé privée au repos | scrypt + AES-GCM | Dérivation coûteuse en mémoire, en-tête authentifié |
| Empreinte de clé publique | SHA-256 du DER | Comparaison hors bande |

### 5.1 AES-256-GCM

AES-GCM chiffre en mode compteur et produit un tag de 16 octets (GHASH) qui couvre le texte chiffré et les **données associées** (AAD), qui ne sont pas chiffrées mais sont authentifiées. Ici l'AAD est `AAD_DOMAIN ‖ en-tête ‖ key_material`. Au déchiffrement, si le tag recalculé diffère, rien n'est rendu (`DecryptionError`). Le coût est négligeable : le temps par message ne dépend pas de la taille du contenu entre 64 octets et 64 Kio (section 9).

### 5.2 Le nonce

Le nonce de 12 octets est `0³² ‖ compteur` (le compteur du message sur 8 octets). Un nonce répété avec la même clé est catastrophique en GCM : le XOR des deux messages fuit et la clé d'authentification peut être retrouvée. Ce schéma est sûr ici parce que :

- chaque session a sa propre clé AES, donc le couple (clé, nonce) est toujours neuf ;
- le compteur augmente de 1 à chaque message ;
- la rotation est forcée avant que le compteur dépasse 2³² − 1 (`MAX_COUNTER`) ;
- le destinataire vérifie que le nonce du paquet est égal à celui que le compteur impose (`MalformedPacketError` sinon).

Un nonce aléatoire de 96 bits aurait été plus simple, mais avec une borne d'anniversaire autour de 2³² messages par clé. Le nonce déterministe évite cette borne et sert aussi de compteur anti-rejeu. Le test `test_nonces_never_repeat_with_same_key` vérifie qu'aucun couple (session, nonce) ne se répète sur 12 messages avec rotation tous les 5.

### 5.3 RSA-OAEP

Le RSA « brut » est déterministe (une même clé donne toujours le même blob) et malléable. OAEP ajoute une graine aléatoire et deux passes de MGF1 avant l'exponentiation, ce qui rend le chiffrement probabiliste. Le **label OAEP est le `session_id`** : il est vérifié au déchiffrement, donc un blob copié dans une autre session échoue (`test_oaep_label_binds_session`). La taille maximale d'un message est de 384 − 2×32 − 2 = 318 octets pour RSA-3072, largement au-dessus des 32 octets de la clé AES. Les erreurs de déchiffrement sont volontairement peu détaillées pour ne pas servir d'oracle.

### 5.4 RSA-PSS

PSS hache le message (SHA-256), ajoute un sel aléatoire de 32 octets et masque le tout avec MGF1 avant l'exponentiation privée. Deux signatures du même paquet sont donc différentes, et la sécurité est prouvée par réduction au problème RSA, contrairement à PKCS#1 v1.5. La signature apporte ce que le tag GCM ne peut pas apporter : la clé AES est partagée, donc le tag prouve l'intégrité mais pas **qui** a envoyé le paquet. La signature couvre `SIG_DOMAIN ‖ en-tête ‖ key_material ‖ nonce ‖ ciphertext`, et elle est vérifiée **avant** tout déchiffrement.

Des préfixes de séparation de domaine distincts sont utilisés pour la signature des paquets, l'AAD et la signature des prekeys, pour qu'une signature produite dans un contexte ne puisse pas être acceptée dans un autre.

### 5.5 X25519 et HKDF (mode ECDHE)

X25519 est un échange Diffie-Hellman sur la courbe Curve25519 (clés de 32 octets, environ 128 bits de sécurité). Chacun a une clé privée et une clé publique, et en combinant sa clé privée avec la clé publique de l'autre, les deux obtiennent le même secret. Ce secret n'est pas une chaîne uniformément aléatoire (c'est une coordonnée de point), donc il passe par **HKDF-SHA-256** (RFC 5869) :

- *Extract* : `PRK = HMAC(sel, secret)`, qui concentre l'entropie ;
- *Expand* : `HMAC(PRK, info ‖ 0x01)`, qui produit 32 octets (un seul bloc SHA-256).

Le **sel** est le `session_id` (une clé différente à chaque session). Le paramètre **info** contient la constante `securemsg-v1 ecdhe aes-256-gcm`, puis l'expéditeur, le destinataire, le `prekey_id` et les deux clés publiques, chacun préfixé par sa longueur pour éviter toute ambiguïté de concaténation. La clé est ainsi liée à son contexte.

Diffie-Hellman **n'authentifie personne** : un intermédiaire pourrait se placer au milieu. C'est pourquoi les prekeys sont signées par l'identité RSA de leur propriétaire et le paquet est signé par l'expéditeur.

### 5.6 scrypt

Pour la clé privée sur disque, la phrase de passe est faible par nature, ce que HKDF ne corrige pas. scrypt est volontairement lent et gourmand en mémoire (N = 2¹⁵, r = 8, p = 1, soit environ 32 Mio), ce qui ralentit les essais en force brute. La clé obtenue chiffre la clé privée (PKCS#8) en AES-GCM.

### 5.7 Tailles de clés

RSA-3072 est la valeur par défaut (environ 128 bits de sécurité). Les tests et la démonstration utilisent RSA-2048 uniquement pour réduire le temps de génération des clés ; les mesures (section 9) utilisent RSA-3072.

## 6. Le protocole en détail

### 6.1 Format du paquet

Les entiers sont en gros-boutiste ; `lp(x)` désigne `longueur u32 ‖ x`.

| Champ | Taille | Contenu |
|---|---|---|
| magic | 4 | `SMSG` |
| version, mode | 1 + 1 | version 1 ; mode 1 = RSA, 2 = ECDHE |
| expéditeur | `lp` | identité en UTF-8 (1 à 255 octets) |
| destinataire | `lp` | identité en UTF-8 |
| `session_id` | 16 | aléatoire, choisi par l'expéditeur |
| compteur | 8 | 0, 1, 2, … |
| horodatage | 8 | millisecondes depuis l'époque Unix |
| `key_material` | `lp` | vide sauf dans le 1er paquet de la session |
| nonce | `lp` (12) | `0³² ‖ compteur` |
| ciphertext | `lp` | message chiffré + tag GCM de 16 octets |
| signature | `lp` | RSA-PSS (384 octets en RSA-3072) |

Les champs de **magic** à **horodatage** forment l'**en-tête**. Le `key_material` est :

- en mode RSA : la clé AES chiffrée par RSA-OAEP (384 octets) ;
- en mode ECDHE : `prekey_id (16) ‖ clé publique éphémère X25519 (32)`, soit 48 octets.

Le surcoût d'un paquet courant est constant : **482 octets** pour un contenu de 64 octets comme pour 64 Kio, avec les identités « alice » et « bob » (dont 388 pour la signature ; il varie avec la longueur des identités). Il est de 930 octets pour le premier paquet en mode RSA contre 594 en mode ECDHE (pour 64 octets de contenu et les identités « alice » et « bob »).

Une prekey publiée est encodée `SPKB ‖ lp(identité) ‖ prekey_id (16) ‖ clé publique (32) ‖ date (8) ‖ lp(signature)`.

### 6.2 Ce qui est signé et ce qui est authentifié par GCM

```
Signature RSA-PSS : SIG_DOMAIN ‖ en-tête ‖ lp(key_material) ‖ lp(nonce) ‖ lp(ciphertext)
AAD AES-GCM       : AAD_DOMAIN ‖ en-tête ‖ lp(key_material)
```

Les métadonnées (expéditeur, destinataire, session, compteur, date) sont donc authentifiées **deux fois**. Mettre l'identité de l'expéditeur dans l'AAD a un effet utile : si Mallory prend un paquet d'Alice, remplace l'expéditeur par « mallory » et le re-signe avec sa propre clé, la signature est valide mais le tag GCM échoue (`DecryptionError`), puisque l'AAD a changé. Ce cas a été vérifié ponctuellement pendant la rédaction de ce rapport ; il n'est pas encore dans la suite de tests (voir section 12).

### 6.3 Envoi (`Client.build_packet`)

1. Si aucune session sortante n'existe vers ce destinataire, ou si la rotation est due, créer une session (6.5).
2. Prendre le compteur courant, construire le nonce et l'en-tête. Le `key_material` n'est inclus que dans le premier paquet de la session.
3. Chiffrer le message en AES-GCM avec l'AAD.
4. Signer le paquet avec RSA-PSS.
5. Incrémenter le compteur, puis remettre le paquet au relais.

### 6.4 Réception (`Client.receive_packet`)

Les contrôles sont dans cet ordre : les vérifications peu coûteuses d'abord, le déchiffrement en dernier, et l'état n'est modifié qu'à la fin.

| # | Contrôle | Exception en cas d'échec |
|---|---|---|
| 1 | Format du paquet (taille, magic, version, champs) | `MalformedPacketError` |
| 2 | Le destinataire est bien moi, et l'expéditeur n'est pas moi | `WrongRecipientError` |
| 3 | Signature RSA-PSS avec la clé épinglée de l'expéditeur | `InvalidSignatureError` |
| 4 | Fraîcheur : horodatage à moins de 5 minutes de l'horloge locale | `StalePacketError` |
| 5 | Le nonce est celui que le compteur impose | `MalformedPacketError` |
| 6 | Session connue, sinon établissement (OAEP ou ECDHE) | `UnknownSessionError`, `DecryptionError`, `InvalidPrekeyError` |
| 7 | Fenêtre anti-rejeu : `check(compteur)` | `ReplayError` |
| 8 | Déchiffrement AES-GCM avec l'AAD | `DecryptionError` |
| 9 | Validation de l'état : `commit(compteur)`, retrait de l'ancienne session, effacement de la prekey | (aucune) |

La signature est vérifiée avant la fraîcheur : un horodatage non authentifié n'a aucune valeur.

### 6.5 Sessions et rotation

Une nouvelle session démarre (nouveau `session_id`, nouvelle clé AES, compteur à 0) :

- lors du premier message vers un destinataire ;
- après `rotate_after_messages` messages (100 par défaut) ;
- après `rotate_after_seconds` secondes (3600 par défaut) ;
- quand le compteur atteint 2³² − 1.

Côté destinataire, à la réception réussie du premier paquet d'une nouvelle session de l'expéditeur, la clé AES de l'**ancienne** session est effacée. Sa fenêtre anti-rejeu est **conservée** : un paquet tardif de l'ancienne session est refusé (`UnknownSessionError`), et un rejeu reste détecté (`ReplayError`), ce que vérifie `test_rotation_retires_old_session_key`.

### 6.6 Les deux modes d'établissement de clé

**Mode RSA-OAEP** (par défaut) :

```mermaid
sequenceDiagram
    participant A as Alice
    participant R as Relais
    participant B as Bob
    A->>R: demande la clé publique de Bob
    Note over A: épingle la clé de Bob
    A->>A: clé AES = 32 octets aléatoires
    A->>A: key_material = OAEP(clé de Bob, clé AES, label = session_id)
    A->>R: paquet 0 (key_material, AES-GCM, signature PSS)
    R->>B: paquet 0
    B->>B: vérifie la signature, déchiffre la clé AES, déchiffre le message
```

**Mode ECDHE** (`mode=MODE_ECDHE`) :

```mermaid
sequenceDiagram
    participant A as Alice
    participant R as Relais
    participant B as Bob
    B->>R: dépose des prekeys X25519 signées en RSA-PSS
    A->>R: demande une prekey de Bob
    R->>A: une prekey, servie une seule fois
    A->>A: vérifie la signature de la prekey
    A->>A: crée une clé éphémère, calcule le secret X25519
    A->>A: clé AES = HKDF(secret, session_id, contexte)
    A->>R: paquet 0 (prekey_id, clé éphémère, AES-GCM, signature PSS)
    R->>B: paquet 0
    B->>B: refait le calcul avec sa prekey, déchiffre
    B->>B: efface la clé privée de la prekey
```

La **confidentialité persistante** vient de l'effacement : Alice ne conserve jamais sa clé éphémère, et Bob efface la clé privée de la prekey après le premier message traité avec succès. Un vol ultérieur de la clé RSA de Bob ne permet plus de retrouver le secret X25519, donc ni la clé AES ni les anciens messages. En mode RSA, au contraire, la clé privée RSA de Bob suffit à rouvrir **toutes** les sessions passées dont on a enregistré le trafic.

Précisions :

- Le mode est choisi explicitement. S'il n'y a plus de prekey, l'envoi échoue (`NoPrekeyAvailableError`) : il n'y a pas de repli silencieux vers RSA, qui ferait perdre la confidentialité persistante sans que l'utilisateur le sache.
- L'usage unique d'une prekey est imposé par Bob, qui la supprime, et non par le relais. Un relais malveillant qui sert deux fois la même prekey provoque seulement un échec (`InvalidPrekeyError`) à la seconde utilisation. Il peut aussi épuiser les prekeys, ce qui est un déni de service.
- La protection ne commence qu'une fois la prekey effacée. Si l'appareil de Bob est compromis avant qu'il ait lu le premier message, la prekey est encore présente.
- La date contenue dans une prekey est signée, mais l'expéditeur ne la vérifie pas : une prekey n'a pas de durée de vie.

### 6.7 Gestion des identités

- À la création d'un client, la clé publique est enregistrée auprès du relais. Le relais refuse d'associer une autre clé à une identité déjà enregistrée (`IdentityAlreadyRegisteredError`).
- La clé d'un contact est **épinglée à la première utilisation** (TOFU). À chaque nouvelle session sortante, la clé est relue depuis le relais et comparée à la clé épinglée ; toute différence lève `KeyChangedError`.
- `Client.fingerprint` donne l'empreinte SHA-256 de la clé publique, et `pin_contact()` permet d'épingler une clé vérifiée hors bande, ce qui supprime la faiblesse du premier contact.

### 6.8 Stockage de la clé privée

Format du fichier : `SMKS1 ‖ log2(N) ‖ r ‖ p ‖ sel (16) ‖ nonce (12) ‖ AES-GCM(clé PKCS#8)`. L'en-tête complet est passé en AAD, donc toute modification des paramètres scrypt est détectée. Le fichier est créé avec les permissions 0600. Une mauvaise phrase de passe ou un fichier altéré lève `KeystoreError`. Les paramètres lus dans le fichier sont bornés (N ≤ 2²⁰) pour qu'un fichier forgé ne puisse pas imposer un calcul démesuré.

## 7. La menace principale : le rejeu

### 7.1 L'attaque

Mallory intercepte un paquet valide et le retransmet plus tard, éventuellement plusieurs fois. Le paquet est authentique : signature valide, chiffrement valide, horodatage récent. Sans défense, Bob traiterait plusieurs fois le même message (par exemple un ordre de virement). Mallory n'a rien à déchiffrer ni à forger. **La signature seule ne suffit donc pas** : seul l'état du destinataire permet de détecter le doublon.

### 7.2 La défense à quatre niveaux

1. **Signature** : empêche de modifier le compteur, l'horodatage ou la session pour contourner les niveaux suivants.
2. **Horodatage** : tout paquet à plus de ±5 minutes de l'horloge locale est refusé. Cela borne la durée pendant laquelle un rejeu est possible, y compris après un redémarrage du client (qui perd l'état anti-rejeu). Le test couvre aussi les paquets « du futur ».
3. **Compteur par session et fenêtre glissante** : pour chaque session on retient le plus grand compteur reçu et un masque de bits des 64 précédents. La mémoire est constante, les doublons et les paquets trop anciens sont rejetés, et le désordre est toléré dans la fenêtre (même principe qu'IPsec ESP ou DTLS).
4. **`check()` avant, `commit()` après** : `check()` n'a aucun effet de bord et `commit()` n'est appelé qu'après un déchiffrement réussi. Un paquet forgé (qui échoue à la signature ou au tag) ne peut donc pas « brûler » un compteur légitime.

### 7.3 Exemple de fenêtre (taille 64)

| Événement | Résultat |
|---|---|
| Compteurs 0, 1, 2 reçus | acceptés |
| Rejeu du compteur 1 | rejeté (déjà reçu) |
| Compteur 5 | accepté, le plus grand devient 5 |
| Compteur 4, arrivé en retard | accepté (jamais vu, dans la fenêtre) |
| Compteur en retard de 64 ou plus | rejeté (trop ancien) |

Le premier paquet (qui ouvre la session) est lui aussi protégé : le rejouer après l'établissement lève `ReplayError`, y compris en mode ECDHE où la prekey correspondante est déjà effacée (`test_replayed_first_packet_cannot_reopen_session`).

## 8. Validation

### 8.1 Stratégie

La validation repose sur trois niveaux : des tests automatisés qui vérifient les propriétés de sécurité, une démonstration commentée qui montre les attaques de bout en bout, et des mesures de coût. Les tests s'exécutent contre un relais en mémoire que l'on peut transformer en attaquant, et une horloge simulée (`FakeClock`) rend les tests de fraîcheur et de rotation par le temps déterministes.

### 8.2 Les 33 tests

| Groupe | Tests | Contenu |
|---|---:|---|
| `ModeParametrized` | 19 | propriétés du protocole, dont 16 exécutés dans les **deux** modes (RSA et ECDHE) et 3 en mode RSA seulement |
| `EcdheSpecific` | 6 | prekeys à usage unique, épuisement, prekey forgée, confidentialité persistante, rejeu du 1er paquet |
| `KeyManagement` | 4 | substitution de clé, écrasement d'identité, label OAEP, stockage de la clé privée |
| `ReplayWindowTests` | 4 | fenêtre glissante isolée (base, désordre, grand saut, `check` sans effet de bord) |

Correspondance entre propriétés et tests :

| Propriété | Test principal |
|---|---|
| P1 confidentialité | `test_confidentiality_relay_sees_no_plaintext` |
| P2 intégrité | `test_tampering_any_byte_is_rejected` (un bit inversé à **chaque** position du paquet : aucune variante acceptée, et le paquet authentique reste acceptable ensuite) |
| P2 métadonnées | `test_header_fields_are_authenticated` |
| P3 authenticité | `test_impersonation_is_rejected` |
| P4 destinataire | `test_replay_to_another_recipient_is_rejected`, `test_reflection_is_rejected` |
| P5 rejeu | `test_replay_is_rejected` (3 rejeux d'affilée), `test_replay_of_non_first_packet`, `test_rotation_retires_old_session_key` |
| P5 désordre | `test_reordering_within_window_is_tolerated` |
| P6 fraîcheur | `test_stale_packet_is_rejected`, `test_future_packet_is_rejected` |
| P7 confidentialité persistante | `test_forward_secrecy_after_rsa_key_compromise` |
| P8 substitution de clé | `test_key_substitution_by_relay_is_detected` |
| Nonces | `test_nonces_never_repeat_with_same_key` |
| Rotation | `test_rotation_by_message_count`, `test_rotation_by_time` |
| Robustesse | `test_garbage_input_does_not_crash` |
| Prekeys | `test_forged_prekey_is_rejected`, `test_prekey_is_single_use`, `test_prekey_exhaustion`, `test_relay_rejects_prekey_for_other_identity` |
| Clés au repos | `test_keystore_round_trip_and_wrong_passphrase` (permissions 0600 sur POSIX) |

Les tests utilisent des clés RSA-2048 mises en cache pour que toute la suite s'exécute en environ une seconde. Elle passe avec `python -W error` (les avertissements sont traités comme des erreurs).

### 8.3 La démonstration `scripts/demo.py`

Le script crée trois identités (Alice, Bob, Mallory) sur un même relais et déroule 9 scénarios. Il affiche `[ACCEPTÉ]` ou `[REJETÉ]` avec le type d'exception. Alice utilise `rotate_after_messages=3`. Les identifiants de session et les empreintes changent à chaque exécution, mais les verdicts sont toujours les mêmes.

| # | Scénario | Ce que fait l'attaquant | Verdict | Défense en cause |
|---|---|---|---|---|
| 1 | Échange normal | rien | 3 messages reçus (compteurs 0, 1, 2) | tout le protocole |
| 2 | **Rejeu** | retransmet 2 fois le paquet de compteur 1 | `ReplayError` ×2 | fenêtre anti-rejeu |
| 3 | Falsification du contenu | modifie un octet du paquet | `InvalidSignatureError` | RSA-PSS (puis tag GCM) |
| 4 | Falsification des métadonnées | passe le compteur à `compteur + 9` | `InvalidSignatureError` | RSA-PSS (puis AAD) |
| 5 | Usurpation | signe avec sa clé en se disant Alice | `InvalidSignatureError` | clé d'Alice épinglée |
| 6 | Redirection | le relais livre à Mallory un paquet pour Bob | `WrongRecipientError` | destinataire signé |
| 7 | Rotation | (observation) | 6 paquets sous 2 sessions | `rotate_after_messages` |
| 8 | Confidentialité persistante | (observation, mode ECDHE) | prekey effacée | ECDHE à usage unique |
| 9 | Contre-exemple RSA-OAEP | vol de la clé RSA de Bob | ancien message relu | absence de FS en mode RSA |

Points à retenir sur chaque scénario :

1. **Échange normal.** Le script affiche l'empreinte de la clé de Bob et les premiers octets du paquet tel que le relais le voit : `534d5347` (`SMSG`), la version, le mode, puis « alice » et « bob » **en clair**. Le contenu et la clé AES sont illisibles pour le relais, pas les métadonnées.
2. **Rejeu.** Le paquet rejoué est authentique. Seule la fenêtre le rejette, les deux fois, et aucun message n'est affiché deux fois.
3. **Falsification du contenu.** Le script inverse un bit à l'indice `-300` du paquet. Pour le message utilisé (RSA-2048, contenu de 17 octets), cet octet tombe dans le **nonce**, et non dans le texte chiffré comme le laisse entendre le titre du scénario. Le verdict est le même, et la signature, vérifiée avant le déchiffrement, intervient en premier : AES-GCM n'est même pas appelé. Le test exhaustif `test_tampering_any_byte_is_rejected` couvre toutes les positions, texte chiffré compris.
4. **Métadonnées.** Le compteur fait partie des données signées et de l'AAD : il ne peut pas être manipulé sans la clé privée d'Alice.
5. **Usurpation.** Chiffrer vers Bob ne demande aucun secret : Mallory peut fabriquer un paquet valide pour lui. C'est la signature, vérifiée avec la clé épinglée d'Alice, qui la démasque.
6. **Redirection.** Le client refuse même de traiter le paquet. Le destinataire fait partie de l'en-tête signé, donc le relais ne peut pas le réécrire.
7. **Rotation.** À partir du 4e message, Alice a négocié une nouvelle clé AES : une fuite de la clé d'une session ne compromet que cette session.
8. **Confidentialité persistante.** Le script vérifie que l'identifiant de la prekey utilisée n'est plus dans `b2._prekeys` : la clé privée X25519 a été effacée. La conclusion affichée est un texte fixe qui découle de cette vérification, elle n'est pas calculée.
9. **Contre-exemple.** Avec la clé RSA de Bob, le script déchiffre le blob OAEP du premier paquet de la section 1 (mode RSA), obtient la clé AES et relit « Salut Bob ! ». Cela justifie l'extension ECDHE.

### 8.4 Ce que la validation ne démontre pas

- Les tests vérifient des comportements, pas des preuves : ils ne démontrent pas l'impossibilité mathématique de retrouver un secret. Le test de confidentialité persistante vérifie en mode RSA que le clair **est** récupérable avec la clé RSA, et en mode ECDHE que la clé privée de la prekey a été **effacée** ; il ne tente pas d'attaque contre X25519.
- La couverture de code n'a pas été mesurée, et aucun test de mutation ni de fuzzing n'a été fait (seulement `test_garbage_input_does_not_crash` et le test à un bit par position).
- Aucun test ne vérifie l'absence de canaux auxiliaires ni l'effacement réel de la mémoire.
- Les tests tournent sur Python 3.12 (avec `cryptography` 41) et sur Python 3.14 (`cryptography` 50). Le projet déclare `requires-python >= 3.10`, mais cette version n'a pas été essayée.

## 9. Évaluation de performance

### 9.1 Méthode

`scripts/bench.py` génère deux clés RSA-3072, puis mesure avec `time.perf_counter` la **médiane de 20 itérations** pour :

- **A** : l'établissement d'une session (premier paquet, contenu de 64 octets) côté expéditeur et côté destinataire ;
- **B** : un message courant dans une session déjà établie, pour des contenus de 64 octets, 1 Kio et 64 Kio ;
- **C** : 100 messages de 256 octets selon la fréquence de rotation (jamais, tous les 100, 10 et 1 messages).

Les tailles sont celles du format binaire réel, en-têtes inclus. Les mesures ont été faites avec Python 3.12 et `cryptography` 41, en une seule série.

### 9.2 Résultats

**A. Établissement d'une session**

| Méthode | Expéditeur (ms) | Destinataire (ms) | Premier paquet (o) |
|---|---:|---:|---:|
| RSA-OAEP | 2,31 | 2,37 | 930 |
| ECDHE (X25519) | 2,29 | 0,73 | 594 |

**B. Message courant**

| Contenu (o) | Méthode | Chiffrer et signer (ms) | Vérifier et déchiffrer (ms) | Paquet (o) |
|---:|---|---:|---:|---:|
| 64 | RSA-OAEP | 1,72 | 0,61 | 546 |
| 64 | ECDHE | 1,73 | 0,60 | 546 |
| 1 024 | RSA-OAEP | 1,69 | 0,57 | 1 506 |
| 1 024 | ECDHE | 1,67 | 0,48 | 1 506 |
| 65 536 | RSA-OAEP | 1,74 | 0,58 | 66 018 |
| 65 536 | ECDHE | 1,73 | 0,56 | 66 018 |

**C. 100 messages de 256 octets selon la rotation**

| Rotation tous les… | Méthode | Sessions | Temps total (ms) | Octets transmis |
|---|---|---:|---:|---:|
| jamais | RSA-OAEP | 1 | 218,7 | 74 184 |
| jamais | ECDHE | 1 | 220,4 | 73 848 |
| 100 messages | RSA-OAEP | 1 | 220,6 | 74 184 |
| 100 messages | ECDHE | 1 | 218,4 | 73 848 |
| 10 messages | RSA-OAEP | 10 | 232,1 | 77 640 |
| 10 messages | ECDHE | 10 | 224,7 | 74 280 |
| 1 message | RSA-OAEP | 100 | 419,7 | 112 200 |
| 1 message | ECDHE | 100 | 280,1 | 78 600 |

### 9.3 Analyse

- **Le coût d'un message courant est identique dans les deux modes** (environ 2,3 ms, soit 1,7 ms pour chiffrer et signer et 0,6 ms pour vérifier et déchiffrer) et ne dépend pas de la taille du contenu : l'AES-GCM est négligeable devant la signature RSA-PSS, même à 64 Kio. La rotation n'a donc **aucun coût par message**, seulement à l'établissement.
- **Le coût d'établissement diffère.** En déduisant de la série C, chaque session supplémentaire coûte environ **2,0 ms en RSA** et **0,6 ms en ECDHE** ((419,7 − 218,7) / 99 et (280,1 − 220,4) / 99), ce qui est cohérent avec la série A. Le surcoût RSA est probablement l'opération à clé privée de Bob, mais cette attribution est une inférence, non mesurée séparément.
- **Rotation tous les 10 messages** : +6 % (RSA) et +2 % (ECDHE) par rapport à l'absence de rotation. **Rotation à chaque message** : environ +92 % (RSA) contre +27 % (ECDHE).
- **Taille** : le premier paquet est plus petit de 336 octets en ECDHE (48 octets de `key_material` contre 384), soit 33 600 octets économisés sur 100 sessions (112 200 contre 78 600), et la formule se vérifie exactement : `100 × (256 + 482) + 384 × sessions` octets en RSA.
- Les écarts de quelques millisecondes entre les lignes « jamais » et « 100 messages » sont du bruit de mesure : ces deux configurations font exactement le même travail.

### 9.4 Limites de la mesure

Une seule machine et une seule série de 20 itérations, sans écart-type ni intervalle de confiance. Python ajoute son propre coût : par exemple, la clé publique de l'expéditeur est rechargée depuis le PEM à chaque paquet reçu, ce qui contribue probablement aux 0,6 ms de vérification (inférence, non mesurée). Les chiffres donnent un ordre de grandeur et des proportions, pas des performances absolues.

### 9.5 Conclusion de la comparaison

| | RSA-OAEP | ECDHE |
|---|---|---|
| Coût par message | identique | identique |
| Coût par session (rotation) | environ 2,0 ms | environ 0,6 ms |
| Premier paquet | 930 o | 594 o |
| Confidentialité persistante | **non** | **oui** |
| Infrastructure | aucune | prekeys à publier et à renouveler |
| Panne possible | aucune | `NoPrekeyAvailableError` si plus de prekey |

**La rotation seule n'apporte pas la confidentialité persistante en mode RSA.** Elle limite le volume de données chiffré par une même clé et réduit la fenêtre d'exposition d'une clé de session, mais la clé RSA du destinataire reste la clé maîtresse de tout l'historique. ECDHE avec effacement des clés éphémères est le seul mécanisme du projet qui protège l'historique, et il le fait sans surcoût par message.

## 10. Développement

### 10.1 Démarche

Le développement s'est fait en couches, de la plus basse à la plus haute, avec des tests écrits dès que la couche supérieure existait.

| Étape | Contenu | Résultat |
|---|---|---|
| 1. Analyse | lecture de l'énoncé et de la proposition, liste des exigences et des pistes d'extension | tableau de couverture (2.3) |
| 2. Choix techniques | Python et `cryptography` ; `unittest` de la bibliothèque standard et résultats en tableaux Markdown (ni `pytest` ni `matplotlib` n'étaient installés) | aucune dépendance en dehors de `cryptography` |
| 3. Conception | format de paquet, ordre des vérifications, relais en mémoire modélisé comme attaquant | sections 4 à 6 |
| 4. Implémentation | `errors`, `crypto`, `packet`, `replay`, `keystore`, `relay`, puis `client` | environ 1 030 lignes |
| 5. Tests | 33 tests, relais attaquant, horloge simulée | tous verts |
| 6. Démonstration et mesures | `demo.py` (9 scénarios), `bench.py` (3 séries) | `docs/results.md` |
| 7. Restructuration | passage au projet `uv` avec disposition `src/`, déplacement des PDF et des résultats dans `docs/` | dépôt actuel |
| 8. Documentation et communication | documentation de la démonstration, présentation de 20 diapositives, puis ce rapport | `docs/presentation.pptx` |

L'historique git compte quatre commits : `first commit` (code, tests, démonstration et mesures), `rangemennt` (restructuration), `explication scénario` (documentation de la démonstration) et `ajoute présentation`.

### 10.2 Décisions de conception

| Décision | Alternative écartée | Raison |
|---|---|---|
| Signer tout le paquet (« sign-the-ciphertext ») | signer seulement le clair, ou seulement la clé | vérifier avant de déchiffrer ; lier compteur, date et identités à la signature |
| Identités et métadonnées dans l'AAD | AAD vide | une même donnée protégée par le tag et par la signature ; empêche de re-signer un paquet sous une autre identité |
| Nonce déterministe `0³² ‖ compteur`, une clé par session | nonce aléatoire de 96 bits | pas de borne d'anniversaire ; le compteur sert aussi d'anti-rejeu |
| Fenêtre glissante de 64 compteurs | mémoriser tous les couples (session, compteur) | mémoire constante, désordre toléré |
| Horodatage en plus du compteur | compteur seul | borne l'exposition après redémarrage et empêche l'accumulation d'état |
| `check()` puis `commit()` | mettre à jour la fenêtre dès la réception | un paquet forgé ne peut pas consommer un compteur légitime |
| Label OAEP = `session_id` | label vide | un blob de clé ne se réutilise pas dans une autre session |
| Prekeys signées par l'identité RSA | prekeys non signées | Diffie-Hellman n'authentifie pas ; le relais ne peut pas servir une fausse clé |
| Mode ECDHE explicite, sans repli sur RSA | repli automatique | évite un affaiblissement silencieux (attaque par rétrogradation) |
| Une exception par cause de rejet | une seule exception générique | tests précis, diagnostic clair |
| Relais en mémoire avec `wire_log`, `inject`, `interceptor` | vrai serveur réseau | tests déterministes ; le sujet porte sur la cryptographie, pas sur la messagerie |
| Épinglage TOFU des clés | confiance aveugle dans l'annuaire | détecte une substitution après le premier contact |

### 10.3 Difficultés rencontrées et corrections

- **Lenteur de la génération de clés RSA.** Les tests auraient dû générer des clés à chaque cas. Les clés RSA-2048 sont mises en cache (`lru_cache`) et la suite s'exécute en environ une seconde.
- **Tests dépendant du temps.** Les tests de fraîcheur et de rotation par le temps ne pouvaient pas dormir réellement. Une horloge simulée (`FakeClock`) est injectée dans les clients.
- **Erreurs trouvées à la première exécution des tests :**
  - une erreur de syntaxe (littéral d'octets avec un caractère accentué), corrigée en encodant la chaîne ;
  - deux échecs de `test_reordering_within_window_is_tolerated` : les paquets étaient déjà livrés par `send_message`, puis réinjectés, donc rejetés comme rejeux. C'était un défaut du **test** (la boîte n'était pas vidée), pas du protocole ;
  - des avertissements `ResourceWarning` (fichiers non fermés), corrigés avec `with` et vérifiés avec `python -W error`.
- **Nettoyage du client.** Des importations inutilisées, un bloc `try/except` qui relançait l'exception sans rien faire et une méthode factice ajoutée pour taire des avertissements ont été supprimés.
- **Tests écrits trop vite.** Le test de substitution de clé effaçait l'état à l'intérieur du bloc `assertRaises`, ce qui ne testait pas la bonne chose ; le test d'usurpation contenait un bloc inutile. Les deux ont été corrigés.
- **Restructuration du dépôt.** Le projet `uv` avait un `pyproject.toml` qui exigeait Python 3.14 et un script d'exemple. J'ai conservé le projet, déclaré `module-name = "securemsg"` pour `uv_build`, abaissé `requires-python` à 3.10 (le code n'utilise rien de plus récent), supprimé `requirements.txt` et le squelette, et ajouté `*.key`, `*.pem` et `.env` au `.gitignore`.
- **Précision de la documentation.** En rédigeant ce rapport, la vérification du scénario 3 de la démonstration a montré que l'octet modifié est un octet du nonce et non du texte chiffré (voir 8.3). Le comportement n'est pas faux, mais son intitulé est imprécis.

### 10.4 Outils et dépôt

```
src/securemsg/   code de la messagerie (paquet installable)
tests/           tests des propriétés de sécurité et des attaques
scripts/         demo.py (démonstration), bench.py (mesures), build_presentation.py
docs/            proposition, énoncé, résultats des mesures, presentation.pptx
pyproject.toml   projet uv (module securemsg, dépendance : cryptography)
```

Python 3.14 pour l'environnement `uv`, `cryptography` 50.0.2 dans cet environnement. `python-pptx` n'est utilisé que ponctuellement pour générer la présentation (`uv run --with`), et ne fait pas partie des dépendances.

## 11. Limites

**Protocole**

- Le premier paquet d'une session transporte la clé. S'il est perdu ou arrive après les suivants, ceux-ci sont rejetés (`UnknownSessionError`). Un vrai système ajouterait des accusés de réception ou répéterait le `key_material`.
- L'état anti-rejeu est en mémoire : il est perdu au redémarrage. L'horodatage limite l'exposition à la fenêtre de ±5 minutes, mais pendant ce temps un paquet déjà vu peut être accepté de nouveau en mode RSA.
- Le protocole suppose des horloges à quelques minutes près.
- La taille d'un paquet est limitée à 1 Mio (`MAX_PACKET_SIZE`) ; le relais limite aussi les boîtes à 10 000 paquets et les prekeys à 200 par utilisateur.

**Identités et clés**

- Pas de PKI ni de révocation de clé d'identité. La confiance repose sur l'épinglage au premier usage : un relais malveillant au **tout premier** contact peut substituer une clé, sauf si l'empreinte est vérifiée hors bande avec `pin_contact()`.
- Le relais enregistre la première clé reçue pour une identité : une personne peut s'inscrire sous le nom d'un autre avant lui (squat d'identité). L'écrasement est refusé, mais pas l'occupation préalable.
- En mode ECDHE, la protection commence une fois la prekey effacée (6.6). Un relais malveillant peut épuiser les prekeys.
- Python ne garantit pas l'effacement des secrets en mémoire (ramasse-miettes) : l'« effacement » des clés éphémères consiste à retirer les références.

**Métadonnées et responsabilité**

- Le relais voit qui parle à qui, quand, et la taille des paquets.
- La signature rend l'expéditeur d'un message identifiable de façon définitive : pas de déni plausible.

**Portée**

- Le relais est un objet en mémoire (aucun réseau réel, pas de concurrence entre processus, un verrou par instance).
- Pas de conversation de groupe, pas d'historique persistant, pas de reprise sur incident.

## 12. Pistes d'amélioration

1. **Ajouter un test** pour la re-signature d'un paquet sous une autre identité (6.2), vérifiée ponctuellement mais absente de la suite.
2. **Rendre la démonstration exacte** : faire modifier un octet du texte chiffré dans le scénario 3, ou corriger son intitulé.
3. **Renvoyer le `key_material`** jusqu'à accusé de réception, pour supporter la perte du premier paquet.
4. **Persister l'état anti-rejeu** (fichier chiffré) pour supprimer la fenêtre d'exposition au redémarrage.
5. **Contrôler la date des prekeys** et leur donner une durée de vie, et publier une prekey « de secours » pour limiter l'effet d'un épuisement.
6. **Mettre en cache les clés publiques chargées** au lieu de relire le PEM à chaque paquet.
7. **Un échange éphémère des deux côtés** (clé de Bob renouvelée régulièrement, puis ratchet de type Double Ratchet) pour étendre la confidentialité persistante à chaque message.
8. **Vrai transport réseau** (sockets ou HTTP) avec un relais concurrent, et fuzzing de l'analyse de paquets.
9. **Mesurer la couverture** des tests, et répéter les mesures de performance sur plusieurs machines avec écart-type.

## 13. Conclusion

Le projet répond au noyau obligatoire (RSA, AES-GCM, OAEP, PSS, gestion des nonces) et dépasse le minimum demandé : la menace de rejeu est traitée par une défense à quatre niveaux, validée par 33 tests et une démonstration de 9 scénarios ; la rotation des clés de session et un mode ECDHE à confidentialité persistante sont comparés expérimentalement à RSA-OAEP.

Les mesures confirment que le choix entre les deux modes ne se joue pas sur le coût par message (identique) mais sur l'établissement de session, où ECDHE coûte environ trois fois moins, et surtout sur la **protection de l'historique** : en mode RSA, la rotation seule laisse toutes les sessions passées lisibles par quiconque obtient plus tard la clé RSA du destinataire.

Les limites (premier paquet perdu, état anti-rejeu non persistant, confiance au premier usage, relais en mémoire) sont assumées et documentées. Elles sont de l'ordre de l'ingénierie du système, et non de la conception cryptographique, que le projet cherchait à justifier et à démontrer.

## 14. Annexes

### A. Paramètres

| Paramètre | Valeur par défaut | Emplacement |
|---|---|---|
| Taille des clés RSA | 3072 bits (2048 dans les tests et la démo) | `crypto.DEFAULT_RSA_BITS` |
| Clé AES | 32 octets (AES-256) | `crypto.AES_KEY_SIZE` |
| Nonce GCM / tag GCM | 12 / 16 octets | `crypto.GCM_NONCE_SIZE`, `packet.GCM_TAG_SIZE` |
| `session_id` / `prekey_id` | 16 / 16 octets | `packet.py` |
| Rotation par messages | 100 | `Client(rotate_after_messages=…)` |
| Rotation par durée | 3600 s | `Client(rotate_after_seconds=…)` |
| Tolérance d'horloge | 300 s | `Client(max_skew_seconds=…)` |
| Fenêtre anti-rejeu | 64 compteurs | `Client(replay_window=…)` |
| Compteur maximal | 2³² − 1 | `client.MAX_COUNTER` |
| scrypt | N = 2¹⁵, r = 8, p = 1 | `keystore.DEFAULT_LOG_N` |
| Taille maximale d'un paquet | 1 Mio | `packet.MAX_PACKET_SIZE` |
| Prekeys maximales par utilisateur | 200 | `relay.MAX_PREKEYS_PER_USER` |
| Taille maximale d'une boîte aux lettres | 10 000 paquets | `relay.MAX_MAILBOX` |
| Taille maximale d'une identité | 255 octets | `packet.MAX_NAME_SIZE` |

### B. Exceptions (`src/securemsg/errors.py`)

| Exception | Cause |
|---|---|
| `MalformedPacketError` | format binaire invalide, nonce incohérent, mode différent de la session |
| `InvalidSignatureError` | signature RSA-PSS invalide |
| `WrongRecipientError` | paquet destiné à un autre, ou réfléchi vers son expéditeur |
| `ReplayError` | compteur déjà reçu ou trop ancien |
| `StalePacketError` | horodatage hors de la tolérance |
| `UnknownSessionError` | session inconnue (1er paquet manquant) ou retirée par la rotation |
| `DecryptionError` | tag GCM invalide, déchiffrement OAEP impossible, clé de taille invalide |
| `UnknownIdentityError` | identité absente de l'annuaire |
| `KeyChangedError` | la clé publique d'un contact a changé |
| `IdentityAlreadyRegisteredError` | une autre clé est déjà enregistrée pour cette identité |
| `NoPrekeyAvailableError` | plus de prekey disponible pour ce destinataire |
| `InvalidPrekeyError` | prekey inconnue, déjà consommée, mal formée ou pour une autre identité |
| `KeystoreError` | fichier de clés illisible, mauvaise phrase de passe, fichier altéré |

Toutes héritent de `SecureMsgError`.

### C. Commandes utiles

```
uv run python -m unittest discover -v                    # tous les tests
uv run python -W error -m unittest discover              # avertissements traités comme erreurs
uv run python scripts/demo.py                            # démonstration
uv run python scripts/bench.py --bits 3072 --iters 20 --out docs/results.md
uv run --with python-pptx python scripts/build_presentation.py
```

### D. Glossaire

- **AEAD** : chiffrement authentifié avec données associées (ici AES-GCM).
- **AAD** : données associées, authentifiées mais non chiffrées.
- **ECDHE** : Diffie-Hellman sur courbe elliptique avec clés éphémères.
- **Prekey** : clé publique X25519 à usage unique, publiée à l'avance et signée.
- **Confidentialité persistante** (*forward secrecy*) : la compromission d'une clé durable ne révèle pas les messages passés.
- **TOFU** : confiance au premier usage (la clé vue la première fois est épinglée).
- **Rejeu** : retransmission d'un paquet authentique intercepté.
