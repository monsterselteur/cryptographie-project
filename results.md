# Résultats du banc d'essai (RSA-3072, médiane sur 20 itérations)

## A. Établissement de session (1er paquet, contenu de 64 o)

| Méthode | Expéditeur (ms) | Destinataire (ms) | Taille du paquet (o) |
|---|---:|---:|---:|
| RSA-OAEP | 2.31 | 2.37 | 930 |
| ECDHE (X25519) | 2.29 | 0.73 | 594 |

## B. Message courant (session déjà établie)

| Contenu (o) | Méthode | Chiffrer+signer (ms) | Vérifier+déchiffrer (ms) | Paquet (o) |
|---:|---|---:|---:|---:|
| 64 | RSA-OAEP | 1.72 | 0.61 | 546 |
| 64 | ECDHE (X25519) | 1.73 | 0.60 | 546 |
| 1024 | RSA-OAEP | 1.69 | 0.57 | 1506 |
| 1024 | ECDHE (X25519) | 1.67 | 0.48 | 1506 |
| 65536 | RSA-OAEP | 1.74 | 0.58 | 66018 |
| 65536 | ECDHE (X25519) | 1.73 | 0.56 | 66018 |

## C. 100 messages de 256 o selon la fréquence de rotation

| Rotation tous les… msg | Méthode | Sessions | Temps total (ms) | Octets transmis |
|---:|---|---:|---:|---:|
| jamais | RSA-OAEP | 1 | 218.7 | 74184 |
| jamais | ECDHE (X25519) | 1 | 220.4 | 73848 |
| 100 | RSA-OAEP | 1 | 220.6 | 74184 |
| 100 | ECDHE (X25519) | 1 | 218.4 | 73848 |
| 10 | RSA-OAEP | 10 | 232.1 | 77640 |
| 10 | ECDHE (X25519) | 10 | 224.7 | 74280 |
| 1 | RSA-OAEP | 100 | 419.7 | 112200 |
| 1 | ECDHE (X25519) | 100 | 280.1 | 78600 |
