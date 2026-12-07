"""Exceptions du protocole.

Chaque cause de rejet d'un paquet a sa propre exception : les tests et les
scénarios d'attaque peuvent ainsi vérifier *pourquoi* un paquet a été refusé,
et pas seulement qu'il l'a été.
"""


class SecureMsgError(Exception):
    """Classe de base de toutes les erreurs du protocole."""


class MalformedPacketError(SecureMsgError):
    """Le paquet ne respecte pas le format binaire attendu."""


class InvalidSignatureError(SecureMsgError):
    """La signature RSA-PSS ne correspond pas à la clé publique de l'expéditeur."""


class WrongRecipientError(SecureMsgError):
    """Le paquet est destiné à un autre utilisateur (redirection / réflexion)."""


class ReplayError(SecureMsgError):
    """Le paquet (session, compteur) a déjà été reçu ou est hors fenêtre."""


class StalePacketError(SecureMsgError):
    """L'horodatage du paquet est hors de la fenêtre de fraîcheur acceptée."""


class UnknownSessionError(SecureMsgError):
    """Aucune clé de session connue pour ce paquet (premier paquet perdu ?)."""


class DecryptionError(SecureMsgError):
    """Échec du déchiffrement (tag GCM invalide, clé OAEP invalide, ...)."""


class UnknownIdentityError(SecureMsgError):
    """Le relais ne connaît pas la clé publique de cet utilisateur."""


class KeyChangedError(SecureMsgError):
    """La clé publique d'un contact a changé depuis sa première utilisation."""


class NoPrekeyAvailableError(SecureMsgError):
    """Le destinataire n'a plus de clé éphémère ECDHE disponible sur le relais."""


class InvalidPrekeyError(SecureMsgError):
    """Clé éphémère invalide, mal signée, inconnue ou déjà consommée."""


class IdentityAlreadyRegisteredError(SecureMsgError):
    """Une autre clé publique est déjà enregistrée pour cette identité."""


class KeystoreError(SecureMsgError):
    """Fichier de clés privées illisible ou mauvaise phrase de passe."""
