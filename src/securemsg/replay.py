"""Fenêtre anti-rejeu glissante (même principe qu'IPsec ESP / DTLS).

Pour chaque session on retient le plus grand compteur reçu (`highest`) et un
masque de bits des `size` compteurs précédents. Mémoire constante (O(size)),
tolère le désordre dans la fenêtre, rejette tout doublon et tout paquet trop
ancien.

Protocole d'utilisation : `check()` AVANT le déchiffrement, `commit()` APRÈS
un déchiffrement réussi. Un paquet forgé (qui échoue à la signature ou au tag
GCM) ne peut ainsi jamais « empoisonner » la fenêtre.
"""

from __future__ import annotations

from .errors import ReplayError


class ReplayWindow:
    def __init__(self, size: int = 64) -> None:
        if size < 1:
            raise ValueError("taille de fenêtre invalide")
        self.size = size
        self.highest = -1
        self._bitmap = 0  # bit i == 1  <=>  compteur (highest - i) déjà reçu
        self._mask = (1 << size) - 1

    def check(self, counter: int) -> None:
        if counter < 0:
            raise ReplayError("compteur négatif")
        if counter > self.highest:
            return
        age = self.highest - counter
        if age >= self.size:
            raise ReplayError(f"compteur {counter} trop ancien (fenêtre = {self.size})")
        if (self._bitmap >> age) & 1:
            raise ReplayError(f"compteur {counter} déjà reçu (rejeu)")

    def commit(self, counter: int) -> None:
        if counter > self.highest:
            shift = counter - self.highest
            if shift >= self.size:
                self._bitmap = 1
            else:
                self._bitmap = ((self._bitmap << shift) | 1) & self._mask
            self.highest = counter
        else:
            self._bitmap |= 1 << (self.highest - counter)
