"""Génère la présentation du projet : docs/presentation.pptx.

Usage : uv run --with python-pptx python scripts/build_presentation.py

Les chiffres des diapositives de résultats proviennent de docs/results.md
(RSA-3072, médiane sur 20 itérations).
"""

from __future__ import annotations

from pathlib import Path

from lxml import etree
from pptx import Presentation
from pptx.chart.data import CategoryChartData
from pptx.dml.color import RGBColor
from pptx.enum.chart import XL_CHART_TYPE, XL_LEGEND_POSITION
from pptx.enum.shapes import MSO_SHAPE
from pptx.enum.text import MSO_ANCHOR, PP_ALIGN
from pptx.oxml.ns import qn
from pptx.util import Emu, Inches, Pt

OUT = Path(__file__).resolve().parent.parent / "docs" / "presentation.pptx"

NAVY = RGBColor(0x14, 0x24, 0x3F)
TEAL = RGBColor(0x00, 0x8C, 0x95)
ORANGE = RGBColor(0xE0, 0x82, 0x10)
RED = RGBColor(0xC6, 0x28, 0x28)
GREEN = RGBColor(0x2E, 0x7D, 0x32)
LIGHT = RGBColor(0xF1, 0xF4, 0xF8)
GREY = RGBColor(0x5F, 0x6B, 0x7A)
DARK = RGBColor(0x22, 0x2B, 0x38)
WHITE = RGBColor(0xFF, 0xFF, 0xFF)
SOFT_TEAL = RGBColor(0x9F, 0xE3, 0xE6)

SLIDE_W, SLIDE_H = 13.333, 7.5
FOOTER = "Messagerie sécurisée hybride  |  8INF874 Cryptographie  |  UQAC"

prs = Presentation()
prs.slide_width = Inches(SLIDE_W)
prs.slide_height = Inches(SLIDE_H)
BLANK = prs.slide_layouts[6]
_counter = {"n": 0}


# ----------------------------------------------------------------- helpers
def _runs(paragraph, text, size, color, bold=False):
    """`Titre :: reste` => « Titre » en gras suivi du reste en normal."""
    if " :: " in text:
        head, rest = text.split(" :: ", 1)
        parts = [(head + " ", True), (rest, bold)]
    else:
        parts = [(text, bold)]
    for chunk, is_bold in parts:
        run = paragraph.add_run()
        run.text = chunk
        run.font.size = Pt(size)
        run.font.bold = is_bold
        run.font.color.rgb = color


def text(slide, x, y, w, h, content, size=18, color=DARK, bold=False,
         align=PP_ALIGN.LEFT, anchor=MSO_ANCHOR.TOP, space_after=0):
    box = slide.shapes.add_textbox(Inches(x), Inches(y), Inches(w), Inches(h))
    tf = box.text_frame
    tf.word_wrap = True
    tf.vertical_anchor = anchor
    lines = content if isinstance(content, list) else [content]
    for i, line in enumerate(lines):
        p = tf.paragraphs[0] if i == 0 else tf.add_paragraph()
        p.alignment = align
        p.space_after = Pt(space_after)
        _runs(p, line, size, color, bold)
    return box


def bullets(slide, x, y, w, h, items, size=18, color=DARK, space_after=8):
    box = slide.shapes.add_textbox(Inches(x), Inches(y), Inches(w), Inches(h))
    tf = box.text_frame
    tf.word_wrap = True
    for i, item in enumerate(items):
        p = tf.paragraphs[0] if i == 0 else tf.add_paragraph()
        p.space_after = Pt(space_after)
        _runs(p, item, size, color)
        pPr = p._p.get_or_add_pPr()
        pPr.set("marL", str(Emu(Inches(0.28))))
        pPr.set("indent", str(-Emu(Inches(0.28))))
        bu = etree.SubElement(pPr, qn("a:buChar"))
        bu.set("char", "\u2022")
    return box


def rect(slide, x, y, w, h, fill, shape=MSO_SHAPE.RECTANGLE, line=None):
    s = slide.shapes.add_shape(shape, Inches(x), Inches(y), Inches(w), Inches(h))
    s.fill.solid()
    s.fill.fore_color.rgb = fill
    if line is None:
        s.line.fill.background()
    else:
        s.line.color.rgb = line
    s.shadow.inherit = False
    return s


def block(slide, x, y, w, h, fill, lines, size=14, color=WHITE,
          shape=MSO_SHAPE.RECTANGLE, bold_first=True):
    s = rect(slide, x, y, w, h, fill, shape)
    tf = s.text_frame
    tf.word_wrap = True
    tf.vertical_anchor = MSO_ANCHOR.MIDDLE
    tf.margin_left = tf.margin_right = Inches(0.08)
    for i, line in enumerate(lines):
        p = tf.paragraphs[0] if i == 0 else tf.add_paragraph()
        p.alignment = PP_ALIGN.CENTER
        _runs(p, line, size if i == 0 else size - 2, color, bold=(i == 0 and bold_first))
    return s


def card(slide, x, y, w, h, title, items, accent=TEAL, size=15, title_size=17):
    rect(slide, x, y, w, h, LIGHT)
    rect(slide, x, y, 0.09, h, accent)
    text(slide, x + 0.25, y + 0.12, w - 0.4, 0.45, title, title_size, accent, bold=True)
    bullets(slide, x + 0.25, y + 0.62, w - 0.45, h - 0.7, items, size, space_after=5)


def arrow(slide, x, y, w, h, fill=TEAL):
    return rect(slide, x, y, w, h, fill, MSO_SHAPE.RIGHT_ARROW)


def new_slide(title, notes=None):
    slide = prs.slides.add_slide(BLANK)
    _counter["n"] += 1
    rect(slide, 0, 0, SLIDE_W, 0.18, NAVY)
    text(slide, 0.6, 0.38, 12.1, 0.8, title, 30, NAVY, bold=True, anchor=MSO_ANCHOR.MIDDLE)
    rect(slide, 0.65, 1.2, 1.4, 0.06, TEAL)
    text(slide, 0.6, 7.05, 9, 0.3, FOOTER, 10, GREY)
    text(slide, 11.7, 7.05, 1.0, 0.3, str(_counter["n"] + 1), 10, GREY, align=PP_ALIGN.RIGHT)
    if notes:
        slide.notes_slide.notes_text_frame.text = notes
    return slide


def table(slide, x, y, col_w, rows, size=13, row_h=0.5, header_fill=NAVY):
    shape = slide.shapes.add_table(
        len(rows), len(col_w), Inches(x), Inches(y), Inches(sum(col_w)), Inches(row_h * len(rows))
    )
    tbl = shape.table
    for j, cw in enumerate(col_w):
        tbl.columns[j].width = Inches(cw)
    for i, row in enumerate(rows):
        tbl.rows[i].height = Inches(row_h)
        for j, value in enumerate(row):
            color, bold = (WHITE if i == 0 else DARK), (i == 0)
            if isinstance(value, tuple):
                value, color, bold = value
            cell = tbl.cell(i, j)
            cell.vertical_anchor = MSO_ANCHOR.MIDDLE
            cell.margin_left = cell.margin_right = Inches(0.08)
            cell.fill.solid()
            cell.fill.fore_color.rgb = header_fill if i == 0 else (LIGHT if i % 2 else WHITE)
            tf = cell.text_frame
            tf.word_wrap = True
            p = tf.paragraphs[0]
            _runs(p, value, size, color, bold)
    return tbl


# ------------------------------------------------------------ 1. titre
s = prs.slides.add_slide(BLANK)
s.background.fill.solid()
s.background.fill.fore_color.rgb = NAVY
rect(s, 0.8, 2.35, 1.6, 0.08, TEAL)
text(s, 0.8, 2.55, 11.5, 1.0, "Messagerie sécurisée hybride", 46, WHITE, bold=True)
text(s, 0.8, 3.55, 11.5, 0.9, "RSA-OAEP  \u00b7  AES-GCM  \u00b7  RSA-PSS", 26, SOFT_TEAL)
text(s, 0.8, 4.2, 11.5, 0.9,
     "Protection contre le rejeu, rotation des clés de session et comparaison avec ECDHE",
     20, WHITE)
text(s, 0.8, 6.0, 11.5, 0.9,
     ["8INF874 \u2013 Cryptographie  |  Automne 2026  |  UQAC", "Projet 1 : Hugo Aumond"],
     16, SOFT_TEAL)
s.notes_slide.notes_text_frame.text = (
    "Présenter le projet : une messagerie simplifiée où l'on justifie chaque choix cryptographique "
    "et où l'on démontre les propriétés par des tests, pas une application complète."
)

# ------------------------------------------------------------ 2. objectif
s = new_slide(
    "Objectif et périmètre",
    "Le sujet impose un noyau (RSA, AES-GCM, OAEP, PSS, nonces, une attaque) et au moins une "
    "extension originale. Nous en avons choisi trois, liées entre elles.",
)
card(s, 0.6, 1.6, 6.0, 4.9, "Noyau obligatoire (projet 1)", [
    "Une paire de clés RSA par identité",
    "Clé AES de session aléatoire, contenu chiffré en AES-GCM",
    "RSA-OAEP :: protège la clé AES avec la clé publique du destinataire",
    "RSA-PSS :: signe le paquet, vérifié avant tout déchiffrement",
    "Gestion des nonces et attaque étudiée :: le rejeu",
], TEAL, 16)
card(s, 6.85, 1.6, 5.85, 4.9, "Extensions originales", [
    "Rotation périodique :: nouvelle clé de session après N messages ou T secondes",
    "Mode ECDHE :: X25519 + HKDF, confidentialité persistante",
    "Comparaison expérimentale :: RSA-OAEP vs ECDHE, en temps et en taille",
    "Données associées (AAD) :: l'en-tête (qui, à qui, compteur, date) est protégé sans être chiffré",
    "Clé privée chiffrée sur disque :: scrypt dérive une clé de la phrase de passe, AES-GCM chiffre le fichier",
], ORANGE, 16)
text(s, 0.6, 6.6, 12.1, 0.4,
     "But : justifier les choix cryptographiques et démontrer leurs propriétés par des tests.",
     14, GREY)

# ------------------------------------------------------------ 3. architecture
s = new_slide(
    "Architecture : un relais qui ne doit rien savoir",
    "Le relais est modélisé comme un attaquant : il peut écouter (wire_log), injecter ou rejouer "
    "(inject) et modifier (interceptor). Toute la sécurité repose sur les clients.",
)
block(s, 0.6, 1.9, 2.8, 1.8, NAVY, ["Alice", "client expéditeur", "clé RSA privée"], 22,
      shape=MSO_SHAPE.ROUNDED_RECTANGLE)
block(s, 5.1, 1.9, 3.1, 1.8, ORANGE, ["Relais", "non fiable", "aucun secret"], 22,
      shape=MSO_SHAPE.ROUNDED_RECTANGLE)
block(s, 9.9, 1.9, 2.8, 1.8, NAVY, ["Bob", "client destinataire", "clé RSA privée"], 22,
      shape=MSO_SHAPE.ROUNDED_RECTANGLE)
arrow(s, 3.5, 2.6, 1.5, 0.4)
arrow(s, 8.3, 2.6, 1.5, 0.4)
text(s, 3.4, 1.95, 1.7, 0.6, ["paquet chiffré", "et signé"], 12, GREY, align=PP_ALIGN.CENTER)
text(s, 8.2, 1.95, 1.7, 0.6, ["paquet livré", "tel quel"], 12, GREY, align=PP_ALIGN.CENTER)
card(s, 0.6, 4.1, 3.9, 2.6, "Clients", [
    "Génèrent et gardent les clés",
    "Chiffrent, signent, vérifient",
    "Fenêtre anti-rejeu, rotation",
], NAVY, 14)
card(s, 4.7, 4.1, 3.9, 2.6, "Relais", [
    "Annuaire de clés publiques",
    "Prekeys ECDHE signées",
    "Boîtes aux lettres",
], ORANGE, 14)
card(s, 8.8, 4.1, 3.9, 2.6, "Modèle d'attaquant", [
    "wire_log :: écoute",
    "inject() :: rejeu, injection",
    "interceptor :: modification",
], RED, 14)

# ------------------------------------------------------------ 4. primitives
s = new_slide(
    "Primitives cryptographiques et justification",
    "Chaque primitive répond à un besoin précis. Le label OAEP = session_id empêche de "
    "réutiliser un blob de clé dans une autre session.",
)
table(s, 0.6, 1.6, [3.0, 2.9, 6.2], [
    ["Besoin", "Choix", "Pourquoi"],
    ["Confidentialité et intégrité", "AES-256-GCM", "AEAD : le tag détecte toute altération ; l'AAD lie les métadonnées"],
    ["Transport de la clé de session", "RSA-OAEP (SHA-256)", "Rembourrage probabiliste ; label OAEP = session_id"],
    ["Authenticité de l'expéditeur", "RSA-PSS (SHA-256)", "Signature probabiliste, couvre tout le paquet"],
    ["Confidentialité persistante", "ECDHE (X25519 + HKDF)", "Clés éphémères à usage unique, effacées après usage"],
], size=14, row_h=0.9)
text(s, 0.6, 6.45, 12.1, 0.4, "Clés RSA de 3072 bits, bibliothèque `cryptography` (aucune primitive réimplémentée).",
     13, GREY)

# ------------------------------------------------------------ 4a. AES-GCM
s = new_slide(
    "AES-GCM : chiffrer et authentifier en une passe",
    "GCM est un mode AEAD : il produit le texte chiffré et un tag d'authentification. Le chiffrement "
    "est un mode compteur (CTR) : AES chiffre nonce ‖ compteur de bloc pour fabriquer un flux, que "
    "l'on combine par XOR avec le message. Le tag vient de GHASH, un hachage polynomial dans un corps "
    "fini (clé H = AES(clé, 0)) appliqué aux AAD et au texte chiffré, masqué par AES(nonce). "
    "Les AAD sont authentifiées mais pas chiffrées : ce sont les métadonnées du paquet. "
    "Au déchiffrement, si le tag recalculé diffère, rien n'est rendu.",
)
for i, (label, col) in enumerate([
    ("Clé AES-256 (secrète)", NAVY),
    ("Nonce de 12 octets (unique)", TEAL),
    ("Message en clair", GREY),
    ("AAD : en-tête (non chiffré)", ORANGE),
]):
    block(s, 0.6, 1.55 + i * 0.65, 3.3, 0.55, col, [label], 13)
arrow(s, 4.0, 2.5, 0.7, 0.45)
block(s, 4.8, 1.55, 2.6, 2.5, NAVY, ["AES-GCM", "chiffre (mode CTR)", "authentifie (GHASH)"], 22,
      shape=MSO_SHAPE.ROUNDED_RECTANGLE)
arrow(s, 7.5, 2.5, 0.7, 0.45)
block(s, 8.4, 1.9, 4.3, 0.85, TEAL, ["Texte chiffré", "même taille que le message"], 16)
block(s, 8.4, 2.95, 4.3, 0.85, RED, ["Tag d'authentification", "16 octets"], 16)
card(s, 0.6, 4.3, 6.0, 2.6, "Comment ça marche", [
    "Chiffrement :: AES chiffre nonce ‖ compteur de bloc, le résultat est combiné au message par XOR (mode CTR)",
    "Authentification :: GHASH combine AAD et texte chiffré dans un corps fini, masqué par AES(nonce) : c'est le tag",
    "Déchiffrement :: le tag est recalculé et comparé ; le message n'est rendu que s'il est identique",
], TEAL, 13)
card(s, 6.85, 4.3, 5.85, 2.6, "Dans ce projet", [
    "Clé :: AES-256, propre à chaque session",
    "Nonce :: 0\u00b3\u00b2 ‖ compteur du message",
    "AAD :: en-tête et key_material, aussi couverts par la signature",
    "Tag invalide :: DecryptionError, aucun octet de clair n'est rendu",
], ORANGE, 13)

# ------------------------------------------------------------ 4a2. le nonce (après AES-GCM)
s = new_slide(
    "Le nonce : une valeur qui ne doit jamais se répéter",
    "Un nonce (number used once) est fourni à AES-GCM en plus de la clé. Il n'est pas secret, "
    "mais le couple (clé, nonce) ne doit jamais servir deux fois : sinon on perd la "
    "confidentialité et l'authenticité. Ici le nonce est construit à partir du compteur du "
    "message (4 octets à zéro, puis le compteur sur 8 octets). C'est sûr parce que chaque "
    "session a sa propre clé et que la rotation intervient avant que le compteur dépasse 2^32. "
    "Le même compteur sert ensuite à détecter les rejeux.",
)
card(s, 0.6, 1.6, 6.0, 2.2, "À quoi sert un nonce ?", [
    "Nonce = « number used once » :: valeur donnée à AES-GCM avec la clé",
    "Même clé et même nonce :: même flux de chiffrement",
    "Il n'est pas secret :: il voyage en clair dans le paquet",
], TEAL, 14)
card(s, 6.85, 1.6, 5.85, 2.2, "Si un nonce est réutilisé", [
    "Le XOR des deux textes chiffrés donne le XOR des messages en clair",
    "La clé d'authentification GCM peut être retrouvée :: faux tags possibles",
    "Confidentialité et authenticité perdues",
], RED, 14)
text(s, 0.6, 3.95, 12.1, 0.35, "Construction du nonce dans ce projet (12 octets)", 15, NAVY, bold=True)
block(s, 0.6, 4.35, 2.6, 0.7, GREY, ["00 00 00 00", "4 octets fixes"], 15)
block(s, 3.25, 4.35, 5.4, 0.7, TEAL, ["compteur du message", "8 octets : 0, 1, 2, …"], 15)
text(s, 8.9, 4.35, 3.8, 0.7, "Le même compteur figure dans l'en-tête signé du paquet.", 13, GREY,
     anchor=MSO_ANCHOR.MIDDLE)
card(s, 0.6, 5.25, 12.1, 1.7, "Pourquoi c'est sûr ici", [
    "Chaque session a sa propre clé AES :: le couple (clé, nonce) est toujours neuf",
    "Le compteur augmente de 1 par message :: rotation forcée avant 2\u00b3\u00b2 messages",
    "Le destinataire vérifie que le nonce correspond au compteur signé",
], GREEN, 14)

# ------------------------------------------------------------ 4b. RSA-OAEP
s = new_slide(
    "RSA-OAEP : chiffrer la clé de session",
    "RSA ne chiffre que des petits messages : on l'utilise uniquement pour la clé AES de 32 octets. "
    "OAEP ajoute une graine aléatoire et deux passes de MGF1 avant l'exponentiation RSA, ce qui rend "
    "le chiffrement probabiliste. Le label OAEP est le session_id : il est vérifié au déchiffrement, "
    "donc un blob copié dans une autre session échoue. La taille maximale d'un message est de "
    "k - 2 × 32 - 2 = 318 octets pour k = 384. Les erreurs de déchiffrement sont volontairement "
    "peu détaillées pour ne pas servir d'oracle.",
)
text(s, 0.6, 1.45, 12.1, 0.35, "Alice chiffre avec la clé publique de Bob", 14, NAVY, bold=True)
block(s, 0.6, 1.85, 2.55, 1.2, NAVY, ["Clé AES-256", "32 o + label session_id"], 15)
arrow(s, 3.2, 2.2, 0.45, 0.4)
block(s, 3.7, 1.85, 2.55, 1.2, ORANGE, ["Encodage OAEP", "graine aléatoire + MGF1"], 15)
arrow(s, 6.3, 2.2, 0.45, 0.4)
block(s, 6.8, 1.85, 2.55, 1.2, TEAL, ["Exponentiation RSA", "c = m^e mod n"], 15)
arrow(s, 9.4, 2.2, 0.45, 0.4)
block(s, 9.9, 1.85, 2.55, 1.2, GREEN, ["Blob chiffré", "384 o (RSA-3072)"], 15)
text(s, 0.6, 3.15, 12.1, 0.4,
     "Bob déchiffre avec sa clé privée : exponentiation, décodage OAEP, vérification du label, clé AES retrouvée.",
     13, GREY)
card(s, 0.6, 3.7, 3.9, 3.2, "Pourquoi pas RSA brut ?", [
    "RSA brut :: déterministe, une même clé donne toujours le même blob",
    "RSA brut :: malléable, un blob peut être modifié de façon contrôlée",
    "OAEP :: la graine aléatoire rend chaque blob différent",
], ORANGE, 13)
card(s, 4.7, 3.7, 3.9, 3.2, "Le label = session_id", [
    "Il est vérifié au déchiffrement",
    "Un blob copié dans une autre session est refusé",
    "Test :: test_oaep_label_binds_session",
], TEAL, 13)
card(s, 8.8, 3.7, 3.9, 3.2, "Précautions", [
    "Erreurs sans détail :: pas d'oracle sur le padding",
    "Taille max 318 o en RSA-3072 :: notre clé fait 32 o",
    "Coût :: environ 1,6 ms de plus que X25519 à la réception",
], RED, 13)

# ------------------------------------------------------------ 4c. RSA-PSS
s = new_slide(
    "RSA-PSS : signer le paquet",
    "On signe avec la clé privée et on vérifie avec la clé publique : c'est ce qui prouve qui a "
    "envoyé le paquet. PSS hache le message, y ajoute un sel aléatoire de 32 octets, masque le tout "
    "avec MGF1 puis applique l'exponentiation privée. Deux signatures du même paquet sont donc "
    "différentes. Le tag GCM ne remplace pas la signature : la clé AES est partagée, donc le tag "
    "prouve l'intégrité mais pas l'identité de l'émetteur. La signature est l'opération la plus "
    "coûteuse par message (environ 1,7 ms).",
)
text(s, 0.6, 1.45, 12.1, 0.35, "Alice signe avec sa clé privée", 14, NAVY, bold=True)
block(s, 0.6, 1.85, 2.55, 1.2, NAVY, ["Données signées", "domaine ‖ en-tête ‖ …"], 15)
arrow(s, 3.2, 2.2, 0.45, 0.4)
block(s, 3.7, 1.85, 2.55, 1.2, ORANGE, ["Hachage", "SHA-256, 32 octets"], 15)
arrow(s, 6.3, 2.2, 0.45, 0.4)
block(s, 6.8, 1.85, 2.55, 1.2, TEAL, ["Encodage PSS", "sel de 32 o + MGF1"], 15)
arrow(s, 9.4, 2.2, 0.45, 0.4)
block(s, 9.9, 1.85, 2.55, 1.2, GREEN, ["Signature", "s = m^d mod n, 384 o"], 15)
text(s, 0.6, 3.15, 12.1, 0.4,
     "Bob vérifie avec la clé publique d'Alice : s^e mod n, décodage PSS, puis comparaison du hachage.",
     13, GREY)
card(s, 0.6, 3.7, 3.9, 3.2, "Pourquoi PSS ?", [
    "Probabiliste :: le sel change la signature à chaque fois",
    "Sécurité prouvée :: réduction au problème RSA",
    "PKCS#1 v1.5 :: plus ancien, sans la même preuve",
], ORANGE, 13)
card(s, 4.7, 3.7, 3.9, 3.2, "Ce que ça apporte", [
    "Authenticité :: seul le détenteur de la clé privée signe",
    "Intégrité :: un bit modifié invalide la signature",
    "Le tag GCM seul ne prouve pas l'émetteur",
], TEAL, 13)
card(s, 8.8, 3.7, 3.9, 3.2, "Dans ce projet", [
    "Signe domaine ‖ en-tête ‖ key_material ‖ nonce ‖ ciphertext",
    "Vérifiée avant tout déchiffrement",
    "Opération la plus lente :: environ 1,7 ms par message",
], NAVY, 13)

# ------------------------------------------------------------ 5. format du paquet
s = new_slide(
    "Format du paquet : tout est lié à tout",
    "Les métadonnées (qui, à qui, session, compteur, date) sont authentifiées deux fois : par le "
    "tag GCM via l'AAD et par la signature RSA-PSS.",
)
block(s, 0.6, 1.7, 4.4, 1.3, NAVY, ["En-tête", "version, mode, expéditeur, destinataire,", "session_id, compteur, horodatage"], 15)
block(s, 5.05, 1.7, 2.0, 1.3, ORANGE, ["key_material", "1er paquet seul"], 15)
block(s, 7.1, 1.7, 1.3, 1.3, TEAL, ["nonce", "12 o"], 15)
block(s, 8.45, 1.7, 2.3, 1.3, TEAL, ["ciphertext", "+ tag GCM"], 15)
block(s, 10.8, 1.7, 1.9, 1.3, RED, ["signature", "RSA-PSS"], 15)
rect(s, 0.6, 3.25, 6.45, 0.1, GREEN)
text(s, 0.6, 3.38, 6.45, 0.4, "AAD AES-GCM : en-tête + key_material", 13, GREEN, bold=True)
rect(s, 0.6, 3.95, 10.15, 0.1, RED)
text(s, 0.6, 4.08, 10.15, 0.4, "Signature RSA-PSS : en-tête + key_material + nonce + ciphertext", 13, RED, bold=True)
bullets(s, 0.6, 4.8, 12.1, 2.2, [
    "key_material :: clé AES chiffrée par OAEP (mode RSA) ou prekey_id + clé éphémère X25519 (mode ECDHE)",
    "Nonce GCM :: 0\u00b3\u00b2 \u2016 compteur. Sûr car chaque session a sa propre clé AES",
    "Séparation de domaine :: préfixes distincts pour la signature, l'AAD et les prekeys",
], 16, space_after=8)

# ------------------------------------------------------------ 6. envoi / réception
s = new_slide(
    "Envoi et réception",
    "À la réception, l'ordre compte : les contrôles peu coûteux d'abord, et l'état anti-rejeu "
    "n'est modifié qu'après un déchiffrement réussi.",
)
card(s, 0.6, 1.6, 5.0, 4.6, "Envoi (Alice)", [
    "Clé AES-256 aléatoire (ou ECDHE) pour la session",
    "AES-GCM :: chiffre le message, AAD = en-tête",
    "RSA-OAEP :: chiffre la clé, label = session_id",
    "RSA-PSS :: signe le paquet complet",
    "Compteur + 1, rotation si le seuil est atteint",
], NAVY, 15)
rect(s, 5.85, 1.6, 6.85, 4.6, LIGHT)
rect(s, 5.85, 1.6, 0.09, 4.6, TEAL)
text(s, 6.1, 1.7, 6.4, 0.45, "Réception (Bob) : 9 contrôles dans l'ordre", 17, TEAL, bold=True)
steps = [
    "Format du paquet",
    "Destinataire = moi ?",
    "Signature RSA-PSS (clé épinglée de l'expéditeur)",
    "Fraîcheur : horodatage à moins de 5 min",
    "Nonce cohérent avec le compteur",
    "Session connue ou dérivation de la clé",
    "Fenêtre anti-rejeu (check)",
    "Déchiffrement AES-GCM, AAD = en-tête",
    "Validation de l'état (commit)",
]
for i, step in enumerate(steps):
    y = 2.25 + i * 0.43
    block(s, 6.1, y, 0.34, 0.34, TEAL, [str(i + 1)], 12, shape=MSO_SHAPE.OVAL)
    text(s, 6.55, y - 0.03, 6.0, 0.4, step, 14, DARK, anchor=MSO_ANCHOR.MIDDLE)
text(s, 0.6, 6.4, 12.1, 0.5,
     "Un paquet forgé échoue avant le commit : il ne peut pas \u00ab brûler \u00bb un compteur légitime.",
     14, GREY)

# ------------------------------------------------------------ 8. le rejeu (comprendre)
s = new_slide(
    "Le rejeu : comprendre l'attaque",
    "Dans un rejeu, l'attaquant ne casse rien et ne forge rien : il copie un paquet légitime et "
    "le renvoie. Signature et chiffrement sont donc valides. Le seul moyen de le détecter est que "
    "le destinataire se souvienne de ce qu'il a déjà reçu et vérifie la fraîcheur du paquet.",
)
block(s, 0.6, 1.7, 3.5, 1.4, NAVY, ["1. Alice envoie", "« Virement de 100 $ »"], 17,
      shape=MSO_SHAPE.ROUNDED_RECTANGLE)
arrow(s, 4.15, 2.2, 0.5, 0.4, ORANGE)
block(s, 4.7, 1.7, 3.5, 1.4, ORANGE, ["2. Mallory copie", "elle écoute le relais (wire_log)"], 17,
      shape=MSO_SHAPE.ROUNDED_RECTANGLE)
arrow(s, 8.25, 2.2, 0.5, 0.4, RED)
block(s, 8.8, 1.7, 3.5, 1.4, RED, ["3. Mallory rejoue", "inject() : le même paquet, plusieurs fois"], 17,
      shape=MSO_SHAPE.ROUNDED_RECTANGLE)
card(s, 0.6, 3.45, 6.0, 2.5, "Pourquoi c'est dangereux", [
    "Le paquet est authentique :: signature et chiffrement valides",
    "Mallory n'a rien à déchiffrer ni à forger",
    "Sans défense, Bob exécute l'ordre plusieurs fois",
], RED, 14)
card(s, 6.85, 3.45, 5.85, 2.5, "Ce que Bob doit détecter", [
    "Un paquet déjà reçu :: même session, même compteur",
    "Un paquet trop vieux :: horodatage hors de \u00b1 5 minutes",
    "Il doit donc garder un état :: les compteurs déjà vus",
], GREEN, 14)
text(s, 0.6, 6.15, 12.1, 0.5,
     "La signature seule ne suffit pas : elle reste valide sur un paquet rejoué.",
     16, NAVY, bold=True, align=PP_ALIGN.CENTER)

# ------------------------------------------------------------ 9. rejeu : défenses
s = new_slide(
    "Défense contre le rejeu : 4 niveaux",
    "La fenêtre glissante garde le plus grand compteur reçu et un masque des 64 précédents. "
    "Elle tolère le désordre dans la fenêtre, rejette les doublons et les paquets trop anciens, "
    "avec une mémoire constante.",
)
rect(s, 0.6, 1.6, 4.6, 4.9, LIGHT)
rect(s, 0.6, 1.6, 0.09, 4.9, ORANGE)
text(s, 0.85, 1.7, 4.2, 0.45, "Exemple : fenêtre de 64", 17, ORANGE, bold=True)
bullets(s, 0.85, 2.3, 4.2, 4.1, [
    "Reçus :: compteurs 0, 1 et 2",
    "Rejeu du compteur 1 :: déjà vu, rejeté",
    "Compteur 5 :: nouveau, accepté (le plus grand devient 5)",
    "Compteur 4, arrivé en retard :: jamais vu, accepté",
    "Compteur en retard de 64 ou plus :: trop ancien, rejeté",
], 14, space_after=8)
layers = [
    ("1  Signature", "empêche de modifier compteur, horodatage ou session", NAVY),
    ("2  Horodatage", "rejette tout paquet hors de \u00b1 5 minutes", TEAL),
    ("3  Fenêtre glissante", "compteur par session, doublons et paquets trop anciens rejetés, mémoire constante", ORANGE),
    ("4  check / commit", "l'état n'est mis à jour qu'après un déchiffrement réussi", GREEN),
]
for i, (head, body, col) in enumerate(layers):
    y = 1.6 + i * 1.25
    rect(s, 5.5, y, 7.2, 1.1, LIGHT)
    rect(s, 5.5, y, 0.09, 1.1, col)
    text(s, 5.75, y + 0.07, 6.8, 0.4, head, 17, col, bold=True)
    text(s, 5.75, y + 0.5, 6.8, 0.6, body, 14, DARK)

# ------------------------------------------------------------ 8. attaques
s = new_slide(
    "Attaques testées : toutes rejetées",
    "Chaque ligne correspond à un scénario de scripts/demo.py et à un ou plusieurs des 33 tests. "
    "Dans le test de falsification, un bit est inversé à chaque position du paquet : aucune "
    "variante n'est acceptée.",
)
bad = lambda t: (t, RED, True)  # noqa: E731
table(s, 0.6, 1.55, [2.3, 4.1, 2.8, 2.9], [
    ["Attaque", "Ce que fait l'attaquant", "Verdict", "Défense"],
    ["Rejeu", "retransmet un paquet intercepté", bad("ReplayError"), "fenêtre anti-rejeu"],
    ["Falsification", "inverse un bit du paquet", bad("InvalidSignatureError"), "RSA-PSS, puis tag GCM"],
    ["Métadonnées", "modifie le compteur", bad("InvalidSignatureError"), "signature et AAD"],
    ["Usurpation", "signe avec sa clé en se disant Alice", bad("InvalidSignatureError"), "clé d'Alice épinglée"],
    ["Redirection", "le relais livre à un autre client", bad("WrongRecipientError"), "destinataire signé"],
    ["Clé substituée", "le relais remplace la clé de Bob", bad("KeyChangedError"), "épinglage TOFU"],
    ["Prekey forgée", "le relais sert une fausse prekey", bad("InvalidSignatureError"), "prekeys signées"],
], size=13, row_h=0.55)
text(s, 0.6, 6.15, 12.1, 0.8,
     ["Démonstration : uv run python scripts/demo.py   |   Tests : uv run python -m unittest discover -v   (33 tests)"],
     13, GREY)

# ------------------------------------------------------------ 9. rotation
s = new_slide(
    "Extension 1 : rotation des clés de session",
    "La rotation limite le volume de données protégé par une même clé. Elle ne donne pas la "
    "confidentialité persistante en mode RSA, ce que la diapositive suivante illustre.",
)
block(s, 0.6, 1.7, 3.6, 1.5, NAVY, ["Session A", "messages 0, 1, 2", "clé AES n\u00b01"], 18,
      shape=MSO_SHAPE.ROUNDED_RECTANGLE)
arrow(s, 4.35, 2.2, 1.3, 0.5, ORANGE)
text(s, 4.2, 1.7, 1.6, 0.5, "rotation", 13, ORANGE, bold=True, align=PP_ALIGN.CENTER)
block(s, 5.8, 1.7, 3.6, 1.5, TEAL, ["Session B", "messages 3, 4, 5", "clé AES n\u00b02"], 18,
      shape=MSO_SHAPE.ROUNDED_RECTANGLE)
text(s, 9.65, 1.7, 3.1, 1.5,
     ["Déclencheurs", "N messages ou T secondes", "(rotate_after_messages, rotate_after_seconds)"],
     14, GREY, anchor=MSO_ANCHOR.MIDDLE)
bullets(s, 0.6, 3.6, 7.0, 3.2, [
    "Nouvelle session :: nouveau session_id, nouvelle clé AES, compteur à zéro",
    "Le destinataire efface la clé de l'ancienne session",
    "Sa fenêtre anti-rejeu est conservée :: les rejeux restent détectés",
    "Un paquet tardif de l'ancienne session est refusé :: UnknownSessionError",
], 16, space_after=10)
rect(s, 8.0, 3.7, 4.7, 2.7, LIGHT)
rect(s, 8.0, 3.7, 0.09, 2.7, RED)
text(s, 8.25, 3.8, 4.3, 0.45, "Point clé", 17, RED, bold=True)
text(s, 8.25, 4.3, 4.3, 2.0,
     "En mode RSA, la clé privée du destinataire rouvre toutes les sessions passées. "
     "La rotation réduit la quantité de données par clé, sans protéger l'historique.",
     15, DARK)

# ------------------------------------------------------------ 10a. ECDHE : principe
s = new_slide(
    "ECDHE : s'entendre sur un secret sans l'envoyer",
    "Diffie-Hellman sur courbe elliptique. Chacun a une clé privée (a ou b) et publie la clé "
    "publique correspondante (A ou B). En combinant sa clé privée avec la clé publique de l'autre, "
    "les deux obtiennent le même secret, qu'un espion ne peut pas calculer. Le E de ECDHE signifie "
    "éphémère : les paires de clés sont jetables, ce qui donne la confidentialité persistante. "
    "Diffie-Hellman n'authentifie personne : c'est la signature RSA-PSS qui le fait ici. "
    "Dans le projet, la courbe utilisée est X25519 et HKDF transforme le secret en clé AES "
    "(HKDF dérive une clé à partir d'un secret : sel = session_id, contexte = identités, prekey_id "
    "et clés publiques)."
)
block(s, 0.6, 1.55, 3.4, 1.5, NAVY, ["Alice", "clé privée a", "clé publique A"], 18,
      shape=MSO_SHAPE.ROUNDED_RECTANGLE)
block(s, 9.3, 1.55, 3.4, 1.5, NAVY, ["Bob", "clé privée b", "clé publique B"], 18,
      shape=MSO_SHAPE.ROUNDED_RECTANGLE)
arrow(s, 4.2, 1.6, 4.9, 0.4, TEAL)
text(s, 4.2, 2.0, 4.9, 0.3, "Alice envoie A", 12, GREY, align=PP_ALIGN.CENTER)
rect(s, 4.2, 2.4, 4.9, 0.4, ORANGE, MSO_SHAPE.LEFT_ARROW)
text(s, 4.2, 2.8, 4.9, 0.3, "Bob envoie B", 12, GREY, align=PP_ALIGN.CENTER)
block(s, 0.6, 3.3, 12.1, 0.9, GREEN, [
    "Chacun obtient le même secret partagé",
    "Calculé avec sa clé privée et la clé publique de l'autre : un espion qui voit A et B ne peut pas le retrouver",
], 17)
card(s, 0.6, 4.4, 5.95, 2.0, "Pourquoi « éphémère » ?", [
    "Clés créées pour une seule session, puis effacées",
    "Voler les clés durables plus tard ne révèle pas le secret",
], ORANGE, 14)
card(s, 6.75, 4.4, 5.95, 2.0, "Ce que l'échange ne fait pas", [
    "Il n'authentifie personne :: on ajoute les signatures RSA-PSS",
], RED, 14)
text(s, 0.6, 6.5, 12.1, 0.45,
     "Dans le projet : la courbe est X25519, et HKDF transforme le secret en clé AES.",
     15, NAVY, bold=True, align=PP_ALIGN.CENTER)

# ------------------------------------------------------------ 10b. ECDHE : déroulement
s = new_slide(
    "ECDHE dans le projet : déroulement",
    "Mode MODE_ECDHE. Bob génère à l'avance des prekeys X25519 (publish_prekeys), signe chaque "
    "clé publique avec sa clé RSA et les dépose sur le relais, qui ne sert chaque prekey qu'une "
    "fois. Alice vérifie la signature, crée une clé éphémère, calcule le secret et dérive la clé AES "
    "avec HKDF-SHA-256 (sel = session_id, contexte = identités, prekey_id, les deux clés publiques). "
    "Le premier paquet porte prekey_id et la clé éphémère (48 octets au lieu de 384 pour le blob "
    "OAEP) et il est signé comme d'habitude. Bob refait le calcul, déchiffre puis efface la clé "
    "privée de la prekey. Nuance honnête : la prekey de Bob est générée à l'avance, donc la "
    "protection commence une fois la prekey effacée ; si l'appareil de Bob est compromis avant la "
    "lecture du message, la prekey est encore là."
)
ecdhe_steps = [
    "Bob dépose des clés à usage unique :: les « prekeys », signées avec sa clé RSA",
    "Alice en prend une :: elle vérifie la signature et crée sa propre clé éphémère",
    "Alice calcule le secret, puis la clé AES :: elle envoie son paquet signé avec sa clé publique éphémère",
    "Bob refait le même calcul :: il déchiffre, puis efface sa clé privée de prekey",
]
for i, step in enumerate(ecdhe_steps):
    y = 1.6 + i * 1.3
    block(s, 0.6, y + 0.2, 0.6, 0.6, TEAL, [str(i + 1)], 20, shape=MSO_SHAPE.OVAL)
    text(s, 1.4, y, 6.6, 1.0, step, 16, DARK, anchor=MSO_ANCHOR.MIDDLE)
card(s, 8.3, 1.6, 4.4, 2.3, "Les deux outils", [
    "X25519 :: la courbe elliptique de l'échange",
    "HKDF :: transforme le secret en clé AES",
], TEAL, 14)
card(s, 8.3, 4.1, 4.4, 2.8, "Effets", [
    "Une prekey par session, puis clé effacée",
    "Anciens messages illisibles même si la clé RSA de Bob fuit",
    "Plus de prekey :: erreur, pas de repli sur RSA",
], GREEN, 14)

# ------------------------------------------------------------ 10. ECDHE vs RSA
s = new_slide(
    "Extension 2 : RSA-OAEP contre ECDHE",
    "Test test_forward_secrecy_after_rsa_key_compromise et scénarios 8 et 9 de la démo : on vole "
    "la clé RSA de Bob après coup. En mode RSA l'ancien message est relu, en mode ECDHE non.",
)
card(s, 0.6, 1.6, 6.0, 4.4, "RSA-OAEP", [
    "Alice chiffre la clé AES avec la clé RSA publique de Bob",
    "Bob la déchiffre avec sa clé RSA durable",
    "1er paquet :: 930 octets",
    "Vol ultérieur de la clé RSA :: tous les messages passés sont relus",
], ORANGE, 15)
card(s, 6.85, 1.6, 5.85, 4.4, "ECDHE", [
    "Bob publie des clés à usage unique (prekeys), signées",
    "Alice crée une clé éphémère et calcule un secret partagé",
    "Les clés privées utilisées sont effacées après usage",
    "Anciens messages protégés même si la clé RSA fuit",
    "1er paquet :: 594 octets",
], TEAL, 15)
block(s, 0.6, 6.2, 6.0, 0.6, RED, ["Confidentialité persistante : non"], 16)
block(s, 6.85, 6.2, 5.85, 0.6, GREEN, ["Confidentialité persistante : oui"], 16)

# ------------------------------------------------------------ 11. résultats
s = new_slide(
    "Résultats mesurés (RSA-3072)",
    "Un message courant coûte environ 2,3 ms dans les deux modes : le coût est dominé par la "
    "signature RSA-PSS. La différence apparaît à l'établissement d'une session, donc quand la "
    "rotation est fréquente.",
)
cd = CategoryChartData()
cd.categories = ["Jamais", "Tous les 100", "Tous les 10", "À chaque message"]
cd.add_series("RSA-OAEP", (218.7, 220.6, 232.1, 419.7))
cd.add_series("ECDHE", (220.4, 218.4, 224.7, 280.1))
chart = s.shapes.add_chart(
    XL_CHART_TYPE.COLUMN_CLUSTERED, Inches(0.6), Inches(1.9), Inches(6.7), Inches(4.2), cd
).chart
chart.has_legend = True
chart.legend.position = XL_LEGEND_POSITION.BOTTOM
chart.legend.include_in_layout = False
chart.legend.font.size = Pt(12)
plot = chart.plots[0]
plot.gap_width = 60
plot.has_data_labels = True
plot.data_labels.font.size = Pt(11)
plot.data_labels.number_format = "0"
plot.data_labels.number_format_is_linked = False
for series, col in zip(plot.series, (ORANGE, TEAL)):
    series.format.fill.solid()
    series.format.fill.fore_color.rgb = col
chart.value_axis.has_major_gridlines = False
chart.value_axis.maximum_scale = 480
chart.value_axis.tick_labels.font.size = Pt(11)
chart.category_axis.tick_labels.font.size = Pt(11)
text(s, 0.6, 1.5, 6.7, 0.4, "100 messages de 256 o : temps total (ms) selon la rotation", 14, NAVY, bold=True)
table(s, 7.6, 1.6, [2.6, 1.25, 1.25], [
    ["Mesure", "RSA-OAEP", "ECDHE"],
    ["Établissement, expéditeur", "2,3 ms", "2,3 ms"],
    ["Établissement, destinataire", "2,4 ms", "0,7 ms"],
    ["1er paquet", "930 o", "594 o"],
    ["Message courant", "2,3 ms", "2,3 ms"],
    ["Confidentialité persistante", ("non", RED, True), ("oui", GREEN, True)],
], size=12, row_h=0.5)
bullets(s, 7.6, 4.8, 5.1, 2.1, [
    "Rotation tous les 10 messages :: surcoût de 2 à 6 %",
    "Rotation à chaque message :: +90 % (RSA) contre +27 % (ECDHE)",
    "AES-GCM est négligeable, même à 64 Kio",
], 13, space_after=5)

# ------------------------------------------------------------ 12. limites
s = new_slide(
    "Limites assumées",
    "Le projet cible les propriétés cryptographiques, pas une messagerie complète. Ces limites "
    "sont documentées dans le README.",
)
bullets(s, 0.6, 1.6, 12.1, 5.2, [
    "Premier paquet perdu ou en retard :: les suivants sont rejetés (UnknownSessionError)",
    "État anti-rejeu en mémoire :: perdu au redémarrage, l'horodatage limite l'exposition à \u00b1 5 min",
    "Pas de PKI :: confiance au premier usage (TOFU), empreinte à vérifier hors bande avec pin_contact()",
    "Métadonnées visibles du relais :: qui parle à qui, quand, et la taille des paquets",
    "Pas de déni plausible :: la signature identifie l'expéditeur de façon définitive",
    "Effacement des clés en mémoire :: non garanti en Python (ramasse-miettes)",
    "Relais en mémoire :: pas de vrai réseau",
], 18, space_after=12)

# ------------------------------------------------------------ 13. conclusion
s = new_slide(
    "Ce qu'il faut retenir",
    "Conclure sur les trois messages : le rejeu se bloque à plusieurs niveaux, la rotation ne "
    "suffit pas pour la confidentialité persistante, ECDHE la donne à un coût comparable.",
)
card(s, 0.6, 1.6, 5.95, 2.3, "Rejeu", [
    "Signature + horodatage + fenêtre glissante + commit après déchiffrement",
], NAVY, 15)
card(s, 6.75, 1.6, 5.95, 2.3, "Rotation", [
    "Limite le volume par clé, mais ne protège pas l'historique en mode RSA",
], ORANGE, 15)
card(s, 0.6, 4.1, 5.95, 2.3, "ECDHE", [
    "Confidentialité persistante, paquet plus petit, établissement moins coûteux",
], TEAL, 15)
card(s, 6.75, 4.1, 5.95, 2.3, "Validation", [
    "33 tests, 7 attaques, démonstration reproductible, mesures chiffrées",
], GREEN, 15)
text(s, 0.6, 6.55, 12.1, 0.4, "Merci  \u2013  Questions ?", 18, NAVY, bold=True, align=PP_ALIGN.CENTER)

OUT.parent.mkdir(parents=True, exist_ok=True)
prs.save(OUT)
print(f"{OUT} : {len(prs.slides)} diapositives")
