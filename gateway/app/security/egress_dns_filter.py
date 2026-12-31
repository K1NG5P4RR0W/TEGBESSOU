"""Filtre de réponse DNS Egress — autorisation par saut CNAME (DEC-014, S6/R1).

Contexte (diagnostic M4, réserve R1 / scénario S6 du probe B5.2.3.1)
----------------------------------------------------------------------
En mode dynamique, dnsmasq apparie les lignes ``server=/<nom>/<amont>`` du
fragment **au nom de la requête**, jamais au **nom propriétaire des
enregistrements de réponse**. Lorsqu'un nom autorisé (A ∪ B) possède un
CNAME vers une cible hors politique, l'amont récursif réel (9.9.9.9) renvoie
la chaîne complète (CNAME + adresse de la cible) et dnsmasq **relaie les
deux** : l'adresse d'une cible non autorisée fuite vers le worker (S6,
« FUITE CONFIRMÉE » — ``dns_cname_probe_b5231.py``). dnsmasq ne dispose
d'aucune option native filtrant des enregistrements de réponse par nom
propriétaire (``stop-dns-rebind`` / ``bogus-priv`` sont par adresse IP, pas
par nom) ; aucun composant existant (watcher, nginx, nftables, ulogd) ne se
trouve dans le chemin DNS ni ne peut effectuer ce contrôle. Un composant DNS
spécialisé est donc nécessaire (arbitrage propriétaire OPTION 1 — correction
stricte, DEC-014).

Contrat imposé (DEC-014, mission S6-DNS-REMEDIATION)
-----------------------------------------------------
- Chaque cible CNAME rencontrée dans une réponse doit être autorisée par la
  politique active A ∪ B ; une cible non autorisée entraîne un **refus
  fail-closed** (REFUSED) de toute la réponse.
- Une réponse récursive ne doit jamais exposer d'adresse (A/AAAA) associée à
  une cible non autorisée.
- Une chaîne partiellement autorisée n'est jamais considérée comme entièrement
  valide ; une erreur, une réponse incomplète ou une ambiguïté ne provoquent
  jamais une autorisation implicite.
- Les mécanismes de révocation / versionnement de politique existants sont
  préservés : le filtre lit le fragment dnsmasq (source unique A ∪ B, réécrit
  atomiquement par le watcher à chaque activation/révocation) et **ne met
  jamais en cache** une réponse (pas de contournement de révocation côté
  filtre) ; dnsmasq conserve tous ses mécanismes (appariement, rebind, cache
  vidé à la révocation, amont unique fail-closed).

Architecture
------------
Le filtre se place **devant** dnsmasq en mode dynamique : il écoute le port
où nftables redirige le trafic :53 du worker (``:5353`` UDP+TCP), transfère
chaque requête **telle quelle** à dnsmasq (port interne, boucle locale), puis
filtre la réponse avant de la remettre au client. dnsmasq garde tout son rôle
de résolveur (appariement fragment, ``no-resolv``, rebind, cache, amont) ; le
filtre n'ajoute que le contrôle d'autorisation par enregistrement de réponse.
Aucun second mécanisme de verrou, aucun second orchestrateur, aucune
réimplémentation de la résolution : le filtre est un simple proxy de réponse
**sans état** (une connexion amont par requête, pas de cache).

Principe central : **fail-closed**. Toute incertitude (fragment illisible,
réponse mal formée, cible ambiguë, amont injoignable, erreur d'analyse) se
solde par un REFUSED — jamais par une autorisation implicite. Un bug de
analyse se traduit donc par une indisponibilité DNS (sûre), jamais par une
fuite.

Périmètre : mode **dynamique** uniquement (là où existe la politique A ∪ B et
le contrat DEC-014). Le mode statique (``dnsmasq.conf``, résolution totale,
contrôle en aval Host/SNI) n'est pas concerné et reste inchangé.

Ce module ne dépend que de la bibliothèque standard (struct/socket/threading) :
il est exécuté dans le conteneur egress-gateway (alpine, ``python3``) à côté
du watcher, avec ``PYTHONPATH=/opt/egress-watcher``.
"""

from __future__ import annotations

import argparse
import logging
import re
import socket
import struct
import threading
import time
from dataclasses import dataclass
from pathlib import Path

logger = logging.getLogger("egress.dns_filter")

# --- Types d'enregistrements DNS (numériques) ------------------------------
TYPE_A = 1
TYPE_CNAME = 5
TYPE_AAAA = 28
TYPE_OPT = 41  # EDNS0 — section additional ; classe = taille tampon UDP (pas IN)

# Classes DNS
CLASS_IN = 1  # seule classe légitime en réponse ; toute autre => malformé/ambigu

# Rcodes
RCODE_NOERROR = 0
RCODE_REFUSED = 5

# Drapeaux / masques d'en-tête
FLAG_QR = 0x8000
FLAG_TC = 0x0200
FLAG_RD_MASK = 0x0100
RCODE_MASK = 0x000F
OPCODE_SHIFT = 11
OPCODE_MASK = 0x0F

# Limites de nom DNS (RFC 1035) — durcissement Lot C (S6-RV3)
_MAX_LABEL_LEN = 63  # longueur maximale d'un label
_MAX_NAME_LEN = 255  # longueur maximale d'un nom en format fil (octets, racine comprise)
_MAX_POINTER_HOPS = 10  # boucle de compression bornée

# RDLENGTH imposés par type (durcissement Lot C)
_RDLEN_A = 4
_RDLEN_AAAA = 16

_MAX_MESSAGE_BYTES = 65535
_MAX_CNAME_PER_RESPONSE = 64  # garde bornée : au-delà, réponse incohérente => refus

_SERVER_LINE_RE = re.compile(r"^\s*server=/(?P<domain>[^/]+)/(?P<upstream>\S+)\s*$")
_HOST_RECORD_RE = re.compile(r"^\s*host-record\s*=\s*(?P<entry>[^\s#]+)")

# --- Lot A / S6-RV4 : contrat de requête supporté ---------------------------
# Opcode supporté : seul le « standard query » (0). IQUERY (1), STATUS (2),
# NOTIFY (4), UPDATE (5) et toute autre valeur sont VOLONTAIREMENT non
# supportés => requête refusée (jamais transférée à dnsmasq).
OPCODE_STANDARD_QUERY = 0
# QTYPE : 0 est réservé (invalide en requête). Le filtre est AGNOSTIQUE du
# QTYPE — le filtrage des réponses est par nom (DEC-014), indépendant du type
# interrogé. Aucun whitelist de QTYPE n'est imposé (ne pas rejeter arbitrairement
# des requêtes valides : `dig ANY`=255, dnsx a/aaaa/cname/ns/mx/txt/soa,
# subfinder, httpx). Seul QTYPE=0 (réservé) est refusé.
QTYPE_RESERVED = 0
# QCLASS : seule la classe IN (1) est supportée (résolution de ce périmètre).
# CHAOS (3), HESIOD (4), ANY (255) => non supportés => requête refusée.
QCLASS_SUPPORTED = CLASS_IN

# --- Lot B / S6-RV5 : modèle d'erreurs de décodage --------------------------
# Distinction FONDAMENTALE entre troncature légitime et malformation structurelle
# (les deux ne doivent jamais être confondues ni converties en « incomplete »
# autorisant le transfert). Les deux dérivent de ``ValueError`` pour rester
# capturés par les sites existants (fail-closed par défaut), tout en permettant
# une capture spécifique.
class DnsMalformed(ValueError):
    """Erreur STRUCTURELLE de décodage DNS : pointeur invalide / hors limites /
    en boucle, label ou nom trop long, encodage non-ASCII, classe ou RDLENGTH
    incohérents, RDATA CNAME résiduel (le décodage du nom ne consomme pas
    exactement le RDLENGTH annoncé), QR/opcode/QDCOUNT/sections invalides,
    données résiduelles. => **REFUS fail-closed, MÊME si TC est positionné**
    (une réponse malformée n'est jamais une troncature légitime)."""


class DnsTruncated(ValueError):
    """Données du message ÉPUISÉES pendant le décodage (troncature au niveau
    fil). Légitime **seulement si TC=1** (le client reprendra en TCP, où le
    filtre re-analyse la réponse complète) ; sans TC => malformé => refus."""


# --------------------------------------------------------------------------
# Codec DNS (structure du fil) — logique éprouvée du probe B5.2.3.1 (compression,
# pointeurs, troncature), sans dépendance externe.
# --------------------------------------------------------------------------


def encode_name(name: str) -> bytes:
    """Encode un nom DNS en labels de longueur (forme sans compression)."""
    parts = [p for p in name.rstrip(".").split(".") if p]
    out = b"".join(bytes([len(p)]) + p.encode("ascii") for p in parts)
    return out + b"\x00"


def read_name(data: bytes, offset: int, *, allow_pointers: bool = True) -> tuple[str, int]:
    """Lit un nom DNS depuis ``offset`` (durcissement Lot C/RV3 + Lot B/RV5).

    Retourne (nom_en_minuscules_sans_point_final, offset_suivant). Distinge
    explicitement (Lot B / S6-RV5) :
    - ``DnsTruncated`` : données du message ÉPUISÉES (troncature au niveau fil —
      légitime seulement si TC=1) ;
    - ``DnsMalformed`` : erreur STRUCTURELLE (pointeur en section question,
      pointeur hors limites ou en boucle, label > 63, nom > 255, label non-ASCII)
      => refus fail-closed même si TC.
    """
    labels: list[str] = []
    wire_len = 0  # octets cumulés du nom en format fil (contrôle _MAX_NAME_LEN)
    next_offset = offset
    jumped = False
    pointer_hops = 0
    while True:
        if offset >= len(data):
            raise DnsTruncated("nom DNS tronqué (données épuisées)")
        length = data[offset]
        if length == 0:
            offset += 1
            wire_len += 1
            if wire_len > _MAX_NAME_LEN:
                raise DnsMalformed("nom DNS trop long")
            if not jumped:
                next_offset = offset
            break
        if length & 0xC0 == 0xC0:
            if not allow_pointers:
                raise DnsMalformed("pointeur de compression en section question")
            if offset + 1 >= len(data):
                raise DnsTruncated("pointeur DNS tronqué (données épuisées)")
            pointer = ((length & 0x3F) << 8) | data[offset + 1]
            if not jumped:
                next_offset = offset + 2
            jumped = True
            pointer_hops += 1
            if pointer_hops > _MAX_POINTER_HOPS:
                raise DnsMalformed("boucle de compression DNS")
            if pointer >= len(data):
                # Pointeur au-delà du message : structurellement invalide (pas
                # une troncature — les pointeurs visent des positions antérieures)
                # => malformé => refus (fail-closed, ambiguïté jamais autorisée).
                raise DnsMalformed("pointeur de compression hors limites")
            offset = pointer
            continue
        if length > _MAX_LABEL_LEN:
            raise DnsMalformed("label DNS trop long")
        if offset + 1 + length > len(data):
            raise DnsTruncated("label DNS tronqué (données épuisées)")
        raw_label = data[offset + 1 : offset + 1 + length]
        # Encodage ASCII STRICT (pas de errors="replace") : un label non-ASCII
        # est malformé/ambigu => DnsMalformed => refus fail-closed. Les noms
        # légitimes de ce périmètre sont ASCII (noms de domaine / punycode).
        try:
            labels.append(raw_label.decode("ascii").lower())
        except UnicodeDecodeError as exc:
            raise DnsMalformed("label DNS non-ASCII") from exc
        wire_len += 1 + length
        if wire_len > _MAX_NAME_LEN:
            raise DnsMalformed("nom DNS trop long")
        offset += 1 + length
        if not jumped:
            next_offset = offset
    return ".".join(labels), next_offset


@dataclass(frozen=True, slots=True)
class DnsRecord:
    """Un enregistrement de réponse : nom propriétaire, type, offset rdata.

    ``rdata_offset`` est l'offset du rdata **dans le message complet** : la
    cible d'un CNAME y est relue avec gestion de la compression (un pointeur
    dans le rdata d'un CNAME est résolu dans le message, pas isolément).
    ``rdlength`` est la longueur annoncée (contrôle Lot B/RV5 : « le décodage
    du CNAME consomme exactement le RDLENGTH annoncé »). ``complete=False`` si
    le rdata a été coupé par une troncature (données épuisées) — l'enregistrement
    est alors partiel (nom propriétaire lisible, rdata incomplet).

    **Contrôle S6-DNS-CNAME-TRUNCATION-HARDENING** : ``complete=False`` signifie
    uniquement « le RDLENGTH **annoncé** n'est pas intégralement présent » ; cela
    **n'implique pas** que la cible d'un CNAME soit indécodable — elle peut être
    entièrement présente dans les octets reçus. Le consommateur (``filter_response``)
    doit donc **toujours tenter** le décodage de la cible et le contrôle d'autorisation
    A ∪ B, quel que soit ``complete`` (invariant DEC-014 : aucune cible identifiable
    transférée sans vérification).
    """

    name: str
    rtype: int
    rdata_offset: int
    rdlength: int = 0
    complete: bool = True


@dataclass(frozen=True, slots=True)
class ParsedResponse:
    """Réponse DNS analysée pour le contrôle d'autorisation."""

    qid: int
    rcode: int
    tc: bool  # bit TC brut (troncature signalée par le serveur)
    truncated: bool  # True si le décodage a épuisé les données (légitime si TC seulement)
    records: tuple[DnsRecord, ...]
    question_name: str = ""


@dataclass(frozen=True, slots=True)
class QueryInfo:
    """Requête DNS analysée strictement (Lot B / S6-RV2 — corrélation)."""

    qid: int
    opcode: int
    qname: str
    qtype: int
    qclass: int


def parse_query(data: bytes) -> QueryInfo:
    """Analyse STRICTE d'une requête DNS (Lot A / S6-RV4).

    Contrat de requête supporté : QR=0 (requête, jamais réponse), opcode
    « standard query » (0 — seuls opcode supporté ; IQUERY/STATUS/NOTIFY/UPDATE
    et autres sont volontairement non supportés), QDCOUNT=1, ANCOUNT=NSCOUNT=0,
    ARCOUNT ≤ 1 (au plus un OPT EDNS0), QNAME non compressé et valide, QTYPE ≠ 0
    (0 réservé ; le filtre est agnostique du QTYPE — filtrage par nom, DEC-014),
    QCLASS=IN, aucune donnée résiduelle. Toute violation lève
    ``DnsMalformed``/``DnsTruncated`` (⊂ ``ValueError``) => la requête n'est
    JAMAIS transférée à dnsmasq (fail-closed).
    """
    if len(data) < 12:
        raise DnsMalformed("requête DNS courte")
    qid, flags, qdcount, ancount, nscount, arcount = struct.unpack("!HHHHHH", data[:12])
    # RV4 : QR doit indiquer une REQUÊTE (QR=0), jamais une réponse.
    if flags & FLAG_QR:
        raise DnsMalformed("QR=1 dans une requête (réponse, pas une requête)")
    # RV4 : opcode dans le périmètre explicitement supporté (standard query).
    opcode = (flags >> OPCODE_SHIFT) & OPCODE_MASK
    if opcode != OPCODE_STANDARD_QUERY:
        raise DnsMalformed(f"opcode de requête non supporté : {opcode}")
    # RV4 : contrat des sections d'une requête (1 question, pas d'answer/authority).
    if qdcount != 1:
        raise DnsMalformed(f"QDCOUNT requête invalide : {qdcount}")
    if ancount != 0 or nscount != 0:
        raise DnsMalformed(f"requête avec sections answer/authority : an={ancount} ns={nscount}")
    if arcount > 1:
        raise DnsMalformed(f"ARCOUNT requête invalide (EDNS > 1 OPT) : {arcount}")
    # Question (non compressée — Lot C / RV4).
    qname, offset = read_name(data, 12, allow_pointers=False)
    if offset + 4 > len(data):
        raise DnsMalformed("question de requête tronquée")
    qtype, qclass = struct.unpack("!HH", data[offset : offset + 4])
    offset += 4
    # RV4 : QTYPE valide (0 = réservé, refusé), QCLASS supporté (IN).
    if qtype == QTYPE_RESERVED:
        raise DnsMalformed("QTYPE requête réservé/invalide (0)")
    if qclass != QCLASS_SUPPORTED:
        raise DnsMalformed(f"QCLASS requête non supporté : {qclass}")
    # RV4 : section additional contrôlée selon le contrat EDNS0 supporté
    # (au plus un OPT, type 41, consommé exactement — pas de résiduel).
    if arcount == 1:
        opt_records, offset, opt_truncated = _parse_records(data, offset, 1)
        if opt_truncated:
            raise DnsMalformed("OPT EDNS de requête tronqué")
        if len(opt_records) != 1 or opt_records[0].rtype != TYPE_OPT:
            raise DnsMalformed("section additional de requête : OPT (type 41) attendu")
    # RV4 : aucune donnée résiduelle après la requête.
    if offset != len(data):
        raise DnsMalformed("données résiduelles après la requête DNS")
    return QueryInfo(qid=qid, opcode=opcode, qname=qname, qtype=qtype, qclass=qclass)


def _parse_records(
    data: bytes, offset: int, count: int
) -> tuple[list[DnsRecord], int, bool]:
    """Parse jusqu'à ``count`` enregistrements. Retourne (records, offset, truncated).

    Lot B / S6-RV5 : distingue explicitement troncature légitime et
    malformation structurelle —
    - ``DnsMalformed`` (classe invalide, RDLENGTH incohérent, nom/pointeur/
      encodage invalide **hors boundary de données**) est **levé** => refus
      (fail-closed), même si TC est positionné ;
    - épuisement des données (``DnsTruncated`` du nom, en-tête ou rdata coupé)
      => ``truncated=True`` (légitime seulement si TC=1 ; l'enregistrement
      partiel est conservé avec ``complete=False``, nom propriétaire lisible).

    Contrôle S6-DNS-CNAME-TRUNCATION-HARDENING : ``complete=False`` qualifie
    l'exhaustivité du rdata **annoncé**, pas la décodabilité de la cible d'un
    CNAME (une cible peut être entièrement présente dans les octets reçus alors
    que le RDLENGTH annoncé dépasse les données). Le décodage de la cible et le
    contrôle d'autorisation restent la responsabilité du consommateur
    (``filter_response``), qui ne doit jamais sauter un CNAME partiel.
    """
    records: list[DnsRecord] = []
    truncated = False
    for _ in range(count):
        try:
            name, offset = read_name(data, offset)
        except DnsTruncated:
            truncated = True
            break
        # DnsMalformed (nom/pointeur/label/encodage invalide) propage => refus.
        if offset + 10 > len(data):
            truncated = True  # en-tête d'enregistrement coupé (données épuisées)
            break
        rtype, rclass, _ttl, rdlength = struct.unpack("!HHIH", data[offset : offset + 10])
        # Lot C (S6-RV3) : classe DNS — seule IN (1) est légitime en réponse,
        # sauf OPT (EDNS0) dont le champ classe porte la taille du tampon UDP.
        if rtype != TYPE_OPT and rclass != CLASS_IN:
            raise DnsMalformed(f"classe DNS invalide pour le type {rtype} : {rclass}")
        # Lot C (S6-RV3) : RDLENGTH imposés par type — longueur incohérente =>
        # malformé (DnsMalformed => refus, même si TC).
        if rtype == TYPE_A and rdlength != _RDLEN_A:
            raise DnsMalformed(f"RDLENGTH A invalide : {rdlength}")
        if rtype == TYPE_AAAA and rdlength != _RDLEN_AAAA:
            raise DnsMalformed(f"RDLENGTH AAAA invalide : {rdlength}")
        if rtype == TYPE_CNAME and rdlength < 1:
            raise DnsMalformed("RDLENGTH CNAME invalide (rdata vide)")
        rdata_offset = offset + 10
        offset = rdata_offset
        if offset + rdlength > len(data):
            # rdata coupé (données épuisées) : on conserve l'enregistrement
            # (nom propriétaire lisible) en le marquant PARTIEL (complete=False)
            # et la réponse tronquée.
            records.append(
                DnsRecord(
                    name=name, rtype=rtype, rdata_offset=rdata_offset,
                    rdlength=rdlength, complete=False,
                )
            )
            truncated = True
            break
        records.append(
            DnsRecord(
                name=name, rtype=rtype, rdata_offset=rdata_offset,
                rdlength=rdlength, complete=True,
            )
        )
        offset += rdlength
    return records, offset, truncated


def parse_response(data: bytes) -> ParsedResponse:
    """Analyse une réponse DNS (header + question + sections).

    Lot B / S6-RV5 : distingue explicitement trois états —
    - **structurellement valide et complète** : ``truncated=False`` ;
    - **structurellement valide mais tronquée** : ``truncated=True`` (légitime
      seulement si TC=1 — reprise TCP) ;
    - **malformée** : lève ``DnsMalformed`` (erreur de décodage structurelle,
      données résiduelles, question tronquée/compressée) => refus, **même si TC
      est positionné** (une malformation n'est jamais une troncature légitime).
    """
    if len(data) < 12:
        raise DnsMalformed("réponse DNS courte")
    qid, flags, qdcount, ancount, nscount, arcount = struct.unpack("!HHHHHH", data[:12])
    offset = 12
    question_name = ""
    for _ in range(qdcount):
        # Lot C/RV4 : la question ne doit JAMAIS être compressée (RFC 1035) ;
        # une question tronquée ou malformée => malformé (non vérifiable).
        try:
            question_name, offset = read_name(data, offset, allow_pointers=False)
        except DnsTruncated as exc:
            raise DnsMalformed("question de réponse tronquée") from exc
        if offset + 4 > len(data):
            raise DnsMalformed("question de réponse tronquée (qtype/qclass)")
        offset += 4  # QTYPE + QCLASS
    records: list[DnsRecord] = []
    truncated = False
    for count in (ancount, nscount, arcount):
        parsed, offset, sec_truncated = _parse_records(data, offset, count)
        records.extend(parsed)
        truncated = truncated or sec_truncated
    # Lot B/RV5 : données résiduelles — vérifiées uniquement si l'analyse est
    # complète (une troncature = données épuisées, pas de résiduel). Des données
    # résiduelles après la dernière section => malformé => refus.
    if not truncated and offset != len(data):
        raise DnsMalformed("données résiduelles inattendues après les sections DNS")
    return ParsedResponse(
        qid=qid,
        rcode=flags & RCODE_MASK,
        tc=bool(flags & FLAG_TC),
        truncated=truncated,
        records=tuple(records),
        question_name=question_name,
    )


def build_refused(query: bytes) -> bytes:
    """Construit une réponse REFUSED fidèle à la requête (même qid/question).

    Utilisé pour tout refus fail-closed : rcode=REFUSED, QR=1, aucune section
    d'enregistrements. Si la requête est illisible, retourne un REFUSED minimal
    (qid=0, racine) — toujours un refus sûr.
    """
    try:
        qid, flags16, qdcount = struct.unpack("!HHH", query[:6])
        rd = flags16 & FLAG_RD_MASK
        out_flags = FLAG_QR | rd | RCODE_REFUSED
        header = struct.pack("!HHHHHH", qid, out_flags, qdcount, 0, 0, 0)
        _qname, offset = read_name(query, 12)
        question = query[12 : offset + 4]
        return header + question
    except Exception:  # noqa: BLE001 — repli sûr : REFUSED minimal
        minimal = struct.pack("!HHHHHH", 0, FLAG_QR | RCODE_REFUSED, 0, 0, 0, 0)
        return minimal + b"\x00\x00\x00\x00\x00\x01"


# --------------------------------------------------------------------------
# Autorisation A ∪ B — source unique : le fragment dnsmasq + host-record.
# --------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class _AuthorizedSet:
    """Instantané immuable des noms autorisés (muté par swap atomique)."""

    names: frozenset[str]
    fragment_mtime_ns: int = -1
    conf_mtime_ns: int = -1


class FragmentAuthorizer:
    """Construit l'ensemble A ∪ B depuis les artefacts dnsmasq contrôlés.

    Source unique (aucune divergence possible avec dnsmasq) :
    - le **fragment** ``/etc/dnsmasq.d/egress.conf`` (lignes ``server=/<nom>/``)
      — réécrit atomiquement par le watcher à chaque activation/révocation ;
    - les **host-record** de la conf dnsmasq servie (exceptions internes
      explicites, ex. ``redis``) — présents même en politique deny.

    Sémantique d'appariement identique à dnsmasq : un nom ``x`` est autorisé
    s'il existe un nom autorisé ``d`` avec ``x == d`` ou ``x`` sous-domaine de
    ``d`` (``server=/d/`` couvre ``d`` et ``*.d``).

    **Fail-closed** : fragment/conf illisible ou absent => ensemble vide =>
    toute cible non autorisée => REFUSED. Rechargement par sondage de mtimes
    (le watcher réécrit le fragment ; pas d'inotify, cohérent avec le watcher).
    L'ensemble est muté par **swap atomique de référence** (les lecteurs
    prennent une photo cohérente, sans verrou).
    """

    def __init__(
        self, fragment_path: Path, conf_path: Path | None, *, reload_interval: float = 1.0
    ) -> None:
        self._fragment_path = fragment_path
        self._conf_path = conf_path
        self._reload_interval = reload_interval
        self._snapshot = _AuthorizedSet(names=frozenset())
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self.reload()  # premier chargement (fail-closed si absent)

    @property
    def authorized_names(self) -> frozenset[str]:
        return self._snapshot.names

    def _read_names(self) -> tuple[frozenset[str], int, int]:
        names: set[str] = set()
        frag_mtime = -1
        try:
            if self._fragment_path.is_file():
                frag_mtime = self._fragment_path.stat().st_mtime_ns
                for line in self._fragment_path.read_text(encoding="utf-8").splitlines():
                    line = line.strip()
                    if not line or line.startswith("#") or line.startswith(";"):
                        continue
                    m = _SERVER_LINE_RE.match(line)
                    if m:
                        domain = m.group("domain").strip().lower().rstrip(".")
                        # dnsmasq : `server=/d/` autorise d et ses sous-domaines.
                        # Le générateur mappe `*.d` -> `server=/d/` ; on retient
                        # le nom nu (sans le wildcard) comme autorisation.
                        if domain.startswith("*."):
                            domain = domain[2:]
                        if domain:
                            names.add(domain)
        except OSError:
            # Fragment illisible : aucune autorisation de fragment => fail-closed
            # côté CNAME (les host-record ci-dessous sont lus indépendamment).
            frag_mtime = -1
        conf_mtime = -1
        if self._conf_path is not None:
            try:
                if self._conf_path.is_file():
                    conf_mtime = self._conf_path.stat().st_mtime_ns
                    for line in self._conf_path.read_text(encoding="utf-8").splitlines():
                        line = line.strip()
                        if not line or line.startswith("#"):
                            continue
                        m = _HOST_RECORD_RE.match(line)
                        if m:
                            host = m.group("entry").split(",")[0].strip().lower().rstrip(".")
                            if host:
                                names.add(host)
            except OSError:
                conf_mtime = -1
        return frozenset(names), frag_mtime, conf_mtime

    def reload(self) -> None:
        """Recharge l'ensemble autorisé (swap atomique). Fail-closed si erreur."""
        try:
            names, frag_mtime, conf_mtime = self._read_names()
        except Exception:  # noqa: BLE001 — toute erreur => ensemble vide (fail-closed)
            names, frag_mtime, conf_mtime = frozenset(), -1, -1
        self._snapshot = _AuthorizedSet(
            names=names, fragment_mtime_ns=frag_mtime, conf_mtime_ns=conf_mtime
        )

    def is_authorized(self, name: str) -> bool:
        """True si ``name`` (ou un de ses parents) est dans A ∪ B / host-record."""
        snapshot = self._snapshot  # photo atomique cohérente
        candidate = name.strip().lower().rstrip(".")
        if not candidate:
            return False
        names = snapshot.names
        if candidate in names:
            return True
        # Sous-domaines : `x.d` autorisé si `d` autorisé (appariement dnsmasq).
        parts = candidate.split(".")
        for i in range(1, len(parts)):
            if ".".join(parts[i:]) in names:
                return True
        return False

    def _reload_loop(self) -> None:
        last_frag = self._snapshot.fragment_mtime_ns
        last_conf = self._snapshot.conf_mtime_ns
        while not self._stop.wait(self._reload_interval):
            try:
                frag_mtime = (
                    self._fragment_path.stat().st_mtime_ns if self._fragment_path.is_file() else -1
                )
                conf_mtime = (
                    self._conf_path.stat().st_mtime_ns
                    if self._conf_path is not None and self._conf_path.is_file()
                    else -1
                )
            except OSError:
                continue
            if frag_mtime != last_frag or conf_mtime != last_conf:
                self.reload()
                last_frag = self._snapshot.fragment_mtime_ns
                last_conf = self._snapshot.conf_mtime_ns

    def start(self) -> None:
        """Démarre la boucle de rechargement (sondage de mtimes)."""
        if self._thread is not None:
            return
        self._stop.clear()
        self._thread = threading.Thread(
            target=self._reload_loop, name="dns-filter-reload", daemon=True
        )
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        if self._thread is not None:
            self._thread.join(timeout=3)
            self._thread = None


# --------------------------------------------------------------------------
# Cœur de filtrage (pur, testable sans réseau).
# --------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class FilterDecision:
    """Décision de filtrage : transférer ou refuser, avec la raison."""

    forward: bool
    reason: str


def filter_response(response: bytes, authorizer: FragmentAuthorizer) -> FilterDecision:
    """Décide si une réponse DNS peut être remise au client (pur, fail-closed).

    Invariant DEC-014 (Lot A / S6-RV1) : **toute cible CNAME rencontrée doit
    être autorisée par A ∪ B, QUEL QUE SOIT le RCODE et dans quelle que section
    elle se trouve** (answer/authority/additional). Une réponse négative
    (NXDOMAIN/SERVFAIL/REFUSED) n'est JAMAIS une voie de contournement.

    Lot B / S6-RV5 — distinction EXPLICITE troncature / malformation :
    - réponse **structurellement malformée** (``DnsMalformed`` : pointeur/label/
      encodage invalide, classe/RDLENGTH incohérents, RDATA CNAME résiduel,
      données résiduelles, question tronquée/compressée) => **REFUSED, MÊME si
      TC est positionné** (une malformation n'est jamais une troncature légitime) ;
    - réponse **structurellement valide mais tronquée** (``truncated``) :
      légitime **seulement si TC=1** (le client reprend en TCP, où la réponse
      complète est re-analysée) ; troncature **sans** TC => malformée => REFUSED ;
    - CNAME tronqué (RDLENGTH annoncé > octets disponibles) — contrôle
      S6-DNS-CNAME-TRUNCATION-HARDENING : ``complete=False`` ne dispense PAS du
      contrôle DEC-014. La cible est décodée dans les octets reçus :
      * cible entièrement décodable et **non autorisée** => REFUSED
        (``cname_target_not_authorized``) — invariant : aucune cible identifiable
        transférée sans vérification A ∪ B, même avec TC=1 ;
      * cible entièrement décodable et **autorisée** => REFUSED
        (``cname_rdlength_exceeds_available``) — option conservatrice : le
        RDLENGTH annoncé ne peut jamais correspondre au rdata décodé (incohérence
        structurelle ; observation dnsmasq 2.90/2.91 : une troncature légitime
        préserve les enregistrements entiers ou les abandonne — elle ne produit
        pas un CNAME à RDLENGTH > octets disponibles) ;
      * cible **elle-même coupée** (non entièrement décodable) => REFUSED
        (``cname_target_truncated_unverifiable``) — pas vérifiable => refus ;
      * cible malformée (pointeur hors limites, etc.) => REFUSED
        (``cname_target_malformed``), même si TC.

    Règles (DEC-014), appliquées dans cet ordre :
    1. malformée => REFUSED ;
    2. tronquée sans TC => REFUSED ;
    3. cibles CNAME (toutes sections, tous RCODE, complets **ou partiels**) :
       non autorisée, malformée, rdata résiduel (décodage ≠ RDLENGTH), cible
       tronquée non vérifiable, RDLENGTH > octets disponibles, ou >
       ``_MAX_CNAME_PER_RESPONSE`` => REFUSED ;
    4. rcode != NOERROR : présence d'A/AAAA => REFUSED (incohérence) ; sinon
       réponse négative sûre (pas d'adresse) => transférée ;
    5. rcode == NOERROR : propriétaire A/AAAA hors A ∪ B => REFUSED
       (défense en profondeur) ;
    6. sinon => transfert (TC préservé si tronquée légitime).
    """
    try:
        parsed = parse_response(response)
    except DnsMalformed as exc:
        # Lot B/RV5 : malformation structurelle => refus, MÊME si TC est positionné.
        return FilterDecision(False, f"response_malformed:{exc}")
    except (ValueError, struct.error, IndexError) as exc:
        return FilterDecision(False, f"response_parse_error:{exc}")

    records = parsed.records
    tc = parsed.tc
    truncated = parsed.truncated

    # Lot B/RV5 : une troncature légitime suppose TC. Troncature sans TC =>
    # malformée => refus (quel que soit le RCODE).
    if truncated and not tc:
        return FilterDecision(False, "truncated_without_tc")

    # Invariant DEC-014 (Lot A/RV1) : TOUTE cible CNAME rencontrée (toutes
    # sections, tous RCODE) doit être autorisée par A ∪ B.
    cname_count = 0
    for record in records:
        if record.rtype != TYPE_CNAME:
            continue
        cname_count += 1
        if cname_count > _MAX_CNAME_PER_RESPONSE:
            return FilterDecision(False, "cname_chain_too_deep")
        if not record.complete:
            # S6-DNS-CNAME-TRUNCATION-HARDENING : CNAME dont le RDLENGTH annoncé
            # dépasse les octets disponibles. « complete=False » ne signifie PAS
            # « cible indécodable » : la cible peut être entièrement présente dans
            # les octets reçus. Invariant DEC-014 : toute cible identifiable est
            # soumise au contrôle A ∪ B — le contrôle n'est JAMAIS sauté du seul
            # fait que le RDLENGTH annoncé dépasse les données (avec TC=1, une
            # cible interdite entièrement décodable serait sinon transférée sans
            # vérification — défaut corrigé).
            # Le décodage est borné par la fin du message : un enregistrement
            # complet=False est toujours le dernier analysé (les données sont
            # épuisées dans son rdata), donc read_name ne peut pas déborder sur
            # un enregistrement suivant (il n'en existe pas).
            try:
                target, _end = read_name(response, record.rdata_offset)
            except DnsMalformed as exc:
                return FilterDecision(False, f"cname_target_malformed:{exc}")
            except DnsTruncated:
                # Cible elle-même coupée par la troncature : pas entièrement
                # décodable => pas vérifiable => refus (fail-closed).
                return FilterDecision(False, "cname_target_truncated_unverifiable")
            except (ValueError, struct.error, IndexError):
                return FilterDecision(False, "cname_target_unreadable")
            if not target:
                return FilterDecision(False, "cname_target_empty")
            if not authorizer.is_authorized(target):
                return FilterDecision(False, f"cname_target_not_authorized:{target}")
            # Cible autorisée mais RDLENGTH annoncé > octets disponibles :
            # incohérence structurelle (le RDLENGTH ne peut jamais correspondre
            # au rdata décodé ; observation dnsmasq 2.90/2.91 : la troncature
            # légitime ne produit pas cette forme). Option conservatrice : refus
            # — ne jamais interpréter une erreur structurelle comme une
            # troncature légitime.
            return FilterDecision(False, "cname_rdlength_exceeds_available")
        # CNAME complet : décoder la cible, vérifier que le décodage consomme
        # EXACTEMENT le RDLENGTH annoncé (Lot B/RV5 : octets résiduels refusés),
        # puis vérifier l'autorisation.
        try:
            target, end_offset = read_name(response, record.rdata_offset)
        except DnsMalformed as exc:
            return FilterDecision(False, f"cname_target_malformed:{exc}")
        except (ValueError, struct.error, IndexError):
            return FilterDecision(False, "cname_target_unreadable")
        if end_offset - record.rdata_offset != record.rdlength:
            # Le nom décodé ne consomme pas exactement le RDLENGTH annoncé
            # (octets résiduels ou débordants) => malformé => refus.
            return FilterDecision(False, "cname_rdata_residual")
        if not target:
            return FilterDecision(False, "cname_target_empty")
        if not authorizer.is_authorized(target):
            return FilterDecision(False, f"cname_target_not_authorized:{target}")

    # Réponse non-NOERROR : cibles CNAME déjà contrôlées ci-dessus ; aucune
    # adresse (A/AAAA) ne doit être présente (incohérence => refus). Sinon la
    # réponse négative est sûre (pas d'adresse) et transférée.
    if parsed.rcode != RCODE_NOERROR:
        if any(r.rtype in (TYPE_A, TYPE_AAAA) for r in records):
            return FilterDecision(False, f"non_noerror_with_addresses_rcode={parsed.rcode}")
        return FilterDecision(True, f"non_noerror_rcode={parsed.rcode}")

    # NOERROR : défense en profondeur sur les propriétaires A/AAAA — aucune
    # adresse dont le nom propriétaire est hors A ∪ B. (A/AAAA tronqués : nom
    # propriétaire lisible et contrôlé, rdata partiel non utilisable.)
    for record in records:
        if record.rtype in (TYPE_A, TYPE_AAAA):
            if not authorizer.is_authorized(record.name):
                return FilterDecision(False, f"address_owner_not_authorized:{record.name}")

    # Troncature légitime avec TC : enregistrements visibles tous autorisés =>
    # transfert avec TC préservé (le client repassera en TCP, où le filtre
    # re-analyse la réponse complète — pas de fuite via TCP).
    return FilterDecision(True, "ok_tc_preserved" if tc else "ok")


def check_query_response_match(query: bytes, response: bytes) -> str | None:
    """Corrélation requête/réponse stricte (Lot B / S6-RV2).

    Retourne ``None`` si la réponse est strictement cohérente avec la requête,
    sinon un motif de refus (=> REFUSED fail-closed). Vérifie : identifiant DNS
    (qid), bit QR, opcode, nombre de questions, et **correspondance exacte** de
    la question (nom, type, classe). Toute incohérence est un refus — jamais
    d'autorisation implicite. La question de la réponse ne doit pas être
    compressée (RFC 1035).
    """
    try:
        q = parse_query(query)
    except (ValueError, struct.error, IndexError) as exc:
        return f"query_parse_error:{exc}"
    try:
        if len(response) < 12:
            return "response_too_short"
        r_qid, r_flags, r_qdcount = struct.unpack("!HHH", response[:6])
        if r_qid != q.qid:
            return "qid_mismatch"
        if not r_flags & FLAG_QR:
            return "response_missing_qr"
        r_opcode = (r_flags >> OPCODE_SHIFT) & OPCODE_MASK
        if r_opcode != q.opcode:
            return "opcode_mismatch"
        if r_qdcount != 1:
            return f"response_qdcount_invalid:{r_qdcount}"
        r_qname, r_offset = read_name(response, 12, allow_pointers=False)
        if r_offset + 4 > len(response):
            return "response_question_truncated"
        r_qtype, r_qclass = struct.unpack("!HH", response[r_offset : r_offset + 4])
        if (r_qname, r_qtype, r_qclass) != (q.qname, q.qtype, q.qclass):
            return "question_mismatch"
        return None
    except (ValueError, struct.error, IndexError) as exc:
        return f"response_correlation_parse_error:{exc}"


# --------------------------------------------------------------------------
# Proxy réseau (UDP + TCP) — transfert vers dnsmasq, filtrage de la réponse.
# --------------------------------------------------------------------------


class DnsFilterProxy:
    """Proxy de réponse DNS sans état : écoute UDP+TCP, transfère à dnsmasq,
    filtre la réponse (fail-closed), la remet au client.

    Une connexion amont par requête (pas de cache, pas de réutilisation) :
    chaque requête est indépendante, ce qui évite tout couplage qid/client et
    garantit qu'aucune réponse en cache ne survit à un changement de politique
    (révocation). Le port d'écoute est celui où nftables redirige le :53 du
    worker. Traitement UDP synchrone par datagramme (correct, borné par le
    timeout amont) ; TCP par thread de connexion. La charge DNS du worker est
    faible (``max_jobs=4``) : la sérialisation UDP est acceptable pour un
    composant de sécurité (correctness > débit).
    """

    def __init__(
        self,
        *,
        listen_host: str,
        listen_port: int,
        dnsmasq_host: str,
        dnsmasq_port: int,
        authorizer: FragmentAuthorizer,
        upstream_timeout: float = 2.0,
    ) -> None:
        self._listen_host = listen_host
        self._listen_port = listen_port
        self._dnsmasq_host = dnsmasq_host
        self._dnsmasq_port = dnsmasq_port
        self._authorizer = authorizer
        self._upstream_timeout = upstream_timeout
        self._stop = threading.Event()
        self._udp_socket: socket.socket | None = None
        self._tcp_socket: socket.socket | None = None
        self._threads: list[threading.Thread] = []
        self.stats: dict[str, int] = {
            "forwarded": 0,
            "refused": 0,
            "upstream_error": 0,
            "invalid_query": 0,
            "correlation_refused": 0,
        }
        self._stats_lock = threading.Lock()

    def _bump(self, key: str) -> None:
        with self._stats_lock:
            self.stats[key] = self.stats.get(key, 0) + 1

    def _forward_udp(self, query: bytes) -> bytes | None:
        """Transfère une requête UDP à dnsmasq ; réponse brute ou None.

        Lot B (S6-RV2) : socket UDP **connectée** — le noyau ne délivre que les
        datagrammes provenant du résolveur configuré (dnsmasq), ce qui exclut
        une réponse d'une source inattendue sur ce saut (corrélation au niveau
        adresse IP/port, en plus de la corrélation DNS qid/question).
        """
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            sock.settimeout(self._upstream_timeout)
            sock.connect((self._dnsmasq_host, self._dnsmasq_port))
            sock.send(query)
            data = sock.recv(_MAX_MESSAGE_BYTES)
            return data
        except (OSError, TimeoutError):
            return None
        finally:
            sock.close()

    def _forward_tcp(self, query: bytes) -> bytes | None:
        """Transfère une requête (préfixe longueur géré) à dnsmasq en TCP."""
        try:
            with socket.create_connection(
                (self._dnsmasq_host, self._dnsmasq_port), timeout=self._upstream_timeout
            ) as sock:
                sock.settimeout(self._upstream_timeout)
                sock.sendall(struct.pack("!H", len(query)) + query)
                length_bytes = self._recv_exact(sock, 2)
                if length_bytes is None:
                    return None
                (length,) = struct.unpack("!H", length_bytes)
                if length == 0 or length > _MAX_MESSAGE_BYTES:
                    return None
                return self._recv_exact(sock, length)
        except (OSError, TimeoutError, struct.error):
            return None

    @staticmethod
    def _recv_exact(sock: socket.socket, count: int) -> bytes | None:
        chunks: list[bytes] = []
        remaining = count
        while remaining > 0:
            try:
                chunk = sock.recv(remaining)
            except (OSError, TimeoutError):
                return None
            if not chunk:
                return None
            chunks.append(chunk)
            remaining -= len(chunk)
        return b"".join(chunks)

    def _decide(self, query: bytes, response: bytes | None) -> bytes | None:
        """Applique le filtrage ; retourne les octets à remettre au client.

        ``None`` en sortie == amont injoignable => REFUSED fail-closed (jamais
        de silence, jamais de transfert non filtré). Lot B (S6-RV2) :
        corrélation stricte requête/réponse **avant** tout transfert — une
        réponse incohérente (qid, QR, opcode, QDCOUNT, question) est refusée.
        """
        if response is None:
            self._bump("upstream_error")
            self._bump("refused")
            return build_refused(query)
        mismatch = check_query_response_match(query, response)
        if mismatch is not None:
            self._bump("correlation_refused")
            self._bump("refused")
            logger.info("DNS refusé (corrélation requête/réponse) motif=%s", mismatch)
            return build_refused(query)
        decision = filter_response(response, self._authorizer)
        if decision.forward:
            self._bump("forwarded")
            return response
        self._bump("refused")
        logger.info("DNS refusé (fail-closed) motif=%s", decision.reason)
        return build_refused(query)

    def _udp_loop(self) -> None:
        listener = self._udp_socket
        if listener is None:  # pragma: no cover — start() pose le socket avant le thread
            return
        while not self._stop.is_set():
            try:
                query, client = listener.recvfrom(_MAX_MESSAGE_BYTES)
            except OSError:
                if self._stop.is_set():
                    break
                continue
            # Lot B (S6-RV2) : requête validée strictement AVANT transfert. Une
            # requête illisible/non standard n'est jamais transférée à dnsmasq
            # (abandonnée — fail-closed ; pas de réponse car non corrélable).
            try:
                parse_query(query)
            except (ValueError, struct.error, IndexError):
                self._bump("invalid_query")
                continue
            try:
                out = self._decide(query, self._forward_udp(query))
                if out is not None:
                    listener.sendto(out, client)
            except Exception:  # noqa: BLE001 — jamais de crash de boucle ; refus sûr
                self._bump("upstream_error")
                try:
                    listener.sendto(build_refused(query), client)
                except OSError:
                    pass

    def _handle_tcp_connection(self, conn: socket.socket, addr: tuple[str, int]) -> None:
        try:
            length_bytes = self._recv_exact(conn, 2)
            if length_bytes is None:
                return
            (length,) = struct.unpack("!H", length_bytes)
            if length == 0 or length > _MAX_MESSAGE_BYTES:
                return
            query = self._recv_exact(conn, length)
            if query is None:
                return
            # Lot B (S6-RV2) : requête validée strictement AVANT transfert.
            try:
                parse_query(query)
            except (ValueError, struct.error, IndexError):
                self._bump("invalid_query")
                return
            out = self._decide(query, self._forward_tcp(query))
            if out is not None:
                conn.sendall(struct.pack("!H", len(out)) + out)
        except (OSError, TimeoutError, struct.error):
            pass
        finally:
            try:
                conn.close()
            except OSError:
                pass

    def _tcp_loop(self) -> None:
        server = self._tcp_socket
        if server is None:  # pragma: no cover — start() pose le socket avant le thread
            return
        while not self._stop.is_set():
            try:
                conn, addr = server.accept()
            except OSError:
                if self._stop.is_set():
                    break
                continue
            thread = threading.Thread(
                target=self._handle_tcp_connection, args=(conn, addr), daemon=True
            )
            thread.start()
            self._threads.append(thread)

    def start(self) -> None:
        """Ouvre les sockets UDP+TCP et démarre les boucles d'écoute."""
        self._udp_socket = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self._udp_socket.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._udp_socket.bind((self._listen_host, self._listen_port))
        self._tcp_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._tcp_socket.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._tcp_socket.bind((self._listen_host, self._listen_port))
        self._tcp_socket.listen(128)
        self._stop.clear()
        udp_thread = threading.Thread(target=self._udp_loop, name="dns-filter-udp", daemon=True)
        tcp_thread = threading.Thread(target=self._tcp_loop, name="dns-filter-tcp", daemon=True)
        udp_thread.start()
        tcp_thread.start()
        self._threads.extend([udp_thread, tcp_thread])
        logger.info(
            "filtre DNS Egress démarré sur %s:%s (UDP+TCP) -> dnsmasq %s:%s",
            self._listen_host,
            self._listen_port,
            self._dnsmasq_host,
            self._dnsmasq_port,
        )

    def stop(self) -> None:
        self._stop.set()
        for sock in (self._udp_socket, self._tcp_socket):
            if sock is not None:
                try:
                    sock.close()
                except OSError:
                    pass
        for thread in self._threads:
            if thread.is_alive() and thread is not threading.current_thread():
                thread.join(timeout=2)


def main(argv: list[str] | None = None) -> int:
    """Point d'entrée : ``python3 -m app.security.egress_dns_filter``."""
    parser = argparse.ArgumentParser(description="Filtre de réponse DNS Egress (DEC-014)")
    # noqa: S104 — le filtre écoute l'interface du sas (DNAT worker :53->:5353),
    # comme dnsmasq `listen-address=0.0.0.0` ; la politique nftables reste la
    # seule frontière réseau (deny-par-défaut), pas le binding du filtre.
    parser.add_argument("--listen-host", default="0.0.0.0")  # noqa: S104
    parser.add_argument("--listen-port", type=int, default=5353)
    parser.add_argument("--dnsmasq-host", default="127.0.0.1")
    parser.add_argument("--dnsmasq-port", type=int, default=5354)
    parser.add_argument("--fragment", default="/etc/dnsmasq.d/egress.conf", type=Path)
    parser.add_argument("--conf", default="/etc/egress/dnsmasq-dynamic.conf", type=Path)
    parser.add_argument("--reload-interval", type=float, default=1.0)
    parser.add_argument("--upstream-timeout", type=float, default=2.0)
    args = parser.parse_args(argv)

    logging.basicConfig(level=logging.INFO, format="%(asctime)s: %(levelname)s: %(message)s")
    authorizer = FragmentAuthorizer(args.fragment, args.conf, reload_interval=args.reload_interval)
    authorizer.start()
    proxy = DnsFilterProxy(
        listen_host=args.listen_host,
        listen_port=args.listen_port,
        dnsmasq_host=args.dnsmasq_host,
        dnsmasq_port=args.dnsmasq_port,
        authorizer=authorizer,
        upstream_timeout=args.upstream_timeout,
    )
    try:
        proxy.start()
        while True:
            time.sleep(3600)
    except KeyboardInterrupt:
        pass
    finally:
        proxy.stop()
        authorizer.stop()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
