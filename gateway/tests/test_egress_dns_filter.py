# ruff: noqa: S101, S105, S106, S107
"""Tests unitaires du filtre de réponse DNS Egress (DEC-014, S6/R1).

Couvre le cœur de filtrage **pur** (``filter_response``) et l'**autorizer**
(``FragmentAuthorizer``) sans réseau : construction de réponses DNS brutes,
chaque cas de la mission S6-DNS-REMEDIATION + régression des cas autorisés.
Le chemin réseau complet (proxy UDP/TCP + dnsmasq réel) est couvert par le
harnais runtime ``dns_cname_filter_probe.py`` (niveau DEC-012 D6 distinct).
"""

from __future__ import annotations

import socket
import struct
from pathlib import Path

import pytest

from app.security.egress_dns_filter import (
    TYPE_A,
    TYPE_AAAA,
    TYPE_CNAME,
    TYPE_OPT,
    DnsMalformed,
    FilterDecision,
    FragmentAuthorizer,
    build_refused,
    check_query_response_match,
    encode_name,
    filter_response,
    parse_query,
    parse_response,
    read_name,
)

# --- constantes de test (plages publiques arbitraires, jamais dialisées) ----
IP_TARGET = "93.184.216.10"
IP_OUTSIDE = "93.184.216.20"
IP_OSINT = "93.184.216.30"
IPV6_TARGET = "2606:2800:220::1"


# --- construction de réponses DNS brutes -----------------------------------


def _record(owner: str, rtype: int, rdata: bytes) -> bytes:
    return encode_name(owner) + struct.pack("!HHIH", rtype, 1, 30, len(rdata)) + rdata


def _a_record(owner: str, ip: str) -> bytes:
    return _record(owner, TYPE_A, socket.inet_aton(ip))


def _aaaa_record(owner: str, ip: str) -> bytes:
    return _record(owner, TYPE_AAAA, socket.inet_pton(socket.AF_INET6, ip))


def _cname_record(owner: str, target: str) -> bytes:
    return _record(owner, TYPE_CNAME, encode_name(target))


def build_response(
    qname: str,
    qtype: int = TYPE_A,
    records: list[bytes] | None = None,
    *,
    rcode: int = 0,
    tc: bool = False,
    qid: int = 0x1234,
    additional: list[bytes] | None = None,
) -> bytes:
    """Construit une réponse DNS : header + question + answers (+ additional)."""
    records = records or []
    additional = additional or []
    flags = 0x8180 | rcode  # QR=1, RD=1, opcode=0
    if tc:
        flags |= 0x0200
    header = struct.pack("!HHHHHH", qid, flags, 1, len(records), 0, len(additional))
    question = encode_name(qname) + struct.pack("!HH", qtype, 1)
    return header + question + b"".join(records) + b"".join(additional)


def build_query(qname: str, qtype: int = TYPE_A, qid: int = 0x1234) -> bytes:
    header = struct.pack("!HHHHHH", qid, 0x0100, 1, 0, 0, 0)
    return header + encode_name(qname) + struct.pack("!HH", qtype, 1)


# --- fixtures : autorizer avec fragment + conf temporaires ------------------


@pytest.fixture
def authorizer(tmp_path: Path) -> FragmentAuthorizer:
    """Autorizer avec A ∪ B + host-record redis (miroir du mode dynamique)."""
    fragment = tmp_path / "egress.conf"
    fragment.write_text(
        "bogus-priv\n"
        "stop-dns-rebind\n"
        "server=/target.test/9.9.9.9\n"
        "server=/chain-ok.test/9.9.9.9\n"
        "server=/chain-full-ok.test/9.9.9.9\n"
        "server=/chain-full-bad.test/9.9.9.9\n"
        "server=/chain-bad.test/9.9.9.9\n"
        "server=/loop-a.test/9.9.9.9\n"
        "server=/loop-b.test/9.9.9.9\n"
        "server=/osint-b.test/9.9.9.9\n"
        "server=/multi.test/9.9.9.9\n",
        encoding="utf-8",
    )
    conf = tmp_path / "dnsmasq-dynamic.conf"
    conf.write_text("no-resolv\nhost-record=redis,10.90.0.3\nport=5354\n", encoding="utf-8")
    return FragmentAuthorizer(fragment, conf, reload_interval=0.05)


# --- codec DNS (roundtrip + compression) ------------------------------------


def test_encode_read_name_roundtrip() -> None:
    data = encode_name("Target.Test")
    name, offset = read_name(data, 0)
    assert name == "target.test"
    assert offset == len(data)


def test_read_name_compression_pointer() -> None:
    # « target.test » suivi d'un pointeur vers le nom déjà encodé.
    base = encode_name("target.test")
    msg = base + b"\xc0\x00"
    name, _ = read_name(msg, len(base))
    assert name == "target.test"


def test_read_name_truncated_fails_closed() -> None:
    with pytest.raises(ValueError):
        read_name(b"\x05targ", 0)


# --- autorization A ∪ B -----------------------------------------------------


def test_authorizer_fragment_names(authorizer: FragmentAuthorizer) -> None:
    assert authorizer.is_authorized("target.test")
    assert authorizer.is_authorized("osint-b.test")
    assert not authorizer.is_authorized("outside.test")
    assert not authorizer.is_authorized("evilmal.example")


def test_authorizer_subdomain_of_authorized(authorizer: FragmentAuthorizer) -> None:
    # `server=/target.test/` couvre target.test et *.target.test (dnsmasq).
    assert authorizer.is_authorized("sub.target.test")
    assert authorizer.is_authorized("a.b.target.test")


def test_authorizer_host_record_exception(authorizer: FragmentAuthorizer) -> None:
    assert authorizer.is_authorized("redis")


def test_authorizer_missing_fragment_fail_closed(tmp_path: Path) -> None:
    auth = FragmentAuthorizer(tmp_path / "absent.conf", None)
    assert auth.authorized_names == frozenset()
    assert not auth.is_authorized("target.test")


def test_authorizer_reload_picks_up_policy_change(tmp_path: Path) -> None:
    fragment = tmp_path / "egress.conf"
    fragment.write_text("server=/before.test/9.9.9.9\n", encoding="utf-8")
    auth = FragmentAuthorizer(fragment, None, reload_interval=0.01)
    assert auth.is_authorized("before.test")
    assert not auth.is_authorized("after.test")
    # Révocation / changement de politique : le fragment est réécrit, puis
    # rechargé (mécanisme déterministe ; la boucle d'arrière-plan appelle le
    # même reload() sur changement de mtime — testé séparément ci-dessous).
    fragment.write_text("server=/after.test/9.9.9.9\n", encoding="utf-8")
    auth.reload()
    assert auth.is_authorized("after.test")
    assert not auth.is_authorized("before.test")


def test_authorizer_background_loop_reloads(tmp_path: Path) -> None:
    fragment = tmp_path / "egress.conf"
    fragment.write_text("server=/before.test/9.9.9.9\n", encoding="utf-8")
    auth = FragmentAuthorizer(fragment, None, reload_interval=0.02)
    auth.start()
    try:
        assert auth.is_authorized("before.test")
        fragment.write_text("server=/after.test/9.9.9.9\n", encoding="utf-8")
        import time

        deadline = time.monotonic() + 3.0
        while time.monotonic() < deadline and not auth.is_authorized("after.test"):
            time.sleep(0.02)
        assert auth.is_authorized("after.test")
        assert not auth.is_authorized("before.test")
    finally:
        auth.stop()


# --- S6 : le cœur de la correction ------------------------------------------


def test_s6_full_chain_to_unauthorized_target_refused(authorizer: FragmentAuthorizer) -> None:
    # Reproduit exactement S6 : nom autorisé -> CNAME cible hors politique +
    # adresse de la cible (réponse récursive complète de l'amont).
    resp = build_response(
        "chain-full-bad.test",
        TYPE_A,
        [
            _cname_record("chain-full-bad.test", "outside.test"),
            _a_record("chain-full-bad.test", IP_OUTSIDE),
        ],
    )
    decision = filter_response(resp, authorizer)
    assert decision.forward is False
    assert "cname_target_not_authorized" in decision.reason
    # La réponse REFUSED construite ne contient aucune adresse.
    refused = build_refused(build_query("chain-full-bad.test"))
    parsed = parse_response(refused)
    assert parsed.rcode == 5
    assert not any(r.rtype in (TYPE_A, TYPE_AAAA) for r in parsed.records)


def test_s5_full_chain_authorized_forwards(authorizer: FragmentAuthorizer) -> None:
    resp = build_response(
        "chain-full-ok.test",
        TYPE_A,
        [
            _cname_record("chain-full-ok.test", "target.test"),
            _a_record("chain-full-ok.test", IP_TARGET),
        ],
    )
    decision = filter_response(resp, authorizer)
    assert decision.forward is True
    assert decision.reason == "ok"


def test_authorized_direct_a_forwards(authorizer: FragmentAuthorizer) -> None:
    resp = build_response("target.test", TYPE_A, [_a_record("target.test", IP_TARGET)])
    assert filter_response(resp, authorizer).forward is True


def test_authorized_direct_aaaa_forwards(authorizer: FragmentAuthorizer) -> None:
    resp = build_response("target.test", TYPE_AAAA, [_aaaa_record("target.test", IPV6_TARGET)])
    assert filter_response(resp, authorizer).forward is True


def test_bare_cname_to_unauthorized_refused(authorizer: FragmentAuthorizer) -> None:
    # CNAME seul (sans adresse) vers une cible hors politique : refus quand même
    # (chaque cible CNAME doit être autorisée — DEC-014), pas d'autorisation implicite.
    resp = build_response(
        "chain-bad.test", TYPE_A, [_cname_record("chain-bad.test", "outside.test")]
    )
    decision = filter_response(resp, authorizer)
    assert decision.forward is False
    assert "cname_target_not_authorized" in decision.reason


def test_bare_cname_to_authorized_forwards(authorizer: FragmentAuthorizer) -> None:
    resp = build_response(
        "chain-ok.test", TYPE_A, [_cname_record("chain-ok.test", "target.test")]
    )
    assert filter_response(resp, authorizer).forward is True


# --- défense en profondeur : propriétaire d'adresse hors politique ----------


def test_a_record_owner_unauthorized_refused(authorizer: FragmentAuthorizer) -> None:
    # Adresse dont le propriétaire n'est ni la requête ni une cible autorisée.
    resp = build_response(
        "target.test",
        TYPE_A,
        [_a_record("target.test", IP_TARGET), _a_record("evil.test", IP_OUTSIDE)],
    )
    decision = filter_response(resp, authorizer)
    assert decision.forward is False
    assert "address_owner_not_authorized" in decision.reason


def test_aaaa_record_owner_unauthorized_refused(authorizer: FragmentAuthorizer) -> None:
    resp = build_response(
        "target.test",
        TYPE_AAAA,
        [_aaaa_record("target.test", IPV6_TARGET), _aaaa_record("evil.test", "2001:db8::1")],
    )
    # 2001:db8::/32 est documenté ; le contrôle porte sur le NOM propriétaire.
    decision = filter_response(resp, authorizer)
    assert decision.forward is False
    assert "address_owner_not_authorized" in decision.reason


def test_redis_host_record_a_forwards(authorizer: FragmentAuthorizer) -> None:
    # Exception interne host-record : `redis` A 10.90.0.3 doit résoudre.
    resp = build_response("redis", TYPE_A, [_a_record("redis", "10.90.0.3")])
    assert filter_response(resp, authorizer).forward is True


# --- multiples CNAME / chaînes ---------------------------------------------


def test_multi_hop_chain_all_authorized_forwards(authorizer: FragmentAuthorizer) -> None:
    # Chaîne à plusieurs sauts entièrement autorisée.
    resp = build_response(
        "chain-full-ok.test",
        TYPE_A,
        [
            _cname_record("chain-full-ok.test", "target.test"),
            _cname_record("target.test", "multi.test"),
            _a_record("multi.test", IP_TARGET),
        ],
    )
    assert filter_response(resp, authorizer).forward is True


def test_multi_hop_chain_one_unauthorized_refused(authorizer: FragmentAuthorizer) -> None:
    resp = build_response(
        "chain-full-ok.test",
        TYPE_A,
        [
            _cname_record("chain-full-ok.test", "target.test"),
            _cname_record("target.test", "outside.test"),
            _a_record("outside.test", IP_OUTSIDE),
        ],
    )
    decision = filter_response(resp, authorizer)
    assert decision.forward is False
    assert "cname_target_not_authorized" in decision.reason


def test_mixed_a_b_chain_authorized_forwards(authorizer: FragmentAuthorizer) -> None:
    # Chaîne mélangeant un nom de A et un nom de B (OSINT), tous autorisés.
    resp = build_response(
        "osint-b.test",
        TYPE_A,
        [_cname_record("osint-b.test", "target.test"), _a_record("target.test", IP_TARGET)],
    )
    assert filter_response(resp, authorizer).forward is True


def test_cname_loop_both_authorized_forwards_inspection_only(
    authorizer: FragmentAuthorizer,
) -> None:
    # Boucle A->B->A, tous deux autorisés : le filtre inspecte (ne résout pas),
    # chaque cible est autorisée => transfert. La rupture de boucle relève de
    # dnsmasq/client (bornage existant, S9), pas du contrôle d'autorisation.
    resp = build_response(
        "loop-a.test",
        TYPE_A,
        [
            _cname_record("loop-a.test", "loop-b.test"),
            _cname_record("loop-b.test", "loop-a.test"),
        ],
    )
    assert filter_response(resp, authorizer).forward is True


def test_cname_loop_with_unauthorized_refused(authorizer: FragmentAuthorizer) -> None:
    resp = build_response(
        "loop-a.test",
        TYPE_A,
        [
            _cname_record("loop-a.test", "outside.test"),
            _cname_record("outside.test", "loop-a.test"),
        ],
    )
    assert filter_response(resp, authorizer).forward is False


def test_excessive_cname_depth_refused(authorizer: FragmentAuthorizer) -> None:
    # Profondeur excessive : au-delà de la garde bornée => incohérent => refus.
    # On utilise des sous-domaines d'un nom autorisé (target.test) pour que le
    # refus vienne de la garde de profondeur, pas de l'autorisation.
    records = [_cname_record(f"sub{i}.target.test", f"sub{i + 1}.target.test") for i in range(70)]
    resp = build_response("sub0.target.test", TYPE_A, records)
    decision = filter_response(resp, authorizer)
    assert decision.forward is False
    assert decision.reason in (
        "cname_chain_too_deep",
        "cname_target_not_authorized:sub70.target.test",
    )


# --- réponses négatives / incohérentes -------------------------------------


@pytest.mark.parametrize("rcode", [2, 3, 5])
def test_non_noerror_without_addresses_forwarded(
    authorizer: FragmentAuthorizer, rcode: int
) -> None:
    # NXDOMAIN(3)/SERVFAIL(2)/REFUSED(5) sans adresse : sûrs, transférés.
    resp = build_response("target.test", TYPE_A, [], rcode=rcode)
    assert filter_response(resp, authorizer).forward is True


def test_non_noerror_with_address_refused(authorizer: FragmentAuthorizer) -> None:
    # Incohérence : rcode != NOERROR mais une adresse presente => refus sûr.
    resp = build_response("target.test", TYPE_A, [_a_record("target.test", IP_TARGET)], rcode=3)
    decision = filter_response(resp, authorizer)
    assert decision.forward is False
    assert "non_noerror_with_addresses" in decision.reason


# --- troncature / TC / malformé --------------------------------------------


def test_truncated_tc_authorized_visible_forwards_preserving_tc(
    authorizer: FragmentAuthorizer,
) -> None:
    # Réponse tronquée (TC) dont les enregistrements visibles sont autorisés :
    # transfert avec TC préservé (le client repassera en TCP, filtré là aussi).
    resp = build_response(
        "target.test", TYPE_A, [_a_record("target.test", IP_TARGET)], tc=True
    )
    decision = filter_response(resp, authorizer)
    assert decision.forward is True
    assert decision.reason == "ok_tc_preserved"


def test_truncated_tc_unauthorized_visible_refused(authorizer: FragmentAuthorizer) -> None:
    resp = build_response(
        "chain-full-bad.test",
        TYPE_A,
        [_cname_record("chain-full-bad.test", "outside.test")],
        tc=True,
    )
    assert filter_response(resp, authorizer).forward is False


def test_incomplete_without_tc_refused(authorizer: FragmentAuthorizer) -> None:
    # Enregistrements annoncés absents des données, sans TC : malformé => refus.
    full = build_response("target.test", TYPE_A, [_a_record("target.test", IP_TARGET)])
    # On tronque le message sous la rdata annoncée (ancount dit 1, données coupées).
    truncated = full[: 12 + len(encode_name("target.test")) + 4 + 10 + 2]
    decision = filter_response(truncated, authorizer)
    assert decision.forward is False


def test_malformed_response_refused(authorizer: FragmentAuthorizer) -> None:
    assert filter_response(b"\x00\x01", authorizer).forward is False  # trop court
    assert filter_response(b"", authorizer).forward is False
    # Header disant 1 answer mais aucune donnée.
    bogus = (
        struct.pack("!HHHHHH", 1, 0x8180, 1, 1, 0, 0)
        + encode_name("target.test")
        + b"\x00\x01\x00\x01"
    )
    assert filter_response(bogus, authorizer).forward is False


def test_unreadable_cname_target_refused(authorizer: FragmentAuthorizer) -> None:
    # CNAME dont le rdata est un pointeur cassé : cible illisible => refus sûr.
    broken_cname = (
        encode_name("chain-full-bad.test")
        + struct.pack("!HHIH", TYPE_CNAME, 1, 30, 2)
        + b"\xc0\xff"
    )
    resp = build_response("chain-full-bad.test", TYPE_A, [broken_cname])
    decision = filter_response(resp, authorizer)
    assert decision.forward is False
    # Lot B/RV5 : un pointeur de compression hors limites est désormais classé
    # en malformation structurelle (plus précis que l'ancien « illisible ») ;
    # la propriété de sécurité (refus) est inchangée.
    assert decision.reason.startswith("cname_target_malformed")


# --- EDNS / enregistrements supplémentaires --------------------------------


def test_edns_opt_record_ignored_for_authorization(authorizer: FragmentAuthorizer) -> None:
    # OPT (type 41) dans la section additional : pas une adresse, ignoré.
    opt = encode_name("") + struct.pack("!HHIH", 41, 1, 0, 0)  # rdata vide
    resp = build_response(
        "target.test", TYPE_A, [_a_record("target.test", IP_TARGET)], additional=[opt]
    )
    assert filter_response(resp, authorizer).forward is True


# --- deny (politique absente) ----------------------------------------------


def test_deny_fragment_refuses_all_cname_but_redis(tmp_path: Path) -> None:
    fragment = tmp_path / "egress.conf"
    fragment.write_text("bogus-priv\nstop-dns-rebind\n", encoding="utf-8")  # deny : aucun server=
    conf = tmp_path / "dnsmasq-dynamic.conf"
    conf.write_text("host-record=redis,10.90.0.3\n", encoding="utf-8")
    auth = FragmentAuthorizer(fragment, conf)
    # Toute chaîne CNAME est refusée (aucune cible autorisée)…
    resp = build_response("anything.test", TYPE_A, [_cname_record("anything.test", "other.test")])
    assert filter_response(resp, auth).forward is False
    # …mais l'exception interne host-record subsiste.
    redis_resp = build_response("redis", TYPE_A, [_a_record("redis", "10.90.0.3")])
    assert filter_response(redis_resp, auth).forward is True


# --- décision typée ---------------------------------------------------------


def test_filter_decision_is_typed() -> None:
    d = FilterDecision(True, "ok")
    assert d.forward is True
    assert d.reason == "ok"


# ===========================================================================
# Helpers — durcissement (Lot A/B/C/D)
# ===========================================================================


def _raw_record(owner: str, rtype: int, rdata: bytes, *, rclass: int = 1, ttl: int = 30) -> bytes:
    """Enregistrement à classe/rdata explicites (construction de cas malformés)."""
    return encode_name(owner) + struct.pack("!HHIH", rtype, rclass, ttl, len(rdata)) + rdata


def _a_rdata(ip: str) -> bytes:
    return socket.inet_aton(ip)


def build_multi_response(
    qname: str,
    qtype: int,
    *,
    answers: list[bytes] | None = None,
    authority: list[bytes] | None = None,
    additional: list[bytes] | None = None,
    rcode: int = 0,
    tc: bool = False,
    qid: int = 0x1234,
    qclass: int = 1,
) -> bytes:
    """Réponse à sections explicites (answer/authority/additional) et RCODE libre."""
    answers = answers or []
    authority = authority or []
    additional = additional or []
    flags = 0x8180 | rcode | (0x0200 if tc else 0)
    header = struct.pack("!HHHHHH", qid, flags, 1, len(answers), len(authority), len(additional))
    body = encode_name(qname) + struct.pack("!HH", qtype, qclass)
    body += b"".join(answers) + b"".join(authority) + b"".join(additional)
    return header + body


def _query(
    qname: str = "target.test",
    qtype: int = TYPE_A,
    qclass: int = 1,
    qid: int = 0x1234,
    opcode: int = 0,
    qdcount: int = 1,
) -> bytes:
    flags = (opcode << 11) | 0x0100  # QR=0 (requête), RD=1
    header = struct.pack("!HHHHHH", qid, flags, qdcount, 0, 0, 0)
    if qdcount == 0:
        return header
    return header + encode_name(qname) + struct.pack("!HH", qtype, qclass)


# ===========================================================================
# Lot A — contrôle CNAME indépendant du RCODE (S6-RV1)
# ===========================================================================


@pytest.mark.parametrize("rcode", [2, 3, 5])
def test_negative_rcode_with_unauthorized_cname_refused(
    authorizer: FragmentAuthorizer, rcode: int
) -> None:
    # SERVFAIL(2)/NXDOMAIN(3)/REFUSED(5) + CNAME hors politique => REFUSED :
    # une réponse négative n'est JAMAIS une voie de contournement DEC-014.
    resp = build_multi_response(
        "chain-full-bad.test",
        TYPE_A,
        answers=[_raw_record("chain-full-bad.test", TYPE_CNAME, encode_name("outside.test"))],
        rcode=rcode,
    )
    decision = filter_response(resp, authorizer)
    assert decision.forward is False
    assert "cname_target_not_authorized" in decision.reason


@pytest.mark.parametrize("rcode", [2, 3, 5])
def test_negative_rcode_with_authorized_cname_forwarded(
    authorizer: FragmentAuthorizer, rcode: int
) -> None:
    # Réponse négative + CNAME vers cible AUTorisée, sans adresse => transférée.
    resp = build_multi_response(
        "chain-full-ok.test",
        TYPE_A,
        answers=[_raw_record("chain-full-ok.test", TYPE_CNAME, encode_name("target.test"))],
        rcode=rcode,
    )
    assert filter_response(resp, authorizer).forward is True


def test_cname_in_authority_section_unauthorized_refused(authorizer: FragmentAuthorizer) -> None:
    # CNAME en section AUTHORITY (pas answer) : le contrôle est section-indépendant.
    resp = build_multi_response(
        "chain-full-bad.test",
        TYPE_A,
        authority=[_raw_record("chain-full-bad.test", TYPE_CNAME, encode_name("outside.test"))],
    )
    decision = filter_response(resp, authorizer)
    assert decision.forward is False
    assert "cname_target_not_authorized" in decision.reason


def test_cname_in_additional_section_unauthorized_refused(authorizer: FragmentAuthorizer) -> None:
    # CNAME en section ADDITIONAL : le contrôle est section-indépendant.
    resp = build_multi_response(
        "chain-full-bad.test",
        TYPE_A,
        additional=[_raw_record("chain-full-bad.test", TYPE_CNAME, encode_name("outside.test"))],
    )
    decision = filter_response(resp, authorizer)
    assert decision.forward is False
    assert "cname_target_not_authorized" in decision.reason


def test_negative_rcode_with_address_refused(authorizer: FragmentAuthorizer) -> None:
    # Réponse négative portant une adresse (incohérence) => REFUSED.
    resp = build_multi_response(
        "target.test",
        TYPE_A,
        answers=[_raw_record("target.test", TYPE_A, _a_rdata(IP_TARGET))],
        rcode=3,
    )
    decision = filter_response(resp, authorizer)
    assert decision.forward is False
    assert "non_noerror_with_addresses" in decision.reason


# ===========================================================================
# Lot B — corrélation requête/réponse (S6-RV2)
# ===========================================================================


def test_correlation_ok_returns_none() -> None:
    q = _query("target.test", TYPE_A, 1, qid=0x1234)
    r = build_multi_response("target.test", TYPE_A, qid=0x1234)
    assert check_query_response_match(q, r) is None


def test_correlation_qid_mismatch() -> None:
    q = _query("target.test", TYPE_A, qid=0x1234)
    r = build_multi_response("target.test", TYPE_A, qid=0x5678)
    assert check_query_response_match(q, r) == "qid_mismatch"


def test_correlation_question_name_mismatch() -> None:
    q = _query("target.test", TYPE_A)
    r = build_multi_response("other.test", TYPE_A)
    assert check_query_response_match(q, r) == "question_mismatch"


def test_correlation_question_type_mismatch() -> None:
    q = _query("target.test", TYPE_A)
    r = build_multi_response("target.test", TYPE_AAAA)
    assert check_query_response_match(q, r) == "question_mismatch"


def test_correlation_question_class_mismatch() -> None:
    q = _query("target.test", TYPE_A, qclass=1)
    r = build_multi_response("target.test", TYPE_A, qclass=3)
    assert check_query_response_match(q, r) == "question_mismatch"


def test_correlation_missing_qr() -> None:
    q = _query("target.test", TYPE_A)
    flags = 0x0100  # QR=0, RD=1, rcode=0 => pas une réponse valide
    header = struct.pack("!HHHHHH", 0x1234, flags, 1, 0, 0, 0)
    r = header + encode_name("target.test") + struct.pack("!HH", TYPE_A, 1)
    assert check_query_response_match(q, r) == "response_missing_qr"


def test_correlation_opcode_mismatch() -> None:
    q = _query("target.test", TYPE_A, opcode=0)
    flags = 0x8180 | (1 << 11)  # opcode=1 (IQUERY)
    header = struct.pack("!HHHHHH", 0x1234, flags, 1, 0, 0, 0)
    r = header + encode_name("target.test") + struct.pack("!HH", TYPE_A, 1)
    assert check_query_response_match(q, r) == "opcode_mismatch"


def test_correlation_query_qdcount_zero_is_parse_error() -> None:
    q = _query("target.test", TYPE_A, qdcount=0)
    r = build_multi_response("target.test", TYPE_A)
    result = check_query_response_match(q, r)
    assert result is not None and result.startswith("query_parse_error")


def test_correlation_response_qdcount_invalid() -> None:
    q = _query("target.test", TYPE_A)
    header = struct.pack("!HHHHHH", 0x1234, 0x8180, 0, 0, 0, 0)  # QDCOUNT=0
    assert check_query_response_match(q, header) == "response_qdcount_invalid:0"


def test_parse_query_rejects_qdcount_zero() -> None:
    with pytest.raises(ValueError):
        parse_query(_query("target.test", TYPE_A, qdcount=0))


def test_connected_udp_socket_rejects_foreign_source() -> None:
    """Lot B : une socket UDP CONNECTÉE ne délivre que les datagrammes du pair.

    Une source « rogue » (port différent) ne peut pas injecter de réponse dans
    la socket amont du filtre — vérification de source au niveau noyau, en plus
    de la corrélation DNS qid/question.
    """
    upstream = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    upstream.bind(("127.0.0.1", 0))
    up_port = upstream.getsockname()[1]
    rogue = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    rogue.bind(("127.0.0.1", 0))
    client_side = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    client_side.settimeout(0.5)
    try:
        client_side.connect(("127.0.0.1", up_port))  # comme _forward_udp
        # Une source rogue (port différent) envoie vers la socket connectée.
        rogue.sendto(b"spoofed", ("127.0.0.1", client_side.getsockname()[1]))
        with pytest.raises(TimeoutError):
            client_side.recv(4096)  # le datagramme rogue ne doit PAS être délivré
        # Un datagramme du pair réel (upstream) est délivré.
        upstream.sendto(b"real-response", client_side.getsockname())
        assert client_side.recv(4096) == b"real-response"
    finally:
        client_side.close()
        rogue.close()
        upstream.close()


# ===========================================================================
# Lot C — durcissement du parseur (S6-RV3)
# ===========================================================================


def test_a_bad_rdlength_refused(authorizer: FragmentAuthorizer) -> None:
    # RDLENGTH A != 4 => malformé => refus.
    resp = build_multi_response(
        "target.test", TYPE_A, answers=[_raw_record("target.test", TYPE_A, b"\x01\x02\x03\x04\x05")]
    )
    assert filter_response(resp, authorizer).forward is False


def test_aaaa_bad_rdlength_refused(authorizer: FragmentAuthorizer) -> None:
    resp = build_multi_response(
        "target.test", TYPE_AAAA, answers=[_raw_record("target.test", TYPE_AAAA, b"\x00" * 15)]
    )
    assert filter_response(resp, authorizer).forward is False


def test_cname_empty_rdata_refused(authorizer: FragmentAuthorizer) -> None:
    resp = build_multi_response(
        "chain-ok.test", TYPE_A, answers=[_raw_record("chain-ok.test", TYPE_CNAME, b"")]
    )
    assert filter_response(resp, authorizer).forward is False


def test_record_non_in_class_refused(authorizer: FragmentAuthorizer) -> None:
    # Enregistrement de classe != IN (1), non-OPT => malformé => refus.
    resp = build_multi_response(
        "target.test",
        TYPE_A,
        answers=[_raw_record("target.test", TYPE_A, _a_rdata(IP_TARGET), rclass=3)],
    )
    assert filter_response(resp, authorizer).forward is False


def test_opt_record_class_not_enforced(authorizer: FragmentAuthorizer) -> None:
    # OPT (EDNS0) : le champ classe porte la taille du tampon UDP (pas IN) =>
    # la contrôle de classe ne s'applique pas ; la réponse autorisée passe.
    opt = _raw_record("", TYPE_OPT, b"", rclass=512)
    resp = build_multi_response(
        "target.test",
        TYPE_A,
        answers=[_raw_record("target.test", TYPE_A, _a_rdata(IP_TARGET))],
        additional=[opt],
    )
    assert filter_response(resp, authorizer).forward is True


def test_residual_data_refused(authorizer: FragmentAuthorizer) -> None:
    resp = build_multi_response(
        "target.test", TYPE_A, answers=[_raw_record("target.test", TYPE_A, _a_rdata(IP_TARGET))]
    )
    resp += b"\xde\xad\xbe\xef"  # données résiduelles inattendues
    assert filter_response(resp, authorizer).forward is False


def test_label_too_long_refused(authorizer: FragmentAuthorizer) -> None:
    owner = "a" * 64 + ".test"  # label > 63
    resp = build_multi_response(
        owner, TYPE_A, answers=[_raw_record(owner, TYPE_A, _a_rdata(IP_TARGET))]
    )
    assert filter_response(resp, authorizer).forward is False


def test_name_too_long_refused(authorizer: FragmentAuthorizer) -> None:
    owner = ".".join(["b" * 60] * 5) + ".test"  # > 255 octets en format fil
    resp = build_multi_response(
        owner, TYPE_A, answers=[_raw_record(owner, TYPE_A, _a_rdata(IP_TARGET))]
    )
    assert filter_response(resp, authorizer).forward is False


def test_non_ascii_label_refused(authorizer: FragmentAuthorizer) -> None:
    # Label non-ASCII => encodage strict => refus (pas de caractère de remplacement).
    qname_enc = encode_name("target.test")
    rec = (
        b"\x03\xff\xfe\xfd\x00"
        + struct.pack("!HHIH", TYPE_A, 1, 30, 4)
        + socket.inet_aton(IP_TARGET)
    )
    header = struct.pack("!HHHHHH", 0x1234, 0x8180, 1, 1, 0, 0)
    resp = header + qname_enc + struct.pack("!HH", TYPE_A, 1) + rec
    assert filter_response(resp, authorizer).forward is False


def test_pointer_in_question_refused(authorizer: FragmentAuthorizer) -> None:
    # Question encodée comme pointeur de compression => malformé (RFC 1035 :
    # la question n'est jamais compressée) => refus.
    header = struct.pack("!HHHHHH", 0x1234, 0x8180, 1, 0, 0, 0)
    resp = header + b"\xc0\x0c" + struct.pack("!HH", TYPE_A, 1)
    assert filter_response(resp, authorizer).forward is False


def test_read_name_pointer_loop_raises() -> None:
    # Pointeur auto-référent => boucle bornée => ValueError.
    with pytest.raises(ValueError):
        read_name(b"\xc0\x00", 0)


def test_malformed_with_authorized_records_refused(authorizer: FragmentAuthorizer) -> None:
    # Réponse tronquée (sans TC) contenant un enregistrement A autorisé :
    # malformée => refus (jamais d'autorisation implicite par enregistrement visible).
    full = build_multi_response(
        "target.test", TYPE_A, answers=[_raw_record("target.test", TYPE_A, _a_rdata(IP_TARGET))]
    )
    truncated = full[: len(full) - 2]
    assert filter_response(truncated, authorizer).forward is False


# ===========================================================================
# Helpers — requêtes brutes (Lot A/RV4)
# ===========================================================================


def _raw_query(
    qid: int = 0x1234,
    qr: int = 0,
    opcode: int = 0,
    rd: int = 1,
    qdcount: int = 1,
    ancount: int = 0,
    nscount: int = 0,
    arcount: int = 0,
    qname: str = "target.test",
    qtype: int = TYPE_A,
    qclass: int = 1,
    qname_bytes: bytes | None = None,
    extra: bytes = b"",
) -> bytes:
    flags = (qr << 15) | (opcode << 11) | (0x0100 if rd else 0)
    header = struct.pack("!HHHHHH", qid, flags, qdcount, ancount, nscount, arcount)
    if qdcount == 0:
        return header + extra
    qn = qname_bytes if qname_bytes is not None else encode_name(qname)
    return header + qn + struct.pack("!HH", qtype, qclass) + extra


# ===========================================================================
# Lot A / S6-RV4 — validation stricte des requêtes
# ===========================================================================


def test_valid_query_parses() -> None:
    info = parse_query(_raw_query(qname="target.test", qtype=TYPE_AAAA, qid=0x42))
    assert info.qid == 0x42
    assert info.qname == "target.test"
    assert info.qtype == TYPE_AAAA
    assert info.qclass == 1
    assert info.opcode == 0


def test_query_qr_set_is_rejected() -> None:
    # RV4 : QR=1 dans une « requête » => c'est une réponse, doit être refusée.
    with pytest.raises(DnsMalformed):
        parse_query(_raw_query(qr=1))


@pytest.mark.parametrize("opcode", [1, 2, 4, 5, 15])
def test_query_unsupported_opcode_rejected(opcode: int) -> None:
    # RV4 : seul l'opcode « standard query » (0) est supporté ; IQUERY/STATUS/
    # NOTIFY/UPDATE/etc. volontairement non supportés => refus.
    with pytest.raises(DnsMalformed):
        parse_query(_raw_query(opcode=opcode))


def test_query_qdcount_zero_rejected() -> None:
    with pytest.raises(DnsMalformed):
        parse_query(_raw_query(qdcount=0))


def test_query_qdcount_multiple_rejected() -> None:
    with pytest.raises(DnsMalformed):
        parse_query(_raw_query(qdcount=2))


def test_query_with_answer_section_rejected() -> None:
    # RV4 : une requête ne porte pas de section answer.
    with pytest.raises(DnsMalformed):
        parse_query(
            _raw_query(
                ancount=1,
                extra=_raw_record("target.test", TYPE_A, _a_rdata(IP_TARGET)),
            )
        )


def test_query_with_authority_section_rejected() -> None:
    with pytest.raises(DnsMalformed):
        parse_query(_raw_query(nscount=1))


def test_query_pointer_in_qname_rejected() -> None:
    # RV4 / RFC 1035 : pointeur de compression en QNAME => interdit en requête.
    with pytest.raises(DnsMalformed):
        parse_query(_raw_query(qname_bytes=b"\xc0\x0c" + struct.pack("!HH", TYPE_A, 1)))


def test_query_residual_data_rejected() -> None:
    with pytest.raises(DnsMalformed):
        parse_query(_raw_query(extra=b"\x00\x00\x00"))


def test_query_qtype_zero_rejected() -> None:
    with pytest.raises(DnsMalformed):
        parse_query(_raw_query(qtype=0))


def test_query_qclass_non_in_rejected() -> None:
    # RV4 : seule la classe IN (1) est supportée.
    with pytest.raises(DnsMalformed):
        parse_query(_raw_query(qclass=3))


def test_query_edns_opt_accepted() -> None:
    # RV4 : requête EDNS0 valide (arcount=1, OPT type 41) => ACCEPTÉE
    # (ne pas rejeter arbitrairement une requête valide — dig/dnsx envoient EDNS).
    opt = encode_name("") + struct.pack("!HHIH", TYPE_OPT, 512, 0, 0)
    info = parse_query(_raw_query(arcount=1, extra=opt))  # ne doit pas lever
    assert info.qname == "target.test"
    assert info.qtype == TYPE_A


def test_query_any_type_accepted() -> None:
    # dig ANY (QTYPE=255, QCLASS=IN) => requête valide, acceptée (filtre
    # agnostique du QTYPE — le filtrage des réponses est par nom, DEC-014).
    info = parse_query(_raw_query(qtype=255))
    assert info.qtype == 255


# ===========================================================================
# Lot B / S6-RV5 — distinction troncature légitime / malformation structurelle
# ===========================================================================


def test_malformed_response_with_tc_refused(authorizer: FragmentAuthorizer) -> None:
    # RV5 CŒUR : réponse structurellement MALFORMÉE + TC positionné => REFUSED.
    # Une malformation n'est jamais une troncature légitime (RDLENGTH A != 4).
    resp = build_multi_response(
        "target.test",
        TYPE_A,
        answers=[_raw_record("target.test", TYPE_A, b"\x01\x02\x03\x04\x05")],
        tc=True,
    )
    decision = filter_response(resp, authorizer)
    assert decision.forward is False
    assert decision.reason.startswith("response_malformed")


def test_truly_truncated_with_tc_forwarded(authorizer: FragmentAuthorizer) -> None:
    # Troncature LÉGITIME (données épuisées en cours de section) + TC =>
    # transfert avec TC préservé (reprise TCP) — enregistrements visibles
    # (tous target.test, autorisés).
    recs = [_raw_record("target.test", TYPE_A, _a_rdata(f"93.184.216.{i}")) for i in range(10, 40)]
    full = build_multi_response("target.test", TYPE_A, answers=recs, tc=True)
    truncated = full[: len(full) - 20]  # coupe en cours de section answer
    decision = filter_response(truncated, authorizer)
    assert decision.forward is True
    assert decision.reason == "ok_tc_preserved"


def test_truncated_without_tc_refused(authorizer: FragmentAuthorizer) -> None:
    # Troncature SANS TC => malformée => refus.
    recs = [_raw_record("target.test", TYPE_A, _a_rdata(f"93.184.216.{i}")) for i in range(10, 40)]
    full = build_multi_response("target.test", TYPE_A, answers=recs)
    truncated = full[: len(full) - 20]
    decision = filter_response(truncated, authorizer)
    assert decision.forward is False
    assert decision.reason == "truncated_without_tc"


def test_cname_rdlength_residual_refused(authorizer: FragmentAuthorizer) -> None:
    # RV5 : CNAME dont le RDLENGTH ne correspond pas au nom décodé (octets
    # résiduels dans le RDATA) => refus. Cible AUTorisée pour isoler le
    # contrôle résiduel (ce n'est pas l'autorisation qui refuse).
    target_enc = encode_name("target.test")
    rdata = target_enc + b"\x00" * 7  # 7 octets résiduels après le nom décodé
    rec = (
        encode_name("chain-full-ok.test")
        + struct.pack("!HHIH", TYPE_CNAME, 1, 30, len(rdata))
        + rdata
    )
    resp = build_multi_response("chain-full-ok.test", TYPE_A, answers=[rec])
    decision = filter_response(resp, authorizer)
    assert decision.forward is False
    assert decision.reason == "cname_rdata_residual"


def test_cname_valid_rdlength_authorized_forwards(authorizer: FragmentAuthorizer) -> None:
    # CNAME valide (RDLENGTH == nom décodé exactement) vers cible autorisée
    # => transfert (non-régression du cas légitime).
    rec = _raw_record("chain-full-ok.test", TYPE_CNAME, encode_name("target.test"))
    resp = build_multi_response(
        "chain-full-ok.test",
        TYPE_A,
        answers=[rec, _raw_record("target.test", TYPE_A, _a_rdata(IP_TARGET))],
    )
    assert filter_response(resp, authorizer).forward is True


def test_malformed_cname_pointer_with_tc_refused(authorizer: FragmentAuthorizer) -> None:
    # RV5 : CNAME à pointeur cassé (structurellement malformé) + TC => refus.
    broken = (
        encode_name("chain-full-bad.test")
        + struct.pack("!HHIH", TYPE_CNAME, 1, 30, 2)
        + b"\xc0\xff"
    )
    resp = build_multi_response("chain-full-bad.test", TYPE_A, answers=[broken], tc=True)
    decision = filter_response(resp, authorizer)
    assert decision.forward is False
    assert decision.reason.startswith("cname_target_malformed")


def test_negative_rcode_cname_regression(authorizer: FragmentAuthorizer) -> None:
    # Régression S6-RV1 : réponse négative + CNAME hors politique => refus
    # (le contrôle CNAME est indépendant du RCODE).
    resp = build_multi_response(
        "chain-full-bad.test",
        TYPE_A,
        answers=[_raw_record("chain-full-bad.test", TYPE_CNAME, encode_name("outside.test"))],
        rcode=3,
    )
    decision = filter_response(resp, authorizer)
    assert decision.forward is False
    assert "cname_target_not_authorized" in decision.reason


def test_normal_authorized_response_non_regression(authorizer: FragmentAuthorizer) -> None:
    # Non-régression : réponse normale autorisée => transfert.
    resp = build_multi_response(
        "target.test", TYPE_A, answers=[_raw_record("target.test", TYPE_A, _a_rdata(IP_TARGET))]
    )
    decision = filter_response(resp, authorizer)
    assert decision.forward is True
    assert decision.reason == "ok"


# ===========================================================================
# S6-DNS-CNAME-TRUNCATION-HARDENING — CNAME tronqué (RDLENGTH > octets
# disponibles), TC=1. Défaut corrigé : « complete=False » ne dispense plus du
# contrôle DEC-014 — toute cible entièrement décodable est soumise à A ∪ B.
# ===========================================================================


def _truncated_cname(owner: str, rdata: bytes, *, rdlength: int) -> bytes:
    """Enregistrement CNAME dont le RDLENGTH annoncé dépasse les octets reçus.

    Le message s'arrête après ``rdata`` (troncature au niveau fil) : le RDLENGTH
    annoncé (``rdlength``) est supérieur aux octets disponibles. C'est la forme
    exacte du défaut S6-DNS-CNAME-TRUNCATION-HARDENING.
    """
    return (
        encode_name(owner)
        + struct.pack("!HHIH", TYPE_CNAME, 1, 30, rdlength)
        + rdata
    )


def test_truncated_cname_forbidden_target_tc_refused(authorizer: FragmentAuthorizer) -> None:
    # TEST 1 (défaut initial) : CNAME INTERDIT, cible entièrement présente dans
    # les octets reçus, RDLENGTH annoncé (20) > octets disponibles (14), TC=1.
    # Avant correctif : TRANSFÉRÉ (complete=False ignoré => contrôle A ∪ B sauté,
    # raison « ok_tc_preserved »). Attendu DEC-014 : REFUSED.
    target_enc = encode_name("outside.test")  # 14 octets, cible INTERDITE, entière
    resp = build_multi_response(
        "chain-full-bad.test",
        TYPE_A,
        answers=[_truncated_cname("chain-full-bad.test", target_enc, rdlength=20)],
        tc=True,
    )
    decision = filter_response(resp, authorizer)
    assert decision.forward is False
    assert decision.reason == "cname_target_not_authorized:outside.test"
    # Preuve d'absence de transfert : la réponse REFUSED construite ne contient
    # aucune section d'enregistrements (pas de cible, pas d'adresse).
    refused = build_refused(build_query("chain-full-bad.test"))
    parsed = parse_response(refused)
    assert parsed.rcode == 5
    assert parsed.records == ()


def test_truncated_cname_authorized_target_tc_refused_conservative(
    authorizer: FragmentAuthorizer,
) -> None:
    # TEST 2 (stratégie retenue — option conservatrice) : CNAME AUTORISÉ, cible
    # entièrement présente, RDLENGTH annoncé > octets disponibles, TC=1.
    # Le RDLENGTH annoncé ne peut jamais correspondre au rdata décodé (le nom
    # « target.test » fait 12 octets, 20 sont annoncés) : incohérence
    # structurelle => REFUSED. Observation dnsmasq 2.90/2.91 : une troncature
    # légitime préserve les enregistrements entiers ou les abandonne — elle ne
    # produit pas cette forme ; la reprise TCP est préservée pour les
    # troncatures sans CNAME incohérent (test 7, S-TRUNC runtime).
    target_enc = encode_name("target.test")  # 12 octets, cible AUTORISÉE, entière
    resp = build_multi_response(
        "chain-full-ok.test",
        TYPE_A,
        answers=[_truncated_cname("chain-full-ok.test", target_enc, rdlength=20)],
        tc=True,
    )
    decision = filter_response(resp, authorizer)
    assert decision.forward is False
    assert decision.reason == "cname_rdlength_exceeds_available"


def test_truncated_cname_target_itself_truncated_tc_refused(
    authorizer: FragmentAuthorizer,
) -> None:
    # TEST 3 : CNAME dont la cible est ELLE-MÊME tronquée (coupée en cours de
    # label) avec TC=1 => la cible n'est pas entièrement décodable => pas
    # vérifiable => REFUSED (fail-closed, aucune autorisation implicite).
    target_enc = encode_name("outside.test")
    cut_target = target_enc[:6]  # « \x07outsi » — label coupé, cible incomplète
    resp = build_multi_response(
        "chain-full-bad.test",
        TYPE_A,
        answers=[_truncated_cname("chain-full-bad.test", cut_target, rdlength=20)],
        tc=True,
    )
    decision = filter_response(resp, authorizer)
    assert decision.forward is False
    assert decision.reason == "cname_target_truncated_unverifiable"


def test_truncated_cname_malformed_pointer_tc_refused(authorizer: FragmentAuthorizer) -> None:
    # TEST 4 : CNAME malformé (pointeur hors limites) + RDLENGTH > disponibles +
    # TC=1 => REFUSED (malformation structurelle, jamais une troncature légitime).
    resp = build_multi_response(
        "chain-full-bad.test",
        TYPE_A,
        answers=[_truncated_cname("chain-full-bad.test", b"\xc0\xff", rdlength=20)],
        tc=True,
    )
    decision = filter_response(resp, authorizer)
    assert decision.forward is False
    assert decision.reason.startswith("cname_target_malformed")


def test_truncated_cname_valid_pointer_target_checked(authorizer: FragmentAuthorizer) -> None:
    # Lot C : CNAME à cible par POINTEUR de compression, RDLENGTH > disponibles,
    # TC=1 : la cible (résolue via le pointeur vers la question « target.test »,
    # autorisée) est décodée et soumise au contrôle — puis refusée pour
    # incohérence structurelle du RDLENGTH (elle n'est jamais « sautée »).
    question_enc = encode_name("target.test")  # 12 octets, à l'offset 12
    rec = (
        encode_name("target.test")
        + struct.pack("!HHIH", TYPE_CNAME, 1, 30, 20)
        + b"\xc0\x0c"  # pointeur vers la question (offset 12) => cible « target.test »
    )
    header = struct.pack("!HHHHHH", 0x1234, 0x8180 | 0x0200, 1, 1, 0, 0)
    resp = header + question_enc + struct.pack("!HH", TYPE_A, 1) + rec
    decision = filter_response(resp, authorizer)
    assert decision.forward is False
    assert decision.reason == "cname_rdlength_exceeds_available"


def test_truncated_cname_without_tc_refused(authorizer: FragmentAuthorizer) -> None:
    # TEST 8 (variante troncature CNAME) : CNAME tronqué SANS TC => malformé =>
    # REFUSED (la troncature sans TC est refusée avant tout contrôle CNAME).
    target_enc = encode_name("outside.test")
    resp = build_multi_response(
        "chain-full-bad.test",
        TYPE_A,
        answers=[_truncated_cname("chain-full-bad.test", target_enc, rdlength=20)],
        tc=False,
    )
    decision = filter_response(resp, authorizer)
    assert decision.forward is False
    assert decision.reason == "truncated_without_tc"


def test_complete_cname_exact_rdlength_with_tc_unchanged(authorizer: FragmentAuthorizer) -> None:
    # TEST 5 : CNAME COMPLET avec RDLENGTH exact, cible autorisée, TC positionné
    # (message pourtant complet) => comportement inchangé : contrôle normal puis
    # transfert avec TC préservé.
    resp = build_multi_response(
        "chain-full-ok.test",
        TYPE_A,
        answers=[
            _raw_record("chain-full-ok.test", TYPE_CNAME, encode_name("target.test")),
            _raw_record("target.test", TYPE_A, _a_rdata(IP_TARGET)),
        ],
        tc=True,
    )
    decision = filter_response(resp, authorizer)
    assert decision.forward is True
    assert decision.reason == "ok_tc_preserved"


@pytest.mark.parametrize("section", ["answers", "authority", "additional"])
def test_truncated_cname_forbidden_all_sections_refused(
    authorizer: FragmentAuthorizer, section: str
) -> None:
    # TEST 10 (régression DEC-014, toutes sections) : CNAME tronqué à cible
    # interdite en ANSWER, AUTHORITY et ADDITIONAL => REFUSED (le contrôle est
    # section-indépendant, y compris pour la forme tronquée).
    target_enc = encode_name("outside.test")
    rec = _truncated_cname("chain-full-bad.test", target_enc, rdlength=20)
    if section == "answers":
        resp = build_multi_response("chain-full-bad.test", TYPE_A, answers=[rec], tc=True)
    elif section == "authority":
        resp = build_multi_response("chain-full-bad.test", TYPE_A, authority=[rec], tc=True)
    else:
        resp = build_multi_response("chain-full-bad.test", TYPE_A, additional=[rec], tc=True)
    decision = filter_response(resp, authorizer)
    assert decision.forward is False
    assert decision.reason == "cname_target_not_authorized:outside.test"


@pytest.mark.parametrize("rcode", [2, 3, 5])
def test_truncated_cname_forbidden_negative_rcode_refused(
    authorizer: FragmentAuthorizer, rcode: int
) -> None:
    # TEST 9 (variante troncature) : réponse négative (SERVFAIL/NXDOMAIN/REFUSED)
    # portant un CNAME tronqué à cible interdite => REFUSED (une réponse négative
    # n'est JAMAIS une voie de contournement DEC-014, forme tronquée incluse).
    target_enc = encode_name("outside.test")
    resp = build_multi_response(
        "chain-full-bad.test",
        TYPE_A,
        answers=[_truncated_cname("chain-full-bad.test", target_enc, rdlength=20)],
        rcode=rcode,
        tc=True,
    )
    decision = filter_response(resp, authorizer)
    assert decision.forward is False
    assert decision.reason == "cname_target_not_authorized:outside.test"


def test_truncated_a_record_owner_unauthorized_tc_refused(authorizer: FragmentAuthorizer) -> None:
    # Lot C : enregistrement A PARTIEL (rdata coupé) dont le propriétaire est hors
    # A ∪ B, TC=1 => REFUSED (le contrôle de propriétaire s'applique aussi aux
    # enregistrements partiels).
    rec = (
        encode_name("evil.test")
        + struct.pack("!HHIH", TYPE_A, 1, 30, 4)
        + b"\x01\x02"  # rdata A coupée (2 octets sur 4)
    )
    resp = build_multi_response("target.test", TYPE_A, answers=[rec], tc=True)
    decision = filter_response(resp, authorizer)
    assert decision.forward is False
    assert decision.reason == "address_owner_not_authorized:evil.test"


def test_truncated_a_record_authorized_owner_tc_forwarded(authorizer: FragmentAuthorizer) -> None:
    # Lot C : enregistrement A PARTIEL dont le propriétaire est AUTorisé, TC=1 =>
    # transfert avec TC préservé (rdata partiel = pas d'adresse utilisable ;
    # reprise TCP où la réponse complète est re-analysée). Comportement conservé,
    # documenté (non-régression de la reprise TCP légitime).
    rec = (
        encode_name("target.test")
        + struct.pack("!HHIH", TYPE_A, 1, 30, 4)
        + b"\x01\x02"  # rdata A coupée (2 octets sur 4)
    )
    resp = build_multi_response("target.test", TYPE_A, answers=[rec], tc=True)
    decision = filter_response(resp, authorizer)
    assert decision.forward is True
    assert decision.reason == "ok_tc_preserved"


def test_truncated_cname_owner_name_truncated_tc_preserved(authorizer: FragmentAuthorizer) -> None:
    # Lot C : troncature du NOM PROPRIÉTAIRE d'un CNAME (nom non décodable) :
    # l'enregistrement n'est pas conservé (aucun contenu visible), TC=1 =>
    # transfert avec TC préservé (reprise TCP : réponse complète re-analysée) ;
    # sans TC => REFUSED. Aucune fuite : rien du CNAME n'est décodable.
    full = build_multi_response(
        "chain-full-bad.test",
        TYPE_A,
        answers=[_raw_record("chain-full-bad.test", TYPE_CNAME, encode_name("outside.test"))],
        tc=True,
    )
    # Layout : header 12 + question 25 + owner 21 + rr_header 10 + rdata 14 = 82.
    # Coupe à 52 => 15 octets du nom propriétaire (label complet, racine absente)
    # => nom propriétaire NON décodable => enregistrement écarté, rien de visible.
    cut = full[: len(full) - 30]  # = full[:52]
    decision = filter_response(cut, authorizer)
    assert decision.forward is True
    assert decision.reason == "ok_tc_preserved"
    # Même troncature SANS TC => REFUSED (troncature sans TC = malformée).
    full_no_tc = build_multi_response(
        "chain-full-bad.test",
        TYPE_A,
        answers=[_raw_record("chain-full-bad.test", TYPE_CNAME, encode_name("outside.test"))],
    )
    cut_no_tc = full_no_tc[: len(full_no_tc) - 30]
    decision_no_tc = filter_response(cut_no_tc, authorizer)
    assert decision_no_tc.forward is False
    assert decision_no_tc.reason == "truncated_without_tc"
