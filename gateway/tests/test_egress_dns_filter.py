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
    FilterDecision,
    FragmentAuthorizer,
    build_refused,
    encode_name,
    filter_response,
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
    assert decision.reason in ("cname_target_unreadable", "response_parse_error")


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
