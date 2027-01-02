"""B5.2.3.1 — Régression du filtrage DNS A∪B et des chaînes de résolution.

Niveau **unitaire** (logique pure) : génération du fragment dnsmasq depuis
la politique active (union A∪B déterministe, normalisation, wildcards,
absence de serveur par défaut), séparation sémantique A/B au niveau du
modèle de politique, et rejet des politiques invalides par le watcher
sans activation.

Ces tests ne démontrent PAS le comportement réel de dnsmasq dans Docker :
le REFUSED hors politique, la parité AAAA et le filtrage de chaque saut
de chaîne CNAME sont prouvés au niveau runtime par ``dns_cname_probe_b5231.py``
(dnsmasq réel, binaire du sas) et ``runtime_dns_b5231.py`` (stack Docker
complète, sondes depuis le Worker). Aucun test unitaire ne vaut pour les
autres (DEC-012, D6).
"""

from __future__ import annotations

import datetime as dt
import json
import os
import pathlib
import re
import uuid

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from app.security.egress_policy import (
    EgressPolicy,
    EgressPolicyError,
    PolicyMetadata,
    PolicyStatus,
    compute_scope_hash,
    normalize_domain,
    sign_policy,
    validate_policy,
)
from app.security.egress_policy_publisher import EgressPolicyPublisher
from app.security.egress_watcher import (
    EgressPolicyWatcher,
    ScanOutcome,
    write_dnsmasq_fragment,
)
from app.security.scope import ScopeRule

REPO_ROOT = pathlib.Path(__file__).resolve().parents[2]
DNS_DYNAMIC_CONF = REPO_ROOT / "egress-gateway" / "dnsmasq-dynamic.conf"

NOW = dt.datetime(2026, 12, 25, 10, 0, tzinfo=dt.UTC)
ENG = uuid.UUID("44444444-4444-4444-8444-444444444444")
SCOPE = [
    ScopeRule(kind="domain", value="example.com", disposition="in_scope"),
    ScopeRule(kind="domain", value="*.wild.example", disposition="in_scope"),
]
OSINT_B = ["api.hackertarget.com", "rapiddns.io"]

_SERVER_LINE_RE = re.compile(r"^server=/([^/]+)/(\S+)$")


@pytest.fixture()
def private_key() -> Ed25519PrivateKey:
    return Ed25519PrivateKey.generate()


def make_policy(
    private_key: Ed25519PrivateKey,
    *,
    version: int = 1,
    allowlist_a: list[str] | None = None,
    allowlist_b: list[str] | None = None,
) -> EgressPolicy:
    unsigned = EgressPolicy(
        policy_id=uuid.uuid4(),
        engagement_id=ENG,
        policy_version=version,
        created_at=NOW,
        expires_at=NOW + dt.timedelta(hours=4),
        status=PolicyStatus.ACTIVE,
        allowlist_a=allowlist_a if allowlist_a is not None else ["example.com"],
        allowlist_b=allowlist_b if allowlist_b is not None else list(OSINT_B),
        metadata=PolicyMetadata(generator="gateway:egress-policy-generator:v1"),
        provenance=f"gateway:egress-policy-generator:v1:engagement:{ENG}",
        scope_hash=compute_scope_hash(SCOPE),
        fencing_epoch=7,  # R2-B : ancre d'autorité requise par le watcher
    )
    return sign_policy(unsigned, private_key)


def server_lines(fragment: str) -> list[str]:
    return [line for line in fragment.splitlines() if line.startswith("server=")]


def servers_for(fragment: str) -> dict[str, str]:
    result: dict[str, str] = {}
    for line in server_lines(fragment):
        match = _SERVER_LINE_RE.match(line)
        assert match is not None, f"ligne server= mal formée : {line!r}"
        result[match.group(1)] = match.group(2)
    return result


# ------------------------------------------------- 1/2/3 : A∪B, hors politique


def test_fragment_resolves_names_from_a(private_key: Ed25519PrivateKey) -> None:
    """Scénario 1 : un nom présent en A reçoit sa ligne server= vers l'amont."""
    policy = make_policy(private_key, allowlist_a=["api.example.com", "example.com"])
    fragment = write_dnsmasq_fragment(policy, upstream="9.9.9.9")
    servers = servers_for(fragment)
    assert servers["api.example.com"] == "9.9.9.9"
    assert servers["example.com"] == "9.9.9.9"


def test_fragment_resolves_names_from_b(private_key: Ed25519PrivateKey) -> None:
    """Scénario 2 : un nom présent en B (OSINT) reçoit sa ligne server=.

    Le filtrage DNS est l'union A∪B (décision PRE §7.2, reprise DEC-012) :
    la séparation A/B reste sémantique au niveau du modèle et de nginx.
    """
    policy = make_policy(private_key, allowlist_a=["example.com"])
    fragment = write_dnsmasq_fragment(policy, upstream="9.9.9.9")
    servers = servers_for(fragment)
    for name in OSINT_B:
        assert servers[name] == "9.9.9.9"


def test_fragment_has_no_line_for_names_outside_policy(
    private_key: Ed25519PrivateKey,
) -> None:
    """Scénario 3 : aucun nom hors A∪B ne reçoit de ligne (=> REFUSED côté dnsmasq)."""
    policy = make_policy(private_key, allowlist_a=["example.com"])
    fragment = write_dnsmasq_fragment(policy, upstream="9.9.9.9")
    servers = servers_for(fragment)
    for outside in ("evil.example.com", "blocked.example.org", "example.org", "1.1.1.1"):
        assert outside not in servers
    assert set(servers) == {"example.com", *OSINT_B}


# ------------------------------------------------------------- 4 : séparation A/B


def test_model_rejects_entry_present_in_both_a_and_b(
    private_key: Ed25519PrivateKey,
) -> None:
    """Scénario 4 : la séparation A/B est refusée dès le modèle (jamais fusionnée)."""
    unsigned = EgressPolicy(
        policy_id=uuid.uuid4(),
        engagement_id=ENG,
        policy_version=1,
        created_at=NOW,
        expires_at=NOW + dt.timedelta(hours=4),
        status=PolicyStatus.ACTIVE,
        allowlist_a=["example.com"],
        allowlist_b=["example.com"],
        metadata=PolicyMetadata(generator="gateway:egress-policy-generator:v1"),
        provenance=f"gateway:egress-policy-generator:v1:engagement:{ENG}",
        scope_hash=compute_scope_hash(SCOPE),
        fencing_epoch=7,  # R2-B : ancre d'autorité requise par le watcher
    )
    with pytest.raises(EgressPolicyError, match="A et en B"):
        validate_policy(
            sign_policy(unsigned, private_key),
            scope_rules=SCOPE,
            approved_osint_sources=OSINT_B,
            now=NOW,
            public_key=private_key.public_key(),
        )


def test_model_rejects_wildcard_in_b(private_key: Ed25519PrivateKey) -> None:
    """Scénario 4 (suite) : B est passif et précis — aucun wildcard en B."""
    with pytest.raises(ValueError):
        normalize_domain("*.api.hackertarget.com", allow_wildcard=False)
    unsigned = EgressPolicy(
        policy_id=uuid.uuid4(),
        engagement_id=ENG,
        policy_version=1,
        created_at=NOW,
        expires_at=NOW + dt.timedelta(hours=4),
        status=PolicyStatus.ACTIVE,
        allowlist_a=["example.com"],
        allowlist_b=["api.hackertarget.com"],
        metadata=PolicyMetadata(generator="gateway:egress-policy-generator:v1"),
        provenance=f"gateway:egress-policy-generator:v1:engagement:{ENG}",
        scope_hash=compute_scope_hash(SCOPE),
        fencing_epoch=7,  # R2-B : ancre d'autorité requise par le watcher
    )
    validate_policy(
        sign_policy(unsigned, private_key),
        scope_rules=SCOPE,
        approved_osint_sources=OSINT_B,
        now=NOW,
        public_key=private_key.public_key(),
    )


def test_fragment_union_is_deduplicated(private_key: Ed25519PrivateKey) -> None:
    """Scénario 4 (suite) : l'union A∪B du fragment est sans doublon, triée."""
    policy = make_policy(
        private_key,
        allowlist_a=["example.com", "api.example.com"],
        allowlist_b=["rapiddns.io"],
    )
    fragment = write_dnsmasq_fragment(policy, upstream="9.9.9.9")
    lines = server_lines(fragment)
    assert len(lines) == len(set(lines)) == 3
    assert lines == sorted(lines)


def test_fragment_deduplicates_wildcard_and_base_name(
    private_key: Ed25519PrivateKey,
) -> None:
    """`*.d` et `d` dans la même politique : une seule ligne server=/d/.

    Le mapping dnsmasq d'un wildcard (`*.d` → `/d/`, couvre `d` et ses
    sous-domaines) peut collide avec une entrée pleine `d` : l'union est
    calculée sur les noms dnsmasq effectifs pour ne jamais émettre de
    doublon.
    """
    policy = make_policy(private_key, allowlist_a=["*.wild.example", "wild.example"])
    fragment = write_dnsmasq_fragment(policy, upstream="9.9.9.9")
    lines = server_lines(fragment)
    assert lines.count("server=/wild.example/9.9.9.9") == 1
    assert "server=/*.wild.example/9.9.9.9" not in fragment


# ---------------------------------------------------------- 5 : normalisation


def test_fragment_uses_normalized_names(private_key: Ed25519PrivateKey) -> None:
    """Scénario 5 : casse, point final, espaces et IDN normalisés par le modèle."""
    policy = make_policy(private_key, allowlist_a=["  Example.COM.  ", "*.Wild.Example "])
    assert policy.allowlist_a == ["*.wild.example", "example.com"]
    fragment = write_dnsmasq_fragment(policy, upstream="9.9.9.9")
    servers = servers_for(fragment)
    assert "example.com" in servers
    assert "wild.example" in servers
    for line in server_lines(fragment):
        assert line == line.lower()
        assert " " not in line.split("=", 1)[1]


def test_idn_normalized_to_punycode_in_fragment(private_key: Ed25519PrivateKey) -> None:
    """Scénario 5 (suite) : un nom IDN devient punycode dans le fragment."""
    policy = make_policy(private_key, allowlist_a=["café.example"])
    assert policy.allowlist_a == ["xn--caf-dma.example"]
    fragment = write_dnsmasq_fragment(policy, upstream="9.9.9.9")
    assert "server=/xn--caf-dma.example/9.9.9.9" in fragment


def test_malformed_names_never_reach_the_fragment() -> None:
    """Scénario 5 (suite) : les formes invalides sont refusées à la normalisation."""
    for bad in ("", "   ", "http://example.com", "example.com/path", "a.*.example.com",
                "*.a.*.example.com", "*example.com", "exa mple.com", "example..com"):
        with pytest.raises(ValueError):
            normalize_domain(bad, allow_wildcard=True)


# -------------------------------------------------------------- 6 : wildcards


def test_wildcard_in_a_maps_to_base_domain_line(private_key: Ed25519PrivateKey) -> None:
    """Scénario 6 : `*.d` en A devient `server=/d/` (d + sous-domaines côté dnsmasq)."""
    policy = make_policy(private_key, allowlist_a=["*.wild.example"])
    fragment = write_dnsmasq_fragment(policy, upstream="9.9.9.9")
    assert "server=/wild.example/9.9.9.9" in server_lines(fragment)
    assert not any(line.startswith("server=/*.") for line in server_lines(fragment))


def test_wildcard_outside_scope_is_rejected_before_the_fragment(
    private_key: Ed25519PrivateKey,
) -> None:
    """Scénario 6 : un wildcard hors scope ne survit jamais jusqu'au fragment.

    La politique activable est signée et validée A ⊆ scope (validate_policy) ;
    ici un wildcard hors scope fait échec la validation avant publication.
    """
    unsigned = EgressPolicy(
        policy_id=uuid.uuid4(),
        engagement_id=ENG,
        policy_version=1,
        created_at=NOW,
        expires_at=NOW + dt.timedelta(hours=4),
        status=PolicyStatus.ACTIVE,
        allowlist_a=["*.outside-scope.test"],
        allowlist_b=list(OSINT_B),
        metadata=PolicyMetadata(generator="gateway:egress-policy-generator:v1"),
        provenance=f"gateway:egress-policy-generator:v1:engagement:{ENG}",
        scope_hash=compute_scope_hash(SCOPE),
        fencing_epoch=7,  # R2-B : ancre d'autorité requise par le watcher
    )
    with pytest.raises(EgressPolicyError, match="hors scope"):
        validate_policy(
            sign_policy(unsigned, private_key),
            scope_rules=SCOPE,
            approved_osint_sources=OSINT_B,
            now=NOW,
            public_key=private_key.public_key(),
        )


# ------------------------------------- 7/8/9 : chaînes CNAME (prémisses unitaires)


def test_cname_chain_fully_authorized_has_a_line_per_hop(
    private_key: Ed25519PrivateKey,
) -> None:
    """Scénario 7 (prémisse unitaire) : chaque saut d'une chaîne entièrement
    autorisée porte sa propre ligne server= — condition nécessaire au
    suivi de chaîne par dnsmasq (le comportement réel est prouvé au runtime)."""
    policy = make_policy(
        private_key,
        allowlist_a=["chain.test", "target.test"],
        allowlist_b=list(OSINT_B),
    )
    fragment = write_dnsmasq_fragment(policy, upstream="9.9.9.9")
    servers = servers_for(fragment)
    assert servers["chain.test"] == "9.9.9.9"
    assert servers["target.test"] == "9.9.9.9"


def test_cname_target_outside_policy_has_no_line(
    private_key: Ed25519PrivateKey,
) -> None:
    """Scénario 8 (prémisse unitaire) : une cible de CNAME hors A∪B n'a aucune
    ligne — dnsmasq n'a alors aucun serveur à interroger à ce saut
    (`no-resolv`) ; le REFUSED effectif du deuxième saut est prouvé au runtime."""
    policy = make_policy(
        private_key,
        allowlist_a=["chain.test"],
        allowlist_b=list(OSINT_B),
    )
    fragment = write_dnsmasq_fragment(policy, upstream="9.9.9.9")
    servers = servers_for(fragment)
    assert "chain.test" in servers
    assert "outside.test" not in servers


def test_fragment_lines_are_well_formed(private_key: Ed25519PrivateKey) -> None:
    """Scénario 9 (garde unitaire) : toutes les lignes du fragment respectent
    la grammaire attendue ; aucun joker ni ligne de serveur par défaut.
    Le comportement dnsmasq sur CNAME circulaire/invalide est prouvé au runtime."""
    policy = make_policy(
        private_key,
        allowlist_a=["chain.test", "*.wild.example", "target.test"],
        allowlist_b=list(OSINT_B),
    )
    fragment = write_dnsmasq_fragment(policy, upstream="9.9.9.9", rebind_ok=("target.test",))
    allowed_prefixes = ("bogus-priv", "stop-dns-rebind", "rebind-domain-ok=/", "server=/")
    for line in fragment.splitlines():
        assert line.startswith(allowed_prefixes), f"ligne inattendue : {line!r}"
        if line.startswith("server="):
            assert _SERVER_LINE_RE.match(line) is not None


# --------------------------------------- 10 : pas de résolution générale en mode dynamique


def test_fragment_never_defines_a_default_resolver(
    private_key: Ed25519PrivateKey,
) -> None:
    """Scénario 10 : aucune ligne `server=` sans domaine (résolveur par défaut)."""
    policy = make_policy(private_key)
    fragment = write_dnsmasq_fragment(policy, upstream="9.9.9.9")
    for line in server_lines(fragment):
        assert _SERVER_LINE_RE.match(line) is not None
    assert "server=9.9.9.9" not in fragment
    assert "server=/.//" not in fragment


def test_empty_policy_fragment_denies_everything(private_key: Ed25519PrivateKey) -> None:
    """Scénario 10 : politique absente (désactivation/révocation) => zéro ligne
    server= : dnsmasq sans fragment résout rien (deny par défaut)."""
    fragment = write_dnsmasq_fragment(None, upstream="9.9.9.9")
    assert server_lines(fragment) == []
    assert "bogus-priv" in fragment and "stop-dns-rebind" in fragment


def test_dynamic_dnsmasq_conf_has_no_default_server() -> None:
    """Scénario 10 : la conf dnsmasq du mode dynamique conserve `no-resolv`
    et ne définit aucun serveur par défaut (régression de configuration)."""
    assert DNS_DYNAMIC_CONF.is_file(), "dnsmasq-dynamic.conf introuvable au dépôt"
    content = DNS_DYNAMIC_CONF.read_text(encoding="utf-8")
    assert "no-resolv" in content
    for line in content.splitlines():
        stripped = line.strip()
        if stripped.startswith("#"):
            continue
        assert not stripped.startswith("server="), (
            f"serveur par défaut interdit dans dnsmasq-dynamic.conf : {stripped!r}"
        )


def test_fragment_generation_is_deterministic(private_key: Ed25519PrivateKey) -> None:
    """Déterminisme : deux générations depuis la même politique sont identiques
    (exigence cadrage B5.2.3.1, tests unitaires)."""
    policy = make_policy(
        private_key,
        allowlist_a=["zebra.example", "apple.example", "*.wild.example"],
        allowlist_b=["zeta.org", "alpha.org"],
    )
    first = write_dnsmasq_fragment(policy, upstream="9.9.9.9")
    second = write_dnsmasq_fragment(policy, upstream="9.9.9.9")
    assert first == second
    names = [servers_for(first)[name] for name in servers_for(first)]
    assert names  # non vide
    domains = list(servers_for(first))
    assert domains == sorted(domains)


# ------------------------------------- watcher : politique invalide => rien n'est activé


async def _publish(
    policy_dir: pathlib.Path, private_key: Ed25519PrivateKey, policy: EgressPolicy
) -> None:
    publisher = EgressPolicyPublisher(policy_dir, public_key=private_key.public_key())
    await publisher.publish(
        policy, scope_rules=SCOPE, approved_osint_sources=OSINT_B, now=NOW
    )


def _write_current_file(
    tmp_path: pathlib.Path, policy: EgressPolicy, *, version_name: str | None = None
) -> None:
    eng_dir = tmp_path / "policy" / str(policy.engagement_id)
    eng_dir.mkdir(parents=True, exist_ok=True)
    target_name = version_name or f"v{policy.policy_version}.yaml"
    (eng_dir / target_name).write_text(
        policy.model_dump_json(indent=2) + "\n", encoding="utf-8"
    )
    current = eng_dir / "current"
    if current.exists() or current.is_symlink():
        current.unlink()
    os.symlink(target_name, current)


async def test_invalid_policy_is_rejected_without_activating(
    tmp_path: pathlib.Path, private_key: Ed25519PrivateKey
) -> None:
    """Cadrage B5.2.3.1 (unitaire) : une politique invalide (signature falsifiée)
    est rejetée ; aucune activation n'est déclenchée (donc aucun fragment
    régénéré) et la politique active valide est préservée."""
    activated: list[EgressPolicy | None] = []
    watcher = EgressPolicyWatcher(
        tmp_path / "policy",
        tmp_path / "state",
        public_key=private_key.public_key(),
        now_fn=lambda: NOW,
        on_activate=activated.append,
    )
    await _publish(tmp_path / "policy", private_key, make_policy(private_key, version=1))
    assert watcher.scan_once() == ScanOutcome.ACTIVATED
    assert len(activated) == 1

    forged = make_policy(Ed25519PrivateKey.generate(), version=2, allowlist_a=["evil.test"])
    _write_current_file(tmp_path, forged)
    assert watcher.scan_once() == ScanOutcome.REJECTED
    assert len(activated) == 1
    assert watcher.active_policy is not None
    assert watcher.active_policy.policy_version == 1
    assert watcher.active_policy.allowlist_a == ["example.com"]


async def test_expiry_deactivates_and_empties_maps(
    tmp_path: pathlib.Path, private_key: Ed25519PrivateKey
) -> None:
    """Expiration : désactivation (deny) et maps vidées — le fragment régénéré
    depuis cette état ne porterait aucune ligne server= (cf. test vide ci-dessus)."""
    clock = [NOW]
    watcher = EgressPolicyWatcher(
        tmp_path / "policy",
        tmp_path / "state",
        public_key=private_key.public_key(),
        now_fn=lambda: clock[0],
    )
    await _publish(tmp_path / "policy", private_key, make_policy(private_key, version=1))
    assert watcher.scan_once() == ScanOutcome.ACTIVATED
    clock[0] = NOW + dt.timedelta(hours=5)
    assert watcher.scan_once() == ScanOutcome.DEACTIVATED_EXPIRED
    assert watcher.active_policy is None
    assert (tmp_path / "state" / "allowed_hosts.map").read_text(encoding="utf-8") == ""
    assert json.loads(
        (tmp_path / "state" / "active.json").read_text(encoding="utf-8")
    )["engagement_id"] is None
