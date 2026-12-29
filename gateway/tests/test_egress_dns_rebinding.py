"""B5.2.3.2 — Régression du contrat D2 : réponses IP privées et rebinding.

Niveau **unitaire** (logique pure) : invariants du fragment dnsmasq généré
par ``write_dnsmasq_fragment`` — présence permanente de ``bogus-priv`` +
``stop-dns-rebind``, exemptions ``rebind-domain-ok`` strictement issues de
la configuration du sas (jamais de la politique), absence d'exemption par
défaut, déterminisme, et régression de la configuration dynamique
(enregistrement interne explicite unique, aucun autre enregistrement
interne).

Le comportement RÉEL de dnsmasq (rejet des réponses à adresses privées,
motif rebinding à TTL court, CNAME vers IP privée, exemption d'alias de
test) est prouvé au niveau runtime par ``dns_rebind_probe_b5232.py``
(dnsmasq réel — binaire du sas dans le conteneur — + faux amont contrôlé)
et par la stack Docker live. Ces tests unitaires ne démontrent pas ce
comportement (DEC-012, D6 : aucun niveau ne vaut pour les autres).

Frontière assumée (DEC-011 / DEC-012 §7) : le générateur recopie
``EGRESS_DNS_REBIND_OK`` tel quel, sans validation — la garde de production
contre une valeur dangereuse est la tâche B5.2.5.3, explicitement hors de
périmètre ici ; les tests ci-dessous documentent le contrat existant, sans
l'élargir ni le restreindre.
"""

from __future__ import annotations

import datetime as dt
import pathlib
import uuid

import pytest

from app.security.egress_policy import EgressPolicy, PolicyMetadata, PolicyStatus
from app.security.egress_watcher import write_dnsmasq_fragment

REPO_ROOT = pathlib.Path(__file__).resolve().parents[2]
DNS_DYNAMIC_CONF = REPO_ROOT / "egress-gateway" / "dnsmasq-dynamic.conf"

NOW = dt.datetime(2026, 12, 26, 10, 0, tzinfo=dt.UTC)


def make_policy(allowlist_a: list[str] | None = None) -> EgressPolicy:
    return EgressPolicy(
        policy_id=uuid.uuid4(),
        engagement_id=uuid.UUID("55555555-5555-4555-8555-555555555555"),
        policy_version=1,
        created_at=NOW,
        expires_at=NOW + dt.timedelta(hours=4),
        status=PolicyStatus.ACTIVE,
        allowlist_a=allowlist_a if allowlist_a is not None else ["example.com"],
        allowlist_b=["api.hackertarget.com"],
        metadata=PolicyMetadata(generator="gateway:egress-policy-generator:v1"),
        provenance="gateway:egress-policy-generator:v1:engagement:55555555",
        scope_hash="0" * 64,
    )


def lines(fragment: str) -> list[str]:
    return fragment.splitlines()


def rebind_lines(fragment: str) -> list[str]:
    return [line for line in lines(fragment) if line.startswith("rebind-domain-ok")]


# --------------------------------------------- D2 : garde permanente du fragment


def test_fragment_always_hardened_against_private_responses() -> None:
    """Cadrage B5.2.3.2 : le fragment contient toujours bogus-priv +
    stop-dns-rebind — avec politique, sans politique (deny), quel que soit
    l'amont. La protection D2 ne dépend jamais de l'état de la politique."""
    for policy in (make_policy(), None):
        fragment = write_dnsmasq_fragment(policy, upstream="9.9.9.9")
        assert lines(fragment)[:2] == ["bogus-priv", "stop-dns-rebind"], fragment
    assert "rebind-localhost-ok" not in write_dnsmasq_fragment(make_policy())


def test_no_rebind_exemption_by_default() -> None:
    """T13 (unitaire) : EGRESS_DNS_REBIND_OK vide (défaut production) ⇒
    aucune ligne rebind-domain-ok — comportement strict D2."""
    fragment = write_dnsmasq_fragment(make_policy(), upstream="9.9.9.9", rebind_ok=())
    assert rebind_lines(fragment) == []
    assert "rebind-domain-ok" not in fragment


@pytest.mark.parametrize(
    "aliases",
    [
        ("target.test",),
        ("target.test", "other.test"),
        ("a.test", "b.test", "c.test"),
    ],
)
def test_exemptions_strictly_limited_to_configured_aliases(aliases: tuple[str, ...]) -> None:
    """T14 (unitaire) : une ligne rebind-domain-ok par alias configuré,
    strictement dans l'ordre fourni, rien d'autre."""
    fragment = write_dnsmasq_fragment(make_policy(), upstream="9.9.9.9", rebind_ok=aliases)
    assert rebind_lines(fragment) == [f"rebind-domain-ok=/{alias}/" for alias in aliases]


def test_exemption_never_derives_from_the_policy() -> None:
    """La politique ne produit jamais d'exemption : sans configuration du
    sas, un nom de politique résolvant vers une IP privée reste refusé
    (le fragment ne porte aucune exemption) ; avec exemption configurée,
    celle-ci vaut même si le nom n'a pas de ligne server= (sans effet de
    résolution — rien à exempter)."""
    policy = make_policy(allowlist_a=["target.test"])
    strict = write_dnsmasq_fragment(policy, upstream="9.9.9.9", rebind_ok=())
    assert "server=/target.test/9.9.9.9" in strict
    assert rebind_lines(strict) == []
    exempted = write_dnsmasq_fragment(
        make_policy(allowlist_a=["example.com"]), upstream="9.9.9.9", rebind_ok=("target.test",)
    )
    assert rebind_lines(exempted) == ["rebind-domain-ok=/target.test/"]
    assert "server=/target.test/" not in exempted


def test_rebind_entries_are_copied_verbatim_without_validation() -> None:
    """Frontière documentée (B5.2.5.3) : le générateur recopie les entrées
    telles quelles — aucune validation de forme. Une entrée malformée ne
    élargit pas l'accès (run D de dns_rebind_probe_b5232.py : dnsmasq l'ignore,
    réponses privées toujours refusées) ; une valeur dangereuse syntactiquement
    valide relève de la garde de production B5.2.5.3 (DEC-011), pas d'ici."""
    fragment = write_dnsmasq_fragment(
        make_policy(), upstream="9.9.9.9", rebind_ok=("bad domain with space",)
    )
    assert rebind_lines(fragment) == ["rebind-domain-ok=/bad domain with space/"]


def test_fragment_structure_and_determinism() -> None:
    """Structure stable et déterminisme : garde D2 en tête, exemptions
    ensuite, lignes server= triées ; deux générations identiques."""
    policy = make_policy(allowlist_a=["zebra.example", "apple.example"])
    first = write_dnsmasq_fragment(policy, upstream="9.9.9.9", rebind_ok=("target.test",))
    second = write_dnsmasq_fragment(policy, upstream="9.9.9.9", rebind_ok=("target.test",))
    assert first == second
    all_lines = lines(first)
    assert all_lines[0] == "bogus-priv"
    assert all_lines[1] == "stop-dns-rebind"
    assert all_lines[2] == "rebind-domain-ok=/target.test/"
    server_lines = [line for line in all_lines if line.startswith("server=/")]
    assert server_lines == sorted(server_lines)
    assert server_lines == [
        "server=/api.hackertarget.com/9.9.9.9",
        "server=/apple.example/9.9.9.9",
        "server=/zebra.example/9.9.9.9",
    ]


# ------------------------------ régression configuration : exception interne D2


def test_dynamic_conf_has_single_explicit_internal_record() -> None:
    """D2 : le seul enregistrement interne explicite autorisé est
    host-record=redis (flux file de jobs) ; aucune autre ligne host-record
    ne doit apparaître dans la configuration dynamique."""
    content = DNS_DYNAMIC_CONF.read_text(encoding="utf-8")
    host_records = [
        line.strip() for line in content.splitlines() if line.strip().startswith("host-record=")
    ]
    assert host_records == ["host-record=redis,10.90.0.3"]
