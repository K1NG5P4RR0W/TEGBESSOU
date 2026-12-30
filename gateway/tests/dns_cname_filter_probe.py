# ruff: noqa: S603, S607, S311, S112, E501
# S603/S607 : argv fixes et contrôlés (dnsmasq résolu par which, aucun input non
#   fiable) ; S311 : identifiant de requête DNS sans exigence cryptographique
#   (amont factice local) ; S112 : le faux amont ignore les paquets malformés ;
#   E501 : lignes de trace volontairement mono-ligne (lecture mécanique).
"""Preuve runtime S6-DNS-REMEDIATION — le filtre DNS Egress devant dnsmasq réel.

Rejoue les scénarios DNS du rapport M4 (``dns_cname_probe_b5231.py``, S1–S11)
**à travers le filtre de réponse** (``app.security.egress_dns_filter``), avec le
même chemin que la production : client -> **filtre** (port client) -> dnsmasq
réel (port interne, fragment ``write_dnsmasq_fragment``) -> amont factice.

Différence d'attendu avec la sonde baseline (préservée telle quelle) :
- **S6** (chaîne complète vers cible hors politique) : la sonde baseline
  ÉCHOUAIT (fuite confirmée — dnsmasq relaie l'adresse). À travers le filtre,
  la réponse est **REFUSED** et **aucune adresse hors politique n'est remise**
  : la fuite est corrigée à la source (DEC-014 OPTION 1).
- **S8** (CNAME seul vers cible hors politique) : le filtre refuse c'est la
  **première** réponse (cible CNAME non autorisée) — renforcement fail-closed
  (la cible non autorisée n'est même plus révélée) ; propriété de sécurité
  conservée (aucune adresse, amont jamais interrogé pour la cible hors
  politique).
- Les cas **autorisés** (S1/S2/S4/S5/S7) continuent de résoudre : aucune
  régression du fonctionnement autorisé.

Cas runtime additionnels : **indisponibilité du résolveur** (dnsmasq arrêté ->
le filtre refuse fail-closed, jamais de silence ni de transfert non filtré).

Niveau de preuve : runtime Docker-équivalent (dnsmasq **réel**, binaire du sas,
vrai chemin DNS UDP) — DISTINCT du unitaire/intégration (DEC-012 D6). Les cas
de troncature/profondeur/incohérence/multi-enregistrements sont couverts au
niveau **unitaire** (``test_egress_dns_filter.py``), pas rejoués ici car dnsmasq
contrôle le format de réponse.

Usage : ``python3 dns_cname_filter_probe.py [--port-base N]``. Sortie 0 iff tous
les scénarios attendus (post-filtre) sont observés.
"""

from __future__ import annotations

import argparse
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
TESTS_DIR = Path(__file__).resolve().parent
if str(TESTS_DIR) not in sys.path:
    sys.path.insert(0, str(TESTS_DIR))

from dns_cname_probe_b5231 import (  # noqa: E402
    A_RECORD,
    AAAA_RECORD,
    IP_OSINT_A,
    IP_OUTSIDE_A,
    IP_TARGET_A,
    FakeUpstream,
    any_ip_in,
    describe,
    dns_query,
    ips_of,
    make_test_policy,
    record,
    resolve_like_stub,
    trace_text,
)
from dns_cname_probe_b5231 import (  # noqa: E402
    RESULTS as _RESULTS,
)

from app.security.egress_dns_filter import DnsFilterProxy, FragmentAuthorizer  # noqa: E402
from app.security.egress_watcher import write_dnsmasq_fragment  # noqa: E402


def main() -> int:
    parser = argparse.ArgumentParser(description="Preuve runtime filtre DNS Egress (S6)")
    parser.add_argument("--port-base", type=int, default=15453)
    args = parser.parse_args()
    filter_port = args.port_base  # client -> filtre
    dnsmasq_port = args.port_base + 1  # filtre -> dnsmasq (interne)
    up_port = args.port_base + 2  # dnsmasq -> amont factice

    dnsmasq_path = shutil.which("dnsmasq")
    if dnsmasq_path is None:
        print("RESULTAT:FAIL dnsmasq introuvable dans PATH", flush=True)
        return 1
    version = subprocess.run(  # noqa: S603
        [dnsmasq_path, "--version"], capture_output=True, text=True, timeout=10, check=False
    )
    print(f"# dnsmasq: {version.stdout.splitlines()[0] if version.stdout else '?'}", flush=True)
    print(f"# ports: filtre={filter_port} dnsmasq={dnsmasq_port} amont={up_port}", flush=True)

    workdir = Path(tempfile.mkdtemp(prefix="dns-s6-filter-"))
    conf_dir = workdir / "conf-dir"
    conf_dir.mkdir()
    upstream = FakeUpstream(up_port)
    upstream.start()

    proc: subprocess.Popen[bytes] | None = None
    proxy: DnsFilterProxy | None = None
    authorizer: FragmentAuthorizer | None = None
    log_file = None
    try:
        # Fragment généré par le code PRODUIT (write_dnsmasq_fragment), amont = faux amont.
        policy = make_test_policy()
        fragment_text = write_dnsmasq_fragment(policy, upstream=f"127.0.0.1#{up_port}")
        fragment_path = conf_dir / "egress.conf"
        fragment_path.write_text(fragment_text, encoding="utf-8")
        print("# fragment (write_dnsmasq_fragment) :", flush=True)
        for line in fragment_text.splitlines():
            print(f"#   {line}", flush=True)

        # Conf dnsmasq (port interne, mimet dnsmasq-dynamic.conf).
        dnsmasq_conf = workdir / "dnsmasq-test.conf"
        dnsmasq_conf.write_text(
            "\n".join(
                [
                    "no-resolv",
                    f"conf-dir={conf_dir}",
                    f"port={dnsmasq_port}",
                    "listen-address=127.0.0.1",
                    "no-negcache",
                    "no-daemon",
                    f"pid-file={workdir / 'dnsmasq.pid'}",
                    "log-queries",
                    f"log-facility={workdir / 'dnsmasq.log'}",
                    "",
                ]
            ),
            encoding="utf-8",
        )
        # Conf lus par l'AUTORISER du filtre (host-record redis = exception interne,
        # miroir de dnsmasq-dynamic.conf de production).
        authorizer_conf = workdir / "authorizer-dynamic.conf"
        authorizer_conf.write_text(
            "no-resolv\nhost-record=redis,10.90.0.3\nport=5353\n", encoding="utf-8"
        )

        log_file = open(workdir / "dnsmasq-stderr.log", "wb")  # noqa: SIM115
        proc = subprocess.Popen(  # noqa: S603
            [dnsmasq_path, "-C", str(dnsmasq_conf)], stdout=log_file, stderr=log_file
        )

        # Attente que dnsmasq (interne) soit prêt : interrogation DIRECTE dnsmasq
        # (hors filtre) — une réponse (même REFUSED) prouve le démarrage.
        deadline = time.time() + 10
        ready = False
        while time.time() < deadline:
            if dns_query(dnsmasq_port, "warmup.example", A_RECORD, timeout=1.0, attempts=1):
                ready = True
                break
            if proc.poll() is not None:
                break
            time.sleep(0.3)
        if not ready:
            record("dnsmasq interne démarré", False, f"exit={proc.poll()}")
            return 1
        record("dnsmasq interne démarré (no-resolv + conf-dir fragment)", True)

        # Filtre devant dnsmasq : authorizer (fragment + conf) + proxy UDP/TCP.
        authorizer = FragmentAuthorizer(fragment_path, authorizer_conf, reload_interval=0.2)
        authorizer.start()
        proxy = DnsFilterProxy(
            listen_host="127.0.0.1",
            listen_port=filter_port,
            dnsmasq_host="127.0.0.1",
            dnsmasq_port=dnsmasq_port,
            authorizer=authorizer,
            upstream_timeout=2.0,
        )
        proxy.start()
        record("filtre DNS démarré devant dnsmasq (UDP+TCP)", True)
        time.sleep(0.3)  # laisse les boucles d'écoute s'établir

        # --- S1/S2 : noms autorisés A et B résolvent (pas de régression) -----
        parsed = dns_query(filter_port, "target.test", A_RECORD)
        record(
            "S1 nom autorisé (A) résout via le filtre",
            parsed is not None and parsed["rcode"] == 0 and ips_of(parsed, A_RECORD) == [IP_TARGET_A],
            describe(parsed),
        )
        parsed = dns_query(filter_port, "osint-b.test", A_RECORD)
        record(
            "S2 nom présent en B (OSINT) résout via le filtre",
            parsed is not None and parsed["rcode"] == 0 and ips_of(parsed, A_RECORD) == [IP_OSINT_A],
            describe(parsed),
        )

        # --- S3 : hors politique REFUSED, amont jamais interrogé -------------
        parsed = dns_query(filter_port, "outside.test", A_RECORD)
        record("S3 nom hors A∪B refusé (REFUSED)", parsed is not None and parsed["rcode"] == 5, describe(parsed))
        parsed = dns_query(filter_port, "never-seen.example", A_RECORD)
        record(
            "S3b nom jamais vu hors politique : REFUSED (pas de repli amont)",
            parsed is not None and parsed["rcode"] == 5,
            describe(parsed),
        )
        record(
            "S3c amont jamais interrogé pour un nom hors politique",
            not upstream.queried("outside.test") and not upstream.queried("never-seen.example"),
            f"queries={upstream.names_queried()}",
        )

        # --- S4 : parité AAAA -------------------------------------------------
        parsed = dns_query(filter_port, "target.test", AAAA_RECORD)
        record(
            "S4 parité AAAA autorisé transféré (résout IPv6)",
            parsed is not None and parsed["rcode"] == 0 and len(ips_of(parsed, AAAA_RECORD)) > 0,
            describe(parsed),
        )
        parsed = dns_query(filter_port, "outside.test", AAAA_RECORD)
        record(
            "S4b parité AAAA hors politique refusé (REFUSED)",
            parsed is not None and parsed["rcode"] == 5,
            describe(parsed),
        )

        # --- S5 : chaîne complète autorisée résout ---------------------------
        parsed = dns_query(filter_port, "chain-full-ok.test", A_RECORD)
        record(
            "S5 chaîne CNAME entièrement autorisée (complète) résout",
            parsed is not None
            and parsed["rcode"] == 0
            and ips_of(parsed, A_RECORD) == [IP_TARGET_A],
            describe(parsed),
        )

        # --- S6 : LE CŒUR — chaîne complète vers cible HORS politique --------
        # Baseline (sonde sans filtre) : FUITE (dnsmasq relaie l'adresse).
        # Attendu à travers le filtre : REFUSED, AUCUNE adresse hors politique.
        parsed = dns_query(filter_port, "chain-full-bad.test", A_RECORD)
        leaked = ips_of(parsed, A_RECORD)
        record(
            "S6 chaîne complète vers hors politique : REFUSÉ par le filtre, aucune adresse remise",
            parsed is not None and parsed["rcode"] == 5 and IP_OUTSIDE_A not in leaked and not leaked,
            describe(parsed),
        )
        if parsed is not None and parsed["rcode"] == 5 and not leaked:
            print(
                "[OBS] S6 CORRIGÉ : le filtre refuse la réponse (cible CNAME hors "
                "politique) — aucune adresse hors politique ne parvient au client "
                "(contrairement à la sonde baseline).",
                flush=True,
            )

        # --- S7 : CNAME seul vers cible autorisée (suivi client) -------------
        result = resolve_like_stub(filter_port, "chain-ok.test", A_RECORD)
        record(
            "S7 CNAME seul autorisé : chaîne suivie, cible autorisée résolue",
            result["final"] is not None and result["final"]["rcode"] == 0,
            trace_text(result),
        )
        record(
            "S7b suivi borné : aucune adresse hors politique sur toute la chaîne",
            not any_ip_in(result, A_RECORD) or all(ip == IP_TARGET_A for ip in any_ip_in(result, A_RECORD)),
            trace_text(result),
        )

        # --- S8 : CNAME seul vers cible HORS politique -----------------------
        # Attendu à travers le filtre : REFUSÉ dès la première réponse (cible
        # CNAME non autorisée) — renforcement fail-closed ; aucune adresse,
        # amont jamais interrogé pour la cible hors politique.
        result = resolve_like_stub(filter_port, "chain-bad.test", A_RECORD)
        record(
            "S8 CNAME seul vers hors politique : REFUSÉ par le filtre, aucune adresse",
            not any_ip_in(result, A_RECORD) and result["refused_at"] is not None,
            trace_text(result),
        )
        record(
            "S8b amont JAMAIS interrogé directement pour la cible hors politique",
            not upstream.queried("outside.test"),
            f"queries={upstream.names_queried()}",
        )
        print(f"[OBS] S8 (filtre) : {trace_text(result)}", flush=True)

        # --- S9 : CNAME circulaire borné, aucune résolution ------------------
        result = resolve_like_stub(filter_port, "loop-a.test", A_RECORD)
        final = result["final"]
        bounded = result["exhausted"] or (
            final is not None
            and (final["rcode"] in (2, 3, 5) or (final["rcode"] == 0 and not ips_of(final, A_RECORD)))
        )
        record("S9 CNAME circulaire : échec borné, aucune résolution", bounded, trace_text(result))

        # --- Cas runtime additionnel : indisponibilité du résolveur ----------
        # dnsmasq arrêté -> le filtre doit REFUSER fail-closed (jamais de silence,
        # jamais de transfert non filtré).
        if proc is not None:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
            time.sleep(0.5)
            parsed = dns_query(filter_port, "target.test", A_RECORD, timeout=3.0, attempts=1)
            record(
                "S-RésolveurIndispo : dnsmasq arrêté -> filtre REFUSED fail-closed",
                parsed is not None and parsed["rcode"] == 5,
                describe(parsed),
            )
            proc = None  # évite un second terminate au cleanup

        # --- Bilan ------------------------------------------------------------
        print(f"# stats filtre: {proxy.stats if proxy else '?'}", flush=True)
        failures = [name for name, ok, _ in _RESULTS if not ok]
        print(f"# total={len(_RESULTS)} pass={len(_RESULTS) - len(failures)} fail={len(failures)}", flush=True)
        if failures:
            print(f"# échecs: {failures}", flush=True)
            return 1
        print("# RESULTAT:OK tous les scénarios (post-filtre) observés — S6 corrigé", flush=True)
        return 0
    finally:
        if proxy is not None:
            proxy.stop()
        if authorizer is not None:
            authorizer.stop()
        if proc is not None:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
        upstream.stop()
        if log_file is not None:
            log_file.close()


if __name__ == "__main__":
    raise SystemExit(main())
