# Base commune : dépendances Python + code applicatif, PAS d'outil offensif.
# Deux images en découlent (stages `gateway` et `worker`) : même source, mêmes
# dépendances non dupliquées, mais les outils offensifs (subfinder, httpx,
# dig, dnsx — nmap plus tard) ne vivent QUE dans le stage `worker`. La
# gateway est le composant exposé (base + secrets) : elle ne doit contenir
# aucun binaire offensif, même inutilisé.
FROM ghcr.io/astral-sh/uv:python3.12-bookworm-slim AS base
WORKDIR /app
ENV UV_COMPILE_BYTECODE=1 UV_LINK_MODE=copy PATH="/app/.venv/bin:$PATH"
COPY pyproject.toml ./
RUN uv sync --no-dev
COPY app ./app
COPY alembic.ini ./
COPY alembic ./alembic
RUN useradd -m appuser && mkdir -p /data/authorizations && chown -R appuser:appuser /app /data

# Stage `gateway` : API exposée. Aucun outil offensif.
FROM base AS gateway
USER appuser
EXPOSE 8000
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000"]

# Stage `worker` : conteneur sandboxé, sans accès DB/secrets, sortie réseau
# uniquement via le sas d'egress (E3a). Seul endroit où vivent subfinder,
# httpx, dig et dnsx.
FROM base AS worker

# subfinder épinglé (pas "latest") + vérification d'intégrité par sha256.
# Sources OSINT autorisées en aval par l'allowlist B du sas d'egress — voir
# egress-gateway/policy/allowlist-osint.conf pour la correspondance
# source -> endpoint, et app/wrappers/subfinder.py pour la liste imposée via
# `-sources`. Installé via un script Python (stdlib seule, pas d'apt/curl/
# unzip supplémentaires) — voir scripts/install_subfinder.py.
ARG SUBFINDER_VERSION=2.16.0
ARG SUBFINDER_SHA256=1b7f9c608e9a5bd59e609a5e09710d63c5485e92d3d49dc2c16eb4fdbe10cb60
ENV SUBFINDER_VERSION=${SUBFINDER_VERSION} SUBFINDER_SHA256=${SUBFINDER_SHA256}

USER root
COPY scripts/install_subfinder.py /tmp/install_subfinder.py
RUN python3 /tmp/install_subfinder.py && rm /tmp/install_subfinder.py

# httpx épinglé (pas "latest") + vérification d'intégrité par sha256 — même
# patron que subfinder ci-dessus. httpx est du trafic ACTIF (il touche la
# cible in-scope de l'engagement, allowlist A du sas — pas l'allowlist B des
# sources OSINT) : voir app/wrappers/httpx.py et
# egress-gateway/policy/allowlist-target-test.conf.
ARG HTTPX_VERSION=1.12.0
ARG HTTPX_SHA256=9d8439e8b6c9aa7d1e2314817a392e00d5178da3af5652f7475f88868f418f76
ENV HTTPX_VERSION=${HTTPX_VERSION} HTTPX_SHA256=${HTTPX_SHA256}

COPY scripts/install_httpx.py /tmp/install_httpx.py
RUN python3 /tmp/install_httpx.py && rm /tmp/install_httpx.py

# dnsx épinglé (pas "latest") + vérification d'intégrité par sha256 — même
# patron que subfinder/httpx ci-dessus. Résolution DNS utilisée par M1/M2
# (allowlist A∪B du sas d'egress) ; résout exclusivement via le résolveur
# système du worker (10.90.0.2), jamais un résolveur alternatif (DEC-012
# D3/D4) — voir app/wrappers/dns.py et scripts/install_dnsx.py.
ARG DNSX_VERSION=1.3.1
ARG DNSX_SHA256=438b964653056dd51dcfe614b1a16f8bced3cc48a1d27bc07cc6fdf2ef2a9533
ENV DNSX_VERSION=${DNSX_VERSION} DNSX_SHA256=${DNSX_SHA256}

COPY scripts/install_dnsx.py /tmp/install_dnsx.py
RUN python3 /tmp/install_dnsx.py && rm /tmp/install_dnsx.py

# dig (BIND 9 — paquet Debian bookworm `bind9-dnsutils`, suite source bind9,
# livré aussi via le méta-paquet `dnsutils`) épinglé (pas "latest") +
# sha256 des .deb téléchargés vérifiés au build (DEC-012 D3, même exigence
# que subfinder/httpx/dnsx). Les dépendances transitives restantes viennent
# des dépôts Debian signés via apt (modèle Repsign) — voir
# scripts/install_bind9_dnsutils.py pour la provenance complète.
ARG BIND9_DNSUTILS_VERSION=1:9.18.49-1~deb12u3
ARG BIND9_DNSUTILS_SHA256=b233212daebef9f7018c229d69c57973caf60318b92a19383835f651e0bd3944
ARG BIND9_LIBS_VERSION=1:9.18.49-1~deb12u3
ARG BIND9_LIBS_SHA256=3e496836d0e07863551c2d3429d7124c4cf30dec4ef071740b26ce3a428b49da
ARG JEMALLOC_VERSION=5.3.0-1
ARG JEMALLOC_SHA256=a4117c23c5c8acf6c9678a6cb086f000b79476369da7efe8a78a70826956ad3d
ENV BIND9_DNSUTILS_VERSION=${BIND9_DNSUTILS_VERSION} BIND9_DNSUTILS_SHA256=${BIND9_DNSUTILS_SHA256} \
    BIND9_LIBS_VERSION=${BIND9_LIBS_VERSION} BIND9_LIBS_SHA256=${BIND9_LIBS_SHA256} \
    JEMALLOC_VERSION=${JEMALLOC_VERSION} JEMALLOC_SHA256=${JEMALLOC_SHA256}

COPY scripts/install_bind9_dnsutils.py /tmp/install_bind9_dnsutils.py
RUN python3 /tmp/install_bind9_dnsutils.py && rm /tmp/install_bind9_dnsutils.py

# subfinder v2.16.0 refuse de démarrer si son fichier de configuration des
# flags n'existe PAS (il n'utilise pas silencieusement des valeurs par défaut
# — vérifié à l'exécution). Le rootfs du worker est `read_only` et seul /tmp
# (tmpfs) est inscriptible, donc pas d'écriture persistante possible dans
# $HOME : on bake un fichier vide en lecture seule dans l'image et on le
# pointe explicitement via `-config` (app/wrappers/subfinder.py). Aucune clé,
# aucune donnée — juste un fichier qui doit exister.
COPY subfinder/config.yaml /etc/subfinder/config.yaml

# Attend que `worker-netinit` (docker-compose.yml) ait posé la route par
# défaut vers le sas d'egress avant de laisser arq traiter le moindre job —
# voir scripts/wait_for_egress_route.py pour le pourquoi (sinon : jobs
# réseau qui échouent en silence, stdout vide, exit 0).
COPY scripts/wait_for_egress_route.py /app/scripts/wait_for_egress_route.py

# Point d'entrée B5.2.5.1 : `python3 -m app.worker` (ResilientWorker) remplace
# `arq app.worker.WorkerSettings`. Même WorkerSettings, mais le processus
# survit aux pertes Redis et se rétablit automatiquement au lieu de se
# terminer sur la ConnectionError de finalisation (réserve B5.2.1.9 §7 n°2 :
# redémarrage manuel requis). Le fail-closed (job tué, pas d'orphelin) et la
# garde de reprise (pas de reprise réseau aveugle) sont inchangés/créés par
# app/execution/worker_resilience.py.

# /usr/local/bin AVANT le venv : le stub CLI du package Python httpx
# (dans /app/.venv/bin) masquait sinon le binaire Go httpx installé par
# install_httpx.py et tous les jobs httpx échouaient (B5.2.1.8).
ENV PATH=/usr/local/bin:/app/.venv/bin:/usr/local/sbin:/usr/sbin:/usr/bin:/sbin:/bin
USER appuser
# B5.2.5.2 (preuve runtime) : interpréteur du venv EXPLICITE — le PATH du
# stage worker place /usr/local/bin avant /app/.venv/bin (binaire Go httpx),
# donc `python3` nu résout l'interpréteur système, sans `arq`
# (ModuleNotFoundError constaté au rejeu Docker du harnais b5219).
CMD ["sh", "-c", "/app/.venv/bin/python3 /app/scripts/wait_for_egress_route.py && exec /app/.venv/bin/python3 -m app.worker"]
