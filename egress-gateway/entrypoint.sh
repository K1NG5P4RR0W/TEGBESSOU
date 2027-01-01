#!/bin/bash
# Point d'entrée de la passerelle d'egress.
#
# 1. Génère les maps nginx (Host / SNI) depuis la politique montée.
# 2. Charge le ruleset nftables (deny-par-défaut + redirections locales).
# 3. Démarre dnsmasq (résolveur contrôlé), nginx (filtrage Host/SNI) et
#    ulogd (journalisation des refus), capabilities Linux minimales (voir
#    §3 plus bas), et fusionne leurs logs sur stdout pour `docker compose logs`.
set -euo pipefail

: "${WORKER_NET_SUBNET:?WORKER_NET_SUBNET requis}"
: "${EGRESS_POLICY_FILE:=/etc/egress/policy/allowlist-test.conf}"

# --- 0. Garde de production EGRESS_DNS_REBIND_OK (B5.2.5.3, fail-closed) -----
# AVANT tout démarrage (nftables, nginx, dnsmasq, watcher) : une valeur non
# vide de EGRESS_DNS_REBIND_OK hors environnement de test explicite arrête
# le conteneur. Classification : EGRESS_ENVIRONMENT absent ⇒ production
# (défaut sûr) ; valeur hors {production,development,test} ⇒ arrêt. En
# environnement test, la validation stricte des alias (nom DNS sous .test)
# reste assurée par le watcher au démarrage et à chaque activation
# (gateway/app/security/egress_watcher.py: rebind_ok_from_environ) — cette
# garde shell est la première ligne, pas la seule.
_EGRESS_ENV="${EGRESS_ENVIRONMENT:-production}"
case "${_EGRESS_ENV}" in
    production|development|test) ;;
    *)
        echo "[egress-gateway] REFUS fail-closed : EGRESS_ENVIRONMENT invalide (${_EGRESS_ENV}) — attendu : production, development ou test." >&2
        exit 1
        ;;
esac
if [ -n "${EGRESS_DNS_REBIND_OK:-}" ] && [ "${_EGRESS_ENV}" != "test" ]; then
    echo "[egress-gateway] REFUS fail-closed : EGRESS_DNS_REBIND_OK non vide hors environnement de test explicite (EGRESS_ENVIRONMENT=${_EGRESS_ENV}). Vider la variable en production (garde B5.2.5.3)." >&2
    exit 1
fi

# --- 0b. Garde canonique EGRESS_DYNAMIC (P1a.5.2-S5, R3) ----------------------
# Convention commune Gateway/Egress : seules les valeurs canoniques "0"
# (statique, défaut sûr si absente) et "1" (dynamique) sont admises. Toute
# autre valeur ("true", "false", "yes", chaîne vide, inconnue) est REFUSÉE
# au démarrage plutôt que silencieusement interprétée — le parsing booléen
# de la Gateway acceptait des représentations que ce sas traitait comme
# statique. Le `:-` est volontairement absent : une variable présente mais
# vide doit être rejetée, pas convertie en défaut.
# --- EGRESS_DYNAMIC canonical guard BEGIN ---
_EGRESS_DYNAMIC="${EGRESS_DYNAMIC-0}"
case "${_EGRESS_DYNAMIC}" in
    0|1) ;;
    *)
        echo "[egress-gateway] REFUS fail-closed : EGRESS_DYNAMIC invalide (${EGRESS_DYNAMIC-<absente>}) — valeurs canoniques admises : '0' (statique) ou '1' (dynamique), absente = '0'." >&2
        exit 1
        ;;
esac
# --- EGRESS_DYNAMIC canonical guard END ---

mkdir -p /var/log/egress /etc/nginx/generated

# --- 1. Génération des maps nginx depuis la politique -----------------------
# Le worker n'a ni accès réseau ni accès disque à ce fichier : c'est la
# passerelle (et elle seule) qui lit la politique et matérialise les règles.
#
# EGRESS_POLICY_FILE peut lister PLUSIEURS fichiers séparés par ':' (chaque
# fichier reste une allowlist statique, versionnée, revue séparément) : c'est
# ainsi que l'allowlist B (OSINT, subfinder) et l'allowlist A (cible in-scope,
# httpx) sont chargées ENSEMBLE dans ce sas unique — union des hôtes, mais
# toujours deny-par-défaut pour tout le reste (voir docs/E3_EGRESS_DESIGN.md
# §6 et egress-gateway/README.md pour la limite : une seule politique pour
# tout le stack, pas encore une par engagement — génération dynamique = B5).
: > /etc/nginx/generated/allowed_hosts.map
: > /etc/nginx/generated/allowed_tls_upstreams.map
# Mode dynamique (DEC-010) : AUCUNE allowlist statique au démarrage — les
# maps restent vides (deny) jusqu'à l'activation, par le watcher, d'une
# politique signée de l'engagement détenteur du verrou. Charger ici les
# fichiers statiques ouvrirait une fenêtre permissive avant activation.
if [ "${_EGRESS_DYNAMIC}" != "1" ]; then
IFS=':' read -ra _policy_files <<< "$EGRESS_POLICY_FILE"
for _policy_file in "${_policy_files[@]}"; do
    while IFS= read -r host; do
        host="${host%%#*}"
        host="$(echo -n "$host" | tr -d '[:space:]')"
        [ -z "$host" ] && continue
        echo "${host} 1;" >> /etc/nginx/generated/allowed_hosts.map
        echo "${host} ${host}:443;" >> /etc/nginx/generated/allowed_tls_upstreams.map
    done < "$_policy_file"
done
fi

echo "[egress-gateway] politique chargée depuis ${EGRESS_POLICY_FILE} :"
sed 's/^/[egress-gateway]   allow /' /etc/nginx/generated/allowed_hosts.map

# --- 2. Ruleset nftables -----------------------------------------------------
sed "s#\$WORKER_NET_SUBNET#${WORKER_NET_SUBNET}#g" /etc/egress/nftables.conf > /tmp/nftables.rendered.conf
nft -f /tmp/nftables.rendered.conf
echo "[egress-gateway] nftables chargé (deny-par-défaut sur forward)."

# --- 3. Démarrage des services (non-root) -----------------------------------
nginx -t -c /etc/egress/nginx.conf

# nginx/dnsmasq/ulogd tournent tous les trois avec les MÊMES capabilities
# Linux que le conteneur (cap_drop: ALL + cap_add: NET_ADMIN, NET_RAW —
# voir docker-compose.yml) : ulogd a besoin de NET_ADMIN pour lire le socket
# NFLOG, ce qui empêche de les faire tourner sous un UID non privilégié sans
# capabilities ambiantes. La frontière de sécurité est la capability Linux,
# pas l'UID : aucune autre capability que NET_ADMIN/NET_RAW n'est présente.
# Mode dynamique (B5.2.1.8) : conf sans serveur par défaut + fragment du
# watcher ; dnsmasq est supervisé en boucle pour relire le fragment à
# chaque activation (le watcher tue le pid dnsmasq, la boucle redémarre).
DNSMASQ_CONF=/etc/egress/dnsmasq.conf
if [ "${_EGRESS_DYNAMIC}" = "1" ]; then
    DNSMASQ_CONF=/etc/egress/dnsmasq-dynamic.conf
fi
mkdir -p /etc/dnsmasq.d
(
    while true; do
        _dnsmasq_rc=0
        dnsmasq -C "$DNSMASQ_CONF" || _dnsmasq_rc=$?
        if [ "$_dnsmasq_rc" -ne 0 ]; then
            echo "[egress-gateway] dnsmasq arrêté (code $_dnsmasq_rc), redémarrage." >&2
        fi
        sleep 0.2
    done
) &
DNSMASQ_PID=$!

# Filtre de réponse DNS (S6-DNS-REMEDIATION, DEC-014) : en mode dynamique
# uniquement, il s'interpose entre le worker (nftables redirige :53 -> :5353)
# et dnsmasq (port interne 5354). Il applique l'autorisation par saut CNAME —
# chaque cible CNAME d'une réponse doit être dans A ∪ B du fragment — de façon
# fail-closed : cible non autorisée, réponse malformée/incomplète sans TC, ou
# dnsmasq injoignable => REFUSED (jamais d'autorisation implicite, jamais de
# fuite). dnsmasq conserve tout son rôle résolveur ; le filtre ne met jamais
# une réponse en cache (pas de contournement de révocation) et recharge le
# fragment par sondage de mtime (réécrit atomiquement par le watcher).
FILTER_PID=""
if [ "${_EGRESS_DYNAMIC}" = "1" ]; then
    (
        while true; do
            python3 -m app.security.egress_dns_filter \
                --listen-host 0.0.0.0 --listen-port 5353 \
                --dnsmasq-host 127.0.0.1 --dnsmasq-port 5354 \
                --fragment /etc/dnsmasq.d/egress.conf \
                --conf /etc/egress/dnsmasq-dynamic.conf \
                --reload-interval 0.5 || true
            echo "[egress-gateway] filtre DNS arrêté, redémarrage." >&2
            sleep 0.2
        done
    ) &
    FILTER_PID=$!
fi

# Watcher Egress (B5.2.1.4/.8) : lecture seule sur le volume dynamique,
# écriture des maps dans /etc/nginx/generated (consommées par nginx).
# Accusés d'activation (P1a.5.3, conception §9.2) : volume partagé écrit
# côté sas, lu en lecture seule par la Gateway — preuve horodatée liant
# version + contenu au résultat effectif (jamais une autorité).
WATCHER_PID=""
if [ "${EGRESS_WATCHER_ENABLED:-0}" = "1" ]; then
    mkdir -p /etc/egress/receipts
    python3 -m app.security.egress_watcher \
        --policy-dir /etc/egress/dynamic \
        --state-dir /etc/nginx/generated \
        --receipts-dir /etc/egress/receipts \
        --public-key "${EGRESS_POLICY_PUBLIC_KEY_PATH:-/etc/egress/keys/egress-policy.pub}" &
    WATCHER_PID=$!
    echo "[egress-gateway] watcher Egress démarré (pid $WATCHER_PID)"
fi

nginx -c /etc/egress/nginx.conf -g "daemon off;" &
NGINX_PID=$!

ulogd -c /etc/egress/ulogd.conf &
ULOGD_PID=$!

# Fusionne les logs pertinents sur stdout (docker compose logs egress-gateway).
tail -F /var/log/egress/deny.log /var/log/egress/http-deny.log /var/log/egress/tls-egress.log 2>/dev/null &
TAIL_PID=$!

trap 'kill -TERM $DNSMASQ_PID $FILTER_PID $NGINX_PID $ULOGD_PID $TAIL_PID $WATCHER_PID 2>/dev/null || true' TERM INT

_CRITICAL="$DNSMASQ_PID $NGINX_PID $ULOGD_PID"
if [ -n "$WATCHER_PID" ]; then
    _CRITICAL="$_CRITICAL $WATCHER_PID"
fi
if [ -n "$FILTER_PID" ]; then
    _CRITICAL="$_CRITICAL $FILTER_PID"
fi
# shellcheck disable=SC2086
wait -n $_CRITICAL
echo "[egress-gateway] un service critique s'est arrêté, extinction." >&2
kill -TERM $DNSMASQ_PID $FILTER_PID $NGINX_PID $ULOGD_PID $TAIL_PID $WATCHER_PID 2>/dev/null || true
wait
