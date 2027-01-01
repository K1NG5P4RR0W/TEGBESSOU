#!/usr/bin/env bash
# M2 — Provisionnement reproductible de l'environnement de test runtime Egress
# (harnais runtime_egress_b5219.py / runtime_dns_b5236.py, workflow egress-ci).
#
# Cause racine traitée (rapport M2) : en environnement propre, le harnais
# échouait en cascade car (1) le schéma PostgreSQL n'était jamais migré
# (table `users` absente — erreur SQLAlchemy f405 du driver) et (2) la clé
# privée Ed25519, générée sur l'hôte avec le UID de l'opérateur/runner,
# n'était pas lisible par `appuser` (UID 1000) du conteneur gateway
# (PermissionError /run/egress-keys/egress-policy.key). Les exécutions
# locales B5 réussies dépendaient d'un état préexistant (volume pgdata
# déjà migré, UID hôte == appuser) — ce script supprime cette dépendance.
#
# Deux phases idempotentes. Ordre IMPOSÉ : le watcher du sas charge la clé
# publique au démarrage (entrypoint.sh, `wait -n` sur pid critique) — la
# phase « keys » doit précéder `docker compose up`.
#
#   provision_egress_runtime.sh keys   # AVANT l'up : clés éphémères si absentes
#   provision_egress_runtime.sh env    # APRÈS la stack démarrée : permissions
#                                      # des clés (propriétaire exact = appuser,
#                                      # résolu depuis l'image — jamais élargi),
#                                      # dynamic/ accessible, migrations, premier
#                                      # utilisateur, vérifications fail-closed
#
# Invariants de sécurité (programme M2 §5) :
# - clé privée : mode 600 conservé, propriétaire = appuser du conteneur
#   gateway (UID résolu dynamiquement) ; aucun élargissement (pas de a+r) ;
# - dynamic/ : politiques signées = artefacts PUBLICS (vérifiés par signature
#   côté watcher, aucune clé ni secret) — a+rwX, mécanisme déjà éprouvé du
#   workflow CI (commit d004dcf) ;
# - identifiants de TEST éphémères (premier utilisateur runtime) : générés
#   si absents de l'environnement, jamais commités, base de test jetable ;
# - vérifications fail-closed en sortie de chaque phase : échec explicite,
#   jamais de cascade silencieuse dans le harnais.
#
# Usage (depuis la racine du dépôt) :
#   bash gateway/scripts/provision_egress_runtime.sh keys
#   docker compose --profile egress-test up -d --build    # + attente readiness
#   bash gateway/scripts/provision_egress_runtime.sh env
#   python3 gateway/tests/runtime_egress_b5219.py [--junit PATH]
#
# La résolution compose (COMPOSE_FILE / COMPOSE_PROJECT_NAME) suit
# l'environnement — identique au harnais (docker compose nu, cwd = racine).
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$REPO_ROOT"

KEYS_DIR="egress-gateway/keys"
KEY_FILE="$KEYS_DIR/egress-policy.key"
PUB_FILE="$KEYS_DIR/egress-policy.pub"
DYNAMIC_DIR="egress-gateway/dynamic"
RECEIPTS_DIR="egress-gateway/receipts"

log() { printf '[provision-egress] %s\n' "$*"; }
die() { printf '[provision-egress] ERREUR : %s\n' "$*" >&2; exit 1; }

compose_exec() { docker compose exec -T "$@"; }

# chmod sans escalade si déjà possible, sinon sudo -n (runner CI jetable),
# sinon échec explicite. Nécessaire : après un chown vers appuser, l'hôte
# n'est plus propriétaire du fichier et son chmod échoue (EPERM).
fix_perms() {
    local f="$1" mode="$2"
    chmod "$mode" "$f" 2>/dev/null \
        || sudo -n chmod "$mode" "$f" 2>/dev/null \
        || die "chmod $mode $f impossible (ni propriétaire ni sudo -n)"
}

phase_keys() {
    mkdir -p "$KEYS_DIR"
    if [ -s "$KEY_FILE" ] && [ -s "$PUB_FILE" ]; then
        log "clés présentes — génération ignorée (idempotent)"
        return 0
    fi
    command -v openssl >/dev/null 2>&1 || die "openssl requis pour générer les clés de test"
    log "génération de clés Ed25519 éphémères de test (jamais commitées, gitignored)"
    openssl genpkey -algorithm ED25519 -out "$KEY_FILE"
    openssl pkey -in "$KEY_FILE" -pubout -out "$PUB_FILE"
    chmod 600 "$KEY_FILE"
    chmod 644 "$PUB_FILE"
    log "clés générées : $KEY_FILE (600), $PUB_FILE (644)"
}

phase_env() {
    # --- appuser résolu depuis le conteneur gateway EN MARCHE ---
    local app_uid app_gid
    app_uid="$(compose_exec gateway id -u 2>/dev/null)" \
        || die "conteneur gateway injoignable — démarrer la stack d'abord (voir l'en-tête)"
    app_gid="$(compose_exec gateway id -g 2>/dev/null)" \
        || die "lecture du GID appuser impossible dans le conteneur gateway"
    log "appuser conteneur gateway : uid=$app_uid gid=$app_gid"

    # --- clé privée : propriétaire exact = appuser, mode 600 conservé ---
    [ -s "$KEY_FILE" ] || die "clé privée absente — exécuter la phase « keys » AVANT l'up"
    [ -s "$PUB_FILE" ] || die "clé publique absente — exécuter la phase « keys » AVANT l'up"
    local cur_uid
    cur_uid="$(stat -c '%u' "$KEY_FILE")"
    if [ "$cur_uid" != "$app_uid" ]; then
        log "propriétaire de la clé ($cur_uid) != appuser ($app_uid) — ajustage du propriétaire (chown)"
        if ! chown "$app_uid:$app_gid" "$KEY_FILE" "$PUB_FILE" 2>/dev/null; then
            sudo -n chown "$app_uid:$app_gid" "$KEY_FILE" "$PUB_FILE" 2>/dev/null \
                || die "chown de la clé vers uid $app_uid impossible (ni propriétaire ni sudo -n) — ajuster manuellement : sudo chown $app_uid:$app_gid $KEY_FILE $PUB_FILE"
        fi
    fi
    # Modes exacts (invariant M2 : privée 600, publique 644 — jamais élargie).
    # fix_perms escalade en sudo -n si l'hôte a perdu la propriété (chown
    # ci-dessus) — chmod nu échouerait alors (EPERM, constaté en CI run 1).
    fix_perms "$KEY_FILE" 600
    fix_perms "$PUB_FILE" 644
    compose_exec gateway test -r /run/egress-keys/egress-policy.key \
        || die "clé privée NON lisible par appuser dans le conteneur gateway — vérification échouée"
    log "clé privée lisible par appuser (600, uid $app_uid) — vérifiée DANS le conteneur"

    # --- dynamic/ : inscriptible par appuser (gateway) ET par l'hôte (harnais) ---
    # docker crée le répertoire hôte manquant en root:root — chmod possible
    # pour le propriétaire, sinon sudo -n (runner CI jetable).
    mkdir -p "$DYNAMIC_DIR"
    if ! chmod -R a+rwX "$DYNAMIC_DIR" 2>/dev/null; then
        sudo -n chmod -R a+rwX "$DYNAMIC_DIR" 2>/dev/null \
            || die "dynamic/ non accessible (chmod refusé sans sudo) — mettre à jour les droits : sudo chmod -R a+rwX $DYNAMIC_DIR"
    fi
    compose_exec gateway test -w /etc/egress/dynamic \
        || die "dynamic/ non inscriptible par appuser dans le conteneur gateway"
    log "dynamic/ accessible (gateway appuser + harnais hôte)"

    # --- receipts/ : volume des accusés d'activation (P1a.5.3, §9.2) ---
    # Le watcher du sas (root SANS CAP_DAC_OVERRIDE — cap_drop ALL du
    # compose) y écrit après activation/désactivation EFFECTIVE ; la
    # Gateway (appuser) y lit. Mode 1777 (sticky, comme /tmp) : le sas
    # écrit via le bit « autres », la gateway lit ; les fichiers d'accusés
    # sont écrits en 0644 (contenu PUBLIC par construction — métadonnées
    # signées vérifiables, jamais de secret, comme les politiques).
    mkdir -p "$RECEIPTS_DIR"
    if ! chmod 1777 "$RECEIPTS_DIR" 2>/dev/null; then
        sudo -n chmod 1777 "$RECEIPTS_DIR" 2>/dev/null \
            || die "receipts/ non accessible (chmod refusé sans sudo) — sudo chmod 1777 $RECEIPTS_DIR"
    fi
    compose_exec egress-gateway sh -c 'touch /etc/egress/receipts/.perm-check && rm -f /etc/egress/receipts/.perm-check' \
        || die "receipts/ non inscriptible par le watcher du sas (vérifier le mode 1777)"
    compose_exec gateway test -r /etc/egress/receipts \
        || die "receipts/ non lisible par appuser dans le conteneur gateway"
    log "receipts/ accessible (sas écrit 1777, gateway lit)"

    # --- migrations PostgreSQL : schéma complet AVANT tout driver ---
    log "alembic upgrade head (conteneur one-shot gateway)"
    docker compose run --rm gateway alembic upgrade head
    log "migrations appliquées"

    # --- module_registry : registre RECON (FK engagement_modules.module_id) ---
    # Sans ce seed, le setup du driver échoue en clé étrangère sur une base
    # propre (cause R3 de M2 : engagement_modules.module_id_fkey). Mécanisme
    # officiel = `make seed-modules` (idempotent : n'insère/met à jour que les
    # seeds RECON — ne supprime jamais, ne réactive jamais un module).
    log "seed module_registry (registre RECON — FK engagement_modules.module_id)"
    docker compose run --rm gateway python -m app.models.tables

    # --- premier utilisateur (exigence du driver b5219 : select(User).first()) ---
    local pg_user pg_db user_count master_key admin_email admin_password out
    pg_user="$(compose_exec postgres printenv POSTGRES_USER)"
    pg_db="$(compose_exec postgres printenv POSTGRES_DB)"
    user_count="$(compose_exec postgres psql -U "$pg_user" -d "$pg_db" -tAc 'select count(*) from users')" \
        || die "table users injoignable après migrations — vérifier la sortie alembic ci-dessus"
    if [ "$user_count" = "0" ]; then
        master_key="${TEGBESSOU_MASTER_KEY:-}"
        if [ -z "$master_key" ]; then
            master_key="$(openssl rand -base64 32)"
            log "TEGBESSOU_MASTER_KEY absent — clé maîtresse de TEST éphémère générée (base jetable, jamais commitée)"
        fi
        admin_email="${ADMIN_EMAIL:-runtime-admin@tegbessou.test}"
        admin_password="${ADMIN_PASSWORD:-$(openssl rand -base64 18)}"
        log "création du premier utilisateur admin ($admin_email) — sortie masquée (URI TOTP = secret éphémère)"
        if ! out="$(docker compose run --rm \
            -e ADMIN_EMAIL="$admin_email" \
            -e ADMIN_PASSWORD="$admin_password" \
            -e TEGBESSOU_MASTER_KEY="$master_key" \
            gateway python -m app.admin 2>&1)"; then
            printf '%s\n' "$out" >&2
            die "création du premier utilisateur échouée (sortie du conteneur ci-dessus)"
        fi
    else
        log "utilisateur(s) existant(s) : $user_count — seed ignoré (idempotent)"
    fi
    user_count="$(compose_exec postgres psql -U "$pg_user" -d "$pg_db" -tAc 'select count(*) from users')"
    [ "$user_count" != "0" ] \
        || die "aucun utilisateur en base après seed — le driver b5219 refuserait (RESULTAT:REFUSE setup)"
    log "premier utilisateur vérifié en base ($user_count)"

    log "PROVISIONNEMENT OK — toutes les vérifications fail-closed sont passées, harnais prêt"
}

case "${1:-}" in
    keys) phase_keys ;;
    env) phase_env ;;
    *) die "usage : $0 keys|env — « keys » AVANT l'up, « env » APRÈS (voir l'en-tête du script)" ;;
esac
