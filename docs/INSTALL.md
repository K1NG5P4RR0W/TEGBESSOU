# Installation et déploiement TEGBESSOU

Ce guide couvre l'installation de développement, le déploiement de production
actuel et la vérification de la pile. Pour l'architecture et ses limites, voir
`docs/ARCHITECTURE.md`.

## 1. Prérequis

- Docker Engine ≥ 24 et Docker Compose v2 (`docker compose version`).
- Git.
- Pour les tests et le lint locaux : Python ≥ 3.12 avec `uv`, et Node.js/npm
  pour le dashboard.
- Les binaires offensifs (`subfinder`, `httpx`) sont installés dans l'image
  worker ; aucun outil n'est requis sur l'hôte.

> Ne construisez pas les images sur un hôte de production contraint en RAM.
> En production, les images doivent être construites en CI puis tirées ou
> préchargées ; le compose de production ne déclare volontairement aucun
> `build`.

## 2. Installation de développement

### 2.1 Cloner et configurer

```bash
git clone https://github.com/zeromisconfig/tegbessou.git
cd tegbessou
cp .env.example .env
```

Générez la clé maître AES-256 et renseignez-la dans `.env` :

```bash
KEY=$(python3 -c "import os,base64;print(base64.b64encode(os.urandom(32)).decode())")
sed -i '/^TEGBESSOU_MASTER_KEY=/d' .env
echo "TEGBESSOU_MASTER_KEY=$KEY" >> .env
```

La clé doit décoder en **32 octets**. Ne la committez jamais et sauvegardez-la
hors du dépôt : sans elle, les secrets TOTP et les fichiers du coffre
(`authorizations`) ne sont plus déchiffrables.

Variables utiles de `.env` en développement :

| Variable | Rôle |
|---|---|
| `TEGBESSOU_MASTER_KEY` | Clé AES-256-GCM du coffre et des secrets TOTP |
| `JWT_PRIVATE_KEY_PATH` | Chemin optionnel d'une clé privée Ed25519 PEM ; vide ou absent = clé éphémère au démarrage |
| `REQUIRE_MFA` | `false` par défaut en développement ; à positionner à `true` sur une instance exposée |
| `POSTGRES_DB`, `POSTGRES_USER`, `POSTGRES_PASSWORD` | Paramètres PostgreSQL de la stack |
| `POSTGRES_HOST` | Hôte PostgreSQL (le compose dev force `postgres` dans le conteneur gateway) |
| `REDIS_URL` | URL Redis (le compose dev force `redis://redis:6379/0`) |
| `PUBLIC_DOMAIN` | Domaine public servi par nginx en production |
| `JWT_PRIVATE_KEY_PATH` / `TEGBESSOU_SECRETS_DIR` | Clé PEM et répertoire de secrets monté en production |

### 2.2 Démarrer et initialiser

```bash
make up             # construit et démarre la stack de développement
make migrate        # applique les migrations Alembic (v001 → v003)
make seed-modules   # charge les 9 modules RECON dans module_registry
make create-admin   # crée le premier compte admin et affiche l'URI TOTP
```

`make create-admin` accepte `ADMIN_EMAIL` et `ADMIN_PASSWORD` pour un usage non
interactif ; sinon l'email et le mot de passe sont demandés. Le mot de passe
est stocké sous forme de hash Argon2id. `make reset-admin` réinitialise le mot
de passe du premier admin ou du compte ciblé par `ADMIN_EMAIL`.

Services et ports de développement (tous liés à `127.0.0.1`) :

| Service | Adresse |
|---|---|
| Gateway API | `http://127.0.0.1:8001` |
| BFF `api_pentest` (squelette `/health`) | `http://127.0.0.1:8000` |
| PostgreSQL | `127.0.0.1:5432` |
| Redis | `127.0.0.1:6379` |
| Dashboard Vite | `http://127.0.0.1:5173` (proxy `/api` → `127.0.0.1:8001`) |

Le dashboard se lance séparément :

```bash
cd dashboard
npm ci
npm run dev
```

### 2.3 Vérifier le développement

```bash
make health         # GET /health gateway + api_pentest
make ready          # GET /health/ready gateway (PostgreSQL + Redis)
make lint           # ruff + mypy gateway et api_pentest
make test           # pytest gateway et api_pentest
```

Pour le dashboard :

```bash
cd dashboard
npm run typecheck
npm run lint
npm run test
```

Pour vérifier le sas d'egress et les tâches réelles, suivez les procédures de
`egress-gateway/README.md` et `docs/RUNBOOK.md` (section « Tâches et egress »).

## 3. Déploiement de production actuel

Le compose de production (`docker-compose.prod.yml`) déploie `postgres`,
`redis`, `gateway`, `api_pentest`, `dashboard` et `nginx`. Seul `nginx` est
exposé sur l'hôte.

### 3.1 Préparer les secrets et certificats

```bash
mkdir -p secrets deploy/nginx/certs
chmod 700 secrets
```

Clé JWT Ed25519 au format PEM (montée sur `/run/secrets/jwt_ed25519`) :

```bash
openssl genpkey -algorithm ED25519 -out secrets/jwt_ed25519
chmod 600 secrets/jwt_ed25519
```

Certificat TLS public et clé privée attendus par nginx :

```bash
# Exemple de certificat auto-signé pour un essai local uniquement.
openssl req -x509 -newkey rsa:2048 -sha256 -days 30 -nodes \
  -keyout deploy/nginx/certs/privkey.pem \
  -out deploy/nginx/certs/fullchain.pem \
  -subj "/CN=${PUBLIC_DOMAIN:-localhost}"
chmod 600 deploy/nginx/certs/privkey.pem
```

En production réelle, remplacez ces fichiers par la chaîne de certificats de
votre ACME/CA interne. Les noms attendus sont `fullchain.pem` et `privkey.pem`
dans `${TLS_CERT_DIR:-./deploy/nginx/certs}`.

Renseignez ensuite les variables de production (dans l'environnement du shell
ou un fichier `.env` non versionné) :

```dotenv
POSTGRES_PASSWORD=...
TEGBESSOU_MASTER_KEY=...
PUBLIC_DOMAIN=tegbessou.exemple.tld
TEGBESSOU_SECRETS_DIR=./secrets
TLS_CERT_DIR=./deploy/nginx/certs
# Optionnel : surchargez les images si votre registre ou tag diffère.
# GATEWAY_IMAGE=ghcr.io/zeromisconfig/tegbessou-gateway:latest
# API_PENTEST_IMAGE=ghcr.io/zeromisconfig/tegbessou-api_pentest:latest
```

### 3.2 Construire le frontend

Le service `dashboard` sert `./dashboard/dist` monté en lecture seule. Le build
doit être présent avant le démarrage :

```bash
cd dashboard
npm ci
npm run build
cd ..
```

### 3.3 Obtenir les images

Par défaut, le compose tire les images publiées sur `ghcr.io`. En l'absence de
publication, préchargez des images locales portant les tags attendus :

```bash
docker build --target gateway -t tegbessou-gateway:latest ./gateway
docker build -t tegbessou-api_pentest:latest ./api_pentest
export GATEWAY_IMAGE=tegbessou-gateway:latest
export API_PENTEST_IMAGE=tegbessou-api_pentest:latest
```

L'image `gateway` cible le stage `gateway` (sans outils offensifs). Le stage
`worker` n'est pas déployé par le compose de production actuel.

### 3.4 Démarrer la pile

```bash
# Uniquement si les images proviennent d'un registre distant.
docker compose -f docker-compose.prod.yml pull

docker compose -f docker-compose.prod.yml up -d --wait --wait-timeout 120
docker compose -f docker-compose.prod.yml ps
```

Appliquer les migrations et initialiser les données (à faire après le
démarrage de PostgreSQL et de la Gateway) :

```bash
docker compose -f docker-compose.prod.yml run --rm gateway alembic upgrade head
docker compose -f docker-compose.prod.yml run --rm gateway python -m app.models.tables
docker compose -f docker-compose.prod.yml run --rm gateway python -m app.admin
```

`python -m app.models.tables` est le seed idempotent du registre : il insère les
modules manquants, met à jour leurs métadonnées si nécessaire et ne supprime ni
ne réactive jamais un module désactivé par l'opérateur.

### 3.5 Vérifier la production

```bash
# Santé nginx en HTTP (pas de redirection sur /healthz).
curl -fsS http://127.0.0.1:${HTTP_PORT:-80}/healthz

# TLS et API via nginx (adapter le port et le domaine).
curl -kfsS --resolve "${PUBLIC_DOMAIN:-tegbessou.exemple.tld}:${HTTPS_PORT:-443}:127.0.0.1" \
  "https://${PUBLIC_DOMAIN:-tegbessou.exemple.tld}:${HTTPS_PORT:-443}/healthz"
curl -kfsS --resolve "${PUBLIC_DOMAIN:-tegbessou.exemple.tld}:${HTTPS_PORT:-443}:127.0.0.1" \
  "https://${PUBLIC_DOMAIN:-tegbessou.exemple.tld}:${HTTPS_PORT:-443}/api/health"
```

Résultats attendus : `200` sur `/healthz`, dashboard statique servi sur `/` et
`{"status":"ok","service":"api_pentest"}` sur `/api/health`. La Gateway et
PostgreSQL/Redis ne publient aucun port sur l'hôte en production.

## 4. Arrêt, sauvegarde et mise à jour

- Arrêt : `docker compose -f docker-compose.prod.yml down`.
- Les données persistent dans les volumes `pgdata`, `redisdata` et
  `authorizations` ; ne supprimez pas ces volumes sans sauvegarde.
- Sauvegardez la base PostgreSQL, le volume `authorizations` **et** la clé
  `TEGBESSOU_MASTER_KEY` : les fichiers du coffre et les secrets TOTP ne sont
  restaurables qu'avec la clé d'origine.
- Après mise à jour des images : recréez la pile puis exécutez `alembic upgrade
  head`. Ne modifiez jamais une migration déjà fusionnée ; ajoutez une
  révision.
- Le remplacement de la clé JWT invalide les jetons en cours (nouvelle
  connexion requise). Le remplacement de `TEGBESSOU_MASTER_KEY` exige une
  migration préalable des secrets chiffrés et des fichiers du coffre ; ne
  l'improvissez pas en production.

## 5. Dépannage rapide

| Symptôme | Vérification |
|---|---|
| La Gateway ne démarre pas | `docker compose logs gateway` ; vérifier `TEGBESSOU_MASTER_KEY` et l'accès PostgreSQL/Redis |
| `/health/ready` renvoie `503` | Vérifier `db` et `redis` dans la réponse ; contrôler les healthchecks PostgreSQL/Redis |
| Le dashboard ne joint pas l'API en production | Le BFF `api_pentest` est encore un squelette : seuls `/health` et `/api/health` sont relayés |
| Le worker ne traite aucun job réseau | Vérifier `worker-netinit` et la route par défaut du worker (voir `egress-gateway/README.md`) |
| Erreur TLS nginx | Vérifier `fullchain.pem`/`privkey.pem` et `PUBLIC_DOMAIN` |
| Impossible de déchiffrer un fichier ou un TOTP | La clé maître ne correspond pas à celle utilisée lors du chiffrement |

Pour les opérations courantes, l'audit et les urgences, voir
`docs/RUNBOOK.md`. Pour les contrats HTTP, voir `docs/API.md`.
