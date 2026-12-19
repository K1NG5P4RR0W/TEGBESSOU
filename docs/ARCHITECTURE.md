# Architecture TEGBESSOU

> État documenté : 18 décembre 2026 (phase 0, briques P0.8, P0.10a et P0.7).
> Ce document décrit ce qui existe réellement dans le dépôt public ainsi que
> les limites volontairement laissées aux phases suivantes.

## 1. Principes directeurs

TEGBESSOU est une plateforme d'audit de sécurité **human-in-the-loop** :

1. **Autorisation d'abord** : un engagement ne peut être activé sans pièce
   d'autorisation enregistrée ; toute action sensible est journalisée.
2. **Périmètre appliqué avant exécution** : le Scope Enforcer refuse par défaut
   toute cible sans règle `in_scope`, et une règle `exclusion` ou `out_of_scope`
   l'emporte toujours.
3. **Point de passage unique** : l'API Gateway porte l'authentification, le
   RBAC, l'orchestration naissante, la persistance et l'audit chaîné.
4. **Exécution isolée** : le worker arq n'a ni secret applicatif ni accès
   PostgreSQL ; sa sortie réseau passe par un sas d'egress en liste blanche.
5. **Traçabilité inaltérable** : `audit_log` est append-only (triggers UPDATE,
   DELETE et TRUNCATE) et chaîné par hash SHA-256.

## 2. Vue d'ensemble réelle

```mermaid
flowchart TB
    OP["Opérateur / navigateur"]

    subgraph DEV["Développement local"]
        DASH["dashboard/ — React + Vite<br/>:5173 / proxy /api"]
        NGXDEV["gateway exposée sur 127.0.0.1:8001"]
    end

    subgraph PROD["Production — docker-compose.prod.yml"]
        NGX["nginx — TLS 1.2/1.3 + HSTS<br/>:80 redirection, :443 porte d'entrée"]
        DASH2["dashboard statique<br/>nginx interne"]
        BFF["api_pentest<br/>squelette FastAPI /health"]
    end

    subgraph CTRL["Contrôle et orchestration"]
        GW["gateway FastAPI<br/>auth, RBAC, engagements, tâches, audit"]
        PG[("PostgreSQL 16<br/>public + eng_<uuid>")]
        REDIS[("Redis 7<br/>file arq + kill switch")]
        VAULT[("Volume authorizations<br/>fichiers chiffrés AES-256-GCM")]
    end

    subgraph EXEC["Exécution — stack de développement"]
        WORKER["worker arq<br/>noop, subfinder, httpx"]
        SAS["egress-gateway<br/>nftables + nginx Host/SNI + dnsmasq"]
    end

    NET(("Cibles autorisées / sources OSINT"))

    OP -->|HTTPS| NGX
    NGX --> DASH2
    NGX -->|/api/*| BFF
    BFF -. "relais API à compléter" .-> GW

    OP -->|dev| DASH
    DASH -->|proxy /api| GW
    GW --> PG
    GW --> VAULT
    GW --> REDIS
    WORKER -->|résultats de job| REDIS
    WORKER -->|sortie contrôlée| SAS
    SAS -->|Host/SNI en allowlist| NET
```

### Composants et état

| Composant | Emplacement | État actuel |
|---|---|---|
| Gateway HTTP | `gateway/app/` | Implémentée : auth JWT EdDSA, MFA optionnelle, RBAC, utilisateurs, engagements, scope, coffre, audit, tâches et registre de modules |
| Worker arq | `gateway/app/worker.py` | Implémenté : `run_noop`, `run_subfinder`, `run_httpx`, timeout et kill switch |
| Sas d'egress | `egress-gateway/` | Implémenté pour la stack de développement : deny-par-défaut L3/L4, allowlist HTTP Host et HTTPS SNI sans déchiffrement |
| BFF | `api_pentest/` | Squelette FastAPI : seul `GET /health` existe |
| Dashboard | `dashboard/` | React/TypeScript : engagements et squelette cockpit fonctionnels sur l'API ; autres écrans en attente |
| Base | `gateway/app/models/tables.py`, `gateway/alembic/versions/` | 12 tables métier dans `public`, schéma par engagement, migrations `v001` à `v003` |
| Compose dev | `docker-compose.yml` | postgres, redis, gateway, worker, worker-netinit, egress-gateway, api_pentest |
| Compose prod | `docker-compose.prod.yml` | postgres, redis, gateway, api_pentest, dashboard, nginx |
| Registre de modules | `module_registry` | 9 modules RECON seedés en métadonnées déclaratives ; aucun moteur d'agent en phase 0 |

> Le compose de production ne contient pas encore `worker`, `egress-gateway`
> ni `worker-netinit`. Ces briques sont opérationnelles en développement ; leur
> intégration production relève des phases ultérieures. Le BFF de production
> n'expose encore que `/health` : `/api/*` n'est pas encore relayé vers la
> Gateway. Ces limites sont explicites et ne doivent pas être contournées en
> exposant directement la Gateway.

## 3. Flux principaux

### 3.1 Authentification et autorisation

- `POST /auth/login` vérifie le mot de passe Argon2id ; si `REQUIRE_MFA=true`,
  un code TOTP est aussi exigé.
- Les jetons sont signés EdDSA (Ed25519) : access token 15 min, refresh token
  7 jours. `JWT_PRIVATE_KEY_PATH` peut pointer vers un PEM ; en dev, une clé
  éphémère est générée si le fichier est absent.
- Les rôles sont hiérarchiques : `viewer` < `analyst` < `lead` < `admin`.
- Le secret TOTP est chiffré AES-256-GCM avec `TEGBESSOU_MASTER_KEY` (32 octets
  base64). La même clé protège les fichiers du coffre.

### 3.2 Cycle d'un engagement

1. `POST /engagements` crée un engagement `draft` (rôle `lead`).
2. `POST /engagements/{id}/authorization` enregistre une autorisation
   (`sow`, `program_url` ou `program_text`). Le document SoW est chiffré dans
   le coffre de fichiers ; la base conserve le hash SHA-256.
3. `POST /engagements/{id}/scope` ajoute des règles de périmètre.
4. `POST /engagements/{id}/activate` exige une autorisation, marque
   l'engagement `active` et provisionne le schéma PostgreSQL dédié
   `eng_<uuid>`.
5. `POST /engagements/{id}/check-target` évalue une cible via le Scope
   Enforcer et journalise tout refus.
6. `POST /engagements/{id}/close` clôt l'engagement ; `POST
   /engagements/{id}/purge` (admin) supprime le schéma dédié après clôture.

### 3.3 Exécution d'une tâche

1. L'API vérifie l'engagement actif et applique `enforce_scope` avant toute mise
   en file (`subfinder`, `httpx`) ; un refus renvoie `403` et écrit une entrée
   `scope.violation`.
2. La tâche est persistée dans le schéma de l'engagement et le job est publié
   dans Redis pour arq.
3. Le worker exécute une commande à arguments typés, sans shell, avec timeout et
   surveillance du kill switch `job:cancel:<task_id>`.
4. La Gateway récupère le résultat au poll `GET .../tasks/{task_id}`, parse la
   sortie du wrapper concerné, persiste les actifs découverts dans le schéma de
   l'engagement, puis journalise `task.run`.
5. `POST .../tasks/{task_id}/kill` pose le flag d'annulation pour une tâche
   encore `queued` ou `running`.

## 4. Réseaux et isolation

### 4.1 Développement (`docker-compose.yml`)

- `db_net` : PostgreSQL et Gateway uniquement.
- `queue_net` : Redis, Gateway et BFF.
- `worker_net` : réseau Docker `internal: true` (sous-réseau `10.90.0.0/24`) ;
  worker, Redis et sas d'egress s'y trouvent. Le worker n'a aucune route
  Internet directe.
- `egress_net` : seul le sas d'egress y est raccordé pour atteindre l'extérieur.
- `worker-netinit`, éphémère, réécrit la route par défaut du worker vers
  `egress-gateway` (`10.90.0.2`) ; le worker lui-même garde `cap_drop: ALL`.
- Le worker est `read_only` (tmpfs `/tmp`), non-root, sans variable PostgreSQL
  ni secret applicatif.
- Les ports de développement sont liés à `127.0.0.1` : gateway `8001`,
  api_pentest `8000`, PostgreSQL `5432`, Redis `6379`.

### 4.2 Production (`docker-compose.prod.yml`)

- `db_net` : PostgreSQL et Gateway.
- `queue_net` : Redis, Gateway et BFF.
- `edge_net` : BFF, dashboard et nginx ; seule la Gateway n'y est pas exposée.
- Seul `nginx` publie des ports sur l'hôte (`HTTP_PORT`/`HTTPS_PORT`, 80/443
  par défaut). HTTP redirige vers HTTPS ; TLS 1.2/1.3 et HSTS sont imposés.
- `nginx` route `/api/` et `/ws` vers `api_pentest:8000`, le reste vers
  `dashboard:80`.
- Les secrets attendus sont fournis par variables d'environnement ou fichiers
  montés en lecture seule : mot de passe PostgreSQL, clé maître, clé JWT PEM,
  certificat et clé TLS. Aucun secret n'est baké dans les images.

## 5. Données et audit

- Le schéma `public` contient les 12 tables métier : `users`,
  `module_registry`, `engagements`, `authorizations`, `forbidden_techniques`,
  `scope_entries`, `traffic_configs`, `custom_headers`, `llm_configs`,
  `engagement_modules`, `audit_log`, `llm_usage`.
- Les données de mission sont isolées dans un schéma par engagement ; la purge
  supprime ce schéma sans toucher au schéma `public`.
- `audit_log` chaîne chaque entrée à la précédente par SHA-256 et un verrou
  consultatif PostgreSQL sérialise les ajouts. Les triggers bloquent UPDATE,
  DELETE et TRUNCATE.
- `GET /admin/audit` (admin) renvoie l'état d'intégrité, la présence du
  garde-fou TRUNCATE et une page d'entrées.

## 6. Limites connues en phase 0

- Aucun orchestrateur de phases, aucun LLM Router, aucune base de connaissances
  active et aucun moteur d'agents complet : les tables et le registre de modules
  sont le socle des phases suivantes.
- Le BFF n'est encore qu'un squelette ; le dashboard de développement parle
  directement à la Gateway via le proxy Vite.
- L'allowlist d'egress de production et sa génération dynamique par engagement
  ne sont pas encore implémentées ; l'allowlist A de développement cible une
  cible de test statique.
- `proxy_requests` est mentionnée dans la spécification mais absente du schéma
  physique actuel ; l'écart est signalé dans le rapport P0.10a.
