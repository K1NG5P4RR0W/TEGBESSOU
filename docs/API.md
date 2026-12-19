# API TEGBESSOU

> Périmètre documenté : Gateway FastAPI `0.3.0` (phase 0, 18 décembre 2026).
> Le BFF `api_pentest` n'expose publiquement que `GET /health` ; il ne relaie pas
> encore les routes ci-dessous.

## 1. Généralités

### 1.1 URL de base

| Environnement | Base Gateway | Accès |
|---|---|---|
| Développement | `http://127.0.0.1:8001` | direct, port lié à `127.0.0.1` |
| Production actuelle | non exposée | `nginx` n'a pas encore de relais Gateway ; le BFF ne sert que `/health` |

En développement, le dashboard Vite redirige `/api` vers
`http://127.0.0.1:8001`. La documentation interactive FastAPI est disponible
sur `/docs` et `/openapi.json` en développement uniquement.

### 1.2 Format, sécurité et erreurs

- Corps JSON UTF-8, `Content-Type: application/json`, sauf l'upload
  d'autorisation en `multipart/form-data`.
- Les identifiants sont des UUID sous forme de chaîne.
- Les erreurs ont la forme `{"detail": "message"}`. `422` signale une erreur de
  validation Pydantic (champ manquant, valeur hors bornes ou mal typée).
- Les routes métier exigent `Authorization: Bearer <access_token>`.
- Les refus de rôle (`require_role`) et les refus de périmètre renvoient `403`.
- Les conflits d'état (engagement non actif, autorisation déjà présente, tâche
  déjà terminée, etc.) renvoient `409`.

### 1.3 Rôle et portée des jetons

- `access_token` : JWT EdDSA, durée 15 minutes, porté en `Authorization`.
- `refresh_token` : JWT EdDSA, durée 7 jours, à envoyer dans le corps JSON.
- `POST /auth/refresh` relit le rôle depuis le jeton et émet une nouvelle paire
  access/refresh ; il ne consulte pas la base. Ne conservez jamais ces jetons
  dans un stockage partagé et ne les journalisez pas.

### 1.4 Rôles

`viewer` < `analyst` < `lead` < `admin` : `require_role(r)` exige un rôle au
moins égal à `r` dans cette hiérarchie.

| Route | Rôle minimum |
|---|---|
| `GET /auth/me`, lectures (`GET`), `POST /engagements/{id}/check-target`, `GET .../tasks/{task_id}` | `viewer` |
| `POST /users`, `GET /admin/audit`, `POST /engagements/{id}/purge` | `admin` |
| `POST /engagements`, `POST .../authorization`, `POST .../scope`, `POST .../activate`, `POST .../close` | `lead` |
| `POST .../tasks/noop`, `.../subfinder`, `.../httpx`, `POST .../tasks/{task_id}/kill` | `analyst` |

## 2. Santé

### `GET /health`

Liveness non authentifiée. Réponse `200` :

```json
{"status": "ok", "service": "gateway"}
```

### `GET /health/ready`

Vérifie PostgreSQL (`SELECT 1`) et Redis (`PING`). Réponse `200` si les deux
sont disponibles, `503` sinon :

```json
{"status": "ready", "db": true, "redis": true}
```

## 3. Authentification

### `POST /auth/login`

```json
{"email": "analyst@example.test", "password": "mot-de-passe", "totp": "123456"}
```

`totp` est ignoré si `REQUIRE_MFA=false` ; si `REQUIRE_MFA=true`, il est
obligatoire et vérifié contre le secret TOTP stocké chiffré. Réponse `200` :

```json
{
  "access_token": "<jwt>",
  "refresh_token": "<jwt>",
  "token_type": "bearer"
}
```

Erreurs : `401` pour identifiants invalides ou `MFA invalide`. Un échec
d'authentification et un échec MFA sont journalisés (`user.login.failed`,
`user.login.mfa_failed`).

```bash
curl -fsS http://127.0.0.1:8001/auth/login \
  -H 'Content-Type: application/json' \
  -d '{"email":"analyst@example.test","password":"mot-de-passe"}'
```

### `POST /auth/refresh`

```json
{"refresh_token": "<jwt>"}
```

Réponse `200` : nouvelle paire `access_token`/`refresh_token`. `401` si le jeton
est invalide, expiré ou du mauvais type.

### `GET /auth/me`

Réponse `200` : `{"id": "<uuid>", "role": "analyst"}`. `401` sans jeton valide.

## 4. Utilisateurs (admin)

### `POST /users`

```json
{"email": "new.user@example.test", "password": "mot-de-passe", "role": "analyst"}
```

Rôle : `admin`, `lead`, `analyst` ou `viewer`. Réponse `201` :

```json
{
  "id": "<uuid>",
  "email": "new.user@example.test",
  "role": "analyst",
  "totp_provisioning_uri": "otpauth://totp/..."
}
```

L'URI TOTP est affichée une seule fois à la création ; l'enrôler dans un
authenticator avant d'activer `REQUIRE_MFA=true`. Le secret TOTP est stocké
chiffré AES-256-GCM. L'opération est journalisée (`user.create`).

## 5. Engagements

### `POST /engagements` — `201`

Rôle `lead`.

```json
{"name": "Audit interne", "mode": "pentest", "client": "Client Exemple"}
```

`mode` ∈ `pentest`, `bug_bounty`, `ctf`, `audit_code`. L'engagement est créé en
statut `draft` avec un schéma `eng_<hex>` réservé ; le schéma PostgreSQL n'est
créé qu'à l'activation.

Réponse :

```json
{
  "id": "<uuid>",
  "name": "Audit interne",
  "mode": "pentest",
  "status": "draft",
  "current_phase": null,
  "has_authorization": false
}
```

### `GET /engagements` — `200`

Liste tous les engagements (`list[EngagementOut]`), triée par date de création.
`has_authorization` vaut `false` par défaut dans la liste.

### `GET /engagements/{engagement_id}` — `200`

Retourne l'engagement avec `has_authorization` calculé. `404` s'il n'existe pas.

### `POST /engagements/{engagement_id}/authorization` — `201`

Rôle `lead`. `multipart/form-data` ; une seule autorisation par engagement
(`409` sinon). Champs selon `source_kind` :

| `source_kind` | Champs requis | Traitement |
|---|---|---|
| `sow` | `file` (PDF, PNG ou JPEG, ≤ 10 Mo) | contenu stocké chiffré dans le coffre, hash SHA-256 en base |
| `program_url` | `program_url` | hash SHA-256 de l'URL |
| `program_text` | `rules_text` | texte stocké chiffré dans le coffre, hash SHA-256 en base |

```bash
curl -fsS -X POST "http://127.0.0.1:8001/engagements/$EID/authorization" \
  -H "Authorization: Bearer $TOKEN" \
  -F source_kind=program_text \
  -F 'rules_text=Programme de test autorisé sur exemple.test uniquement.'
```

Réponse : `{"source_kind": "program_text", "content_hash": "<sha256>", "has_file": true}`.
Erreurs : `400` champ requis manquant, `413` fichier trop lourd, `415` type de
fichier refusé, `409` autorisation déjà présente. Journalisé
(`authorization.upload`).

### `GET /engagements/{engagement_id}/authorization` — `200`

Réponse : `{"source_kind": "...", "content_hash": "<sha256>", "has_file": true}`.
`404` si l'engagement ou l'autorisation est absent.

### `POST /engagements/{engagement_id}/scope` — `201`

Rôle `lead`. Ajoute une règle de périmètre :

```json
{"kind": "domain", "value": "example.test", "disposition": "in_scope", "chain": null}
```

`kind` ∈ `domain`, `ip`, `cidr`, `contract` ; `disposition` ∈ `in_scope`,
`out_of_scope`, `exclusion`. Une règle `exclusion` ou `out_of_scope` l'emporte
toujours sur une règle `in_scope`, et une cible sans règle `in_scope` est
refusée. Réponse `{"id": "<uuid>", "kind": "...", "value": "...", "disposition": "..."}`.
Journalisé (`scope.add`).

### `GET /engagements/{engagement_id}/scope` — `200`

Liste les règles de périmètre de l'engagement.

### `POST /engagements/{engagement_id}/activate` — `200`

Rôle `lead`. Exige une autorisation enregistrée (`400` sinon), un statut `draft`
(`409` sinon), valide l'autorisation (`validated_by`/`validated_at`), passe
l'engagement en `active` et provisionne le schéma `eng_<hex>`. Journalise
`engagement.activate` et `schema.provision`.

### `POST /engagements/{engagement_id}/check-target` — `200`

Rôle `viewer` (authentifié). Corps : `{"target": "app.example.test", "chain": null}`.
L'engagement doit être `active` (`409` sinon). Réponse si autorisé :

```json
{"allowed": true, "reason": "..."}
```

Tout refus lève `403` avec un motif et journalise `scope.violation`.

### `POST /engagements/{engagement_id}/close` — `200`

Rôle `lead`. Passe l'engagement `closed` et renseigne `closed_at`. `409` s'il
est déjà clos. Journalisé (`engagement.close`).

### `POST /engagements/{engagement_id}/purge` — `200`

Rôle `admin`. L'engagement doit être `closed` (`409` sinon). Supprime
définitivement son schéma `eng_<hex>` (données de mission et tâches) sans
toucher au schéma `public`. Réponse : `{"status": "purged", "schema": "eng_..."}`.
Journalisé (`schema.drop`). Irréversible.

## 6. Tâches d'exécution

Les trois créations de tâches (`noop`, `subfinder`, `httpx`) exigent un
engagement `active` (`409` sinon) et le rôle `analyst`. La lecture d'une tâche
exige un jeton valide et le kill exige le rôle `analyst` ; ces deux routes ne
vérifient pas que l'engagement est encore `active`. Les jobs réseau `subfinder`
et `httpx` appliquent d'abord le Scope Enforcer (`403` et audit en cas de cible
hors périmètre) puis valident la cible (`422` si invalide).

### `POST .../tasks/noop` — `201`

Met en file une commande locale sûre, sans cible réseau :

```json
{"command": "echo", "message": "tegbessou-e1-noop", "seconds": 0, "timeout_seconds": 5.0}
```

`command` ∈ `echo`, `id`, `sleep` ; `message` ≤ 200 caractères ; `seconds`
entre 0 et 60 ; `timeout_seconds` > 0 et ≤ 20 (défaut 5). Seuls `echo` utilise
`message` ; `sleep` utilise `seconds`.

### `POST .../tasks/subfinder` — `201`

Job passif de découverte de sous-domaines, sortie via le sas d'egress
(allowlist B) :

```json
{"target": "example.test", "recursive": false, "timeout_seconds": 60.0}
```

`target` : 1 à 253 caractères ; `timeout_seconds` > 0 et ≤ 120 (défaut 60).

### `POST .../tasks/httpx` — `201`

Job actif de sondage HTTP/HTTPS, sortie via le sas d'egress (allowlist A) :

```json
{"target": "example.test", "timeout_seconds": 30.0}
```

`target` : 1 à 253 caractères ; `timeout_seconds` > 0 et ≤ 60 (défaut 30).

Les trois créations répondent :

```json
{"id": "<task_uuid>", "tool": "httpx", "target": "example.test", "status": "queued", "output_ref": null}
```

Pour `noop`, `target` contient le nom de la commande (`echo`, `id`, `sleep`).
Chaque mise en file journalise `task.enqueue`.

### `GET .../tasks/{task_id}` — `200`

Retourne l'état de la tâche. Statuts possibles : `queued`, `running`, `done`,
`failed`, `killed`. `output_ref` est la référence du résultat chiffré dans le
coffre (jamais le contenu brut en base).

Effet de bord au poll : lorsque le job arq est terminé, la Gateway persiste le
résultat, clôt la tâche, importe les actifs découverts pour `subfinder`/`httpx`
lorsque le statut est `done`, et journalise `task.run`. Si le job arq n'existe
plus pour une tâche `queued`/`running`, la tâche est clôturée en `failed` avec
`reason=orphaned`. `404` si la tâche est inconnue.

### `POST .../tasks/{task_id}/kill` — `200`

Demande l'arrêt d'une tâche `queued` ou `running` : pose `job:cancel:<task_id>`
dans Redis (TTL 1 h), que le worker surveille pendant l'exécution. Réponse :
`{"status": "kill_requested"}`. `409` si la tâche est déjà terminale. Le
kill n'est pas instantané : pollez la tâche pour observer `killed`. Journalisé
(`task.kill`).

## 7. Administration et audit

### `GET /admin/audit` — `200`

Rôle `admin`. Paramètres de requête : `limit` (1 à 500, défaut 100), `offset`
(≥ 0, défaut 0). Retourne :

```json
{
  "integrity": {
    "ok": true,
    "table_present": true,
    "chain_valid": true,
    "truncate_guard_enabled": true,
    "entries": 42
  },
  "entries": [
    {
      "id": 42,
      "ts": "2026-12-18T10:00:00Z",
      "actor_id": "<uuid ou null>",
      "engagement_id": "<uuid ou null>",
      "action": "engagement.activate",
      "target": "eng_...",
      "params": null,
      "prev_hash": "<64 hex>",
      "entry_hash": "<64 hex>"
    }
  ]
}
```

`integrity.ok` n'est vrai que si la table existe, la chaîne de hachage est valide
et le trigger anti-TRUNCATE est actif. Les entrées sont triées par `id`
croissant. Actions journalisées notables : `user.login`, `user.login.failed`,
`user.login.mfa_failed`, `user.create`, `engagement.create`,
`engagement.activate`, `engagement.close`, `authorization.upload`, `scope.add`,
`scope.violation`, `schema.provision`, `schema.drop`, `task.enqueue`, `task.run`,
`task.kill`.
