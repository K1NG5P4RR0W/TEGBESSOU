# Runbook opérationnel TEGBESSOU

Ce runbook décrit les opérations courantes et les réactions aux incidents pour
la pile de développement et le déploiement de production actuel. Les commandes
de production utilisent `docker-compose.prod.yml` et sont alignées sur le
périmètre validé en P0.8 ; adaptez les variables d'environnement
(`POSTGRES_USER`, `HTTP_PORT`, `HTTPS_PORT`, etc.) à votre installation.

## 1. Cartographie des services

### Développement (`docker-compose.yml`)

| Service | Rôle | Santé |
|---|---|---|
| `postgres` | Base PostgreSQL 16 | `pg_isready` |
| `redis` | File arq et kill switch | `redis-cli ping` |
| `gateway` | API, auth, RBAC, engagements, audit, tâches | `GET /health`, `GET /health/ready` |
| `worker` | Exécution `noop`/`subfinder`/`httpx` | route par défaut via `worker-netinit`, puis arq |
| `worker-netinit` | Pose la route du worker vers le sas, puis s'arrête | conteneur éphémère |
| `egress-gateway` | Sas deny-par-défaut et allowlists | `nft list table inet egress` |
| `api_pentest` | BFF squelette | `GET /health` |

Ports exposés en développement : gateway `127.0.0.1:8001`, BFF
`127.0.0.1:8000`, PostgreSQL `127.0.0.1:5432`, Redis `127.0.0.1:6379`.

### Production (`docker-compose.prod.yml`)

| Service | Rôle | Exposition |
|---|---|---|
| `postgres` | État métier, audit, schémas d'engagement | interne `db_net` |
| `redis` | File et état transitoire | interne `queue_net` |
| `gateway` | API et orchestration | interne `db_net`/`queue_net`, non publiée |
| `api_pentest` | BFF squelette | interne `queue_net`/`edge_net` |
| `dashboard` | Front statique `dashboard/dist` | interne `edge_net` |
| `nginx` | TLS, redirection HTTP, reverse proxy | seul service publié (`HTTP_PORT`, `HTTPS_PORT`) |

> Limites actuelles : le compose de production n'inclut pas encore le worker,
> le sas d'egress ni `worker-netinit`. Le BFF ne relaie encore que `/health` vers
> `api_pentest` ; les routes métier de la Gateway ne sont donc pas exposées via
> `/api/` en production. Ne publiez jamais directement le port de la Gateway
> pour contourner cette limite.

## 2. Démarrage et arrêt

### Développement

```bash
make up
make migrate
make seed-modules
make create-admin
make health
make ready
```

Arrêt : `make down`. Les volumes `pgdata` et `authorizations` sont conservés
sauf `down -v` (destructif, à éviter).

### Production

```bash
docker compose -f docker-compose.prod.yml up -d --wait --wait-timeout 120
docker compose -f docker-compose.prod.yml run --rm gateway alembic upgrade head
docker compose -f docker-compose.prod.yml run --rm gateway python -m app.models.tables
docker compose -f docker-compose.prod.yml ps
```

Arrêt planifié :

```bash
docker compose -f docker-compose.prod.yml down
```

Après une mise à jour d'image : tirer les nouvelles images, recréer les
services, puis appliquer les migrations. Les migrations appliquées ne doivent
jamais être éditées ; créez une nouvelle révision Alembic.

## 3. Vérifications de santé

### Développement

```bash
make health       # /health gateway + /health api_pentest
make ready        # /health/ready gateway : db et redis doivent être true
docker compose ps
docker compose logs --tail=100 gateway
curl -fsS http://127.0.0.1:8001/health/ready
```

### Production

```bash
# Santé nginx en HTTP (répond 200 sans redirection sur /healthz).
curl -fsS "http://127.0.0.1:${HTTP_PORT:-80}/healthz"

# Santé TLS et BFF via le domaine public.
curl -kfsS --resolve "${PUBLIC_DOMAIN}:${HTTPS_PORT:-443}:127.0.0.1" \
  "https://${PUBLIC_DOMAIN}:${HTTPS_PORT:-443}/healthz"
curl -kfsS --resolve "${PUBLIC_DOMAIN}:${HTTPS_PORT:-443}:127.0.0.1" \
  "https://${PUBLIC_DOMAIN}:${HTTPS_PORT:-443}/api/health"
```

Vérifier aussi que seuls les ports nginx sont publiés :

```bash
docker compose -f docker-compose.prod.yml ps
```

La Gateway n'expose pas `/health` via nginx en production ; contrôlez-la depuis
l'intérieur du réseau :

```bash
docker compose -f docker-compose.prod.yml exec gateway \
  python -c "import urllib.request; print(urllib.request.urlopen('http://127.0.0.1:8000/health/ready').read().decode())"
```

## 4. Comptes, secrets et certificats

### Créer ou réinitialiser un compte admin

```bash
# Développement
make create-admin
make reset-admin

# Production
docker compose -f docker-compose.prod.yml run --rm gateway python -m app.admin
docker compose -f docker-compose.prod.yml run --rm gateway python -m app.reset_password
```

`ADMIN_EMAIL` et `ADMIN_PASSWORD` permettent un usage non interactif. L'URI
TOTP affichée à la création doit être enrôlée dans un authenticator **avant**
d'activer `REQUIRE_MFA=true`. En production, `REQUIRE_MFA` vaut `true` par
défaut dans le compose.

### Clé maître, clé JWT et TLS

- `TEGBESSOU_MASTER_KEY` (32 octets base64) chiffre les secrets TOTP et les
  fichiers du coffre. Sauvegardez-la séparément des sauvegardes de données. Sa
  perte rend les fichiers `.enc` et les TOTP illisibles ; son remplacement
  nécessite une migration planifiée.
- La clé JWT PEM Ed25519 est montée en lecture seule dans
  `/run/secrets/jwt_ed25519`. La remplacer ou redémarrer avec une clé éphémère
  invalide les access/refresh tokens existants.
- Les certificats TLS sont `fullchain.pem` et `privkey.pem` dans
  `${TLS_CERT_DIR:-./deploy/nginx/certs}`. Après renouvellement, rechargez
  nginx :

```bash
docker compose -f docker-compose.prod.yml exec nginx nginx -t
docker compose -f docker-compose.prod.yml exec nginx nginx -s reload
```

### Rotation de `TEGBESSOU_MASTER_KEY`

Ne changez jamais la clé directement sur une base existante : les valeurs
`users.totp_secret` et les fichiers du volume `authorizations` deviendraient
indéchiffrables. Préparez une opération de réchiffrement (déchiffrement avec
l'ancienne clé, chiffrement avec la nouvelle) sur une copie restaurée, validez
la lecture des TOTP et des fichiers, puis basculez la clé et redémarrez la
Gateway.

## 5. Sauvegarde et restauration

Éléments à sauvegarder ensemble : base PostgreSQL, volume `authorizations` et
clé maître (dans un coffre de secrets distinct).

```bash
# Production (nom de projet Compose : tegbessou-prod).
docker compose -f docker-compose.prod.yml exec -T postgres \
  pg_dump -U "${POSTGRES_USER:-tegbessou_app}" \
  -d "${POSTGRES_DB:-tegbessou}" -Fc > "backup-$(date +%F).dump"
docker run --rm -v tegbessou-prod_authorizations:/data:ro -v "$PWD:/backup" \
  alpine tar czf "/backup/authorizations-$(date +%F).tgz" -C /data .

# Développement (nom de projet Compose : tegbessou) : remplacer le nom du
# volume par tegbessou_authorizations et retirer `-f docker-compose.prod.yml`.
```

Restauration : arrêtez la Gateway, recréez la base ou l'instance cible,
restaurez le dump avec `pg_restore`, restaurez le volume `authorizations`,
remettez la clé maître d'origine, démarrez la pile puis vérifiez
`GET /health/ready` et `GET /admin/audit` avec un compte admin.

Ne restaurez pas une sauvegarde partielle de `audit_log` : le journal est chaîné
et son intégrité est vérifiée à la lecture.

## 6. Audit et incidents de sécurité

### Contrôler le journal d'audit

Avec un jeton admin :

```bash
curl -fsS "http://127.0.0.1:8001/admin/audit?limit=100&offset=0" \
  -H "Authorization: Bearer $TOKEN"
```

La réponse doit contenir `integrity.ok=true`, `chain_valid=true` et
`truncate_guard_enabled=true`. Les champs utiles sont `action`, `actor_id`,
`engagement_id`, `target`, `params_json`, `prev_hash`, `entry_hash`.

### Violation de périmètre ou refus d'action

- `403` sur `POST /engagements/{id}/check-target` ou sur une mise en file de
  tâche : la cible n'est pas couverte par une règle `in_scope`, ou elle est
  exclue. Le refus est journalisé (`scope.violation`) ; ne contournez pas la
  règle, corrigez le périmètre avec l'opérateur autorisé.
- `403` sur une route d'écriture : rôle insuffisant (`viewer` < `analyst` <
  `lead` < `admin`).
- `400` à l'activation : autorisation absente ; enregistrez d'abord la pièce
  d'autorisation.

### Altération ou incohérence de l'audit

Si `integrity.ok` est faux ou `chain_valid=false` :

1. Ne tronquez pas `audit_log` et ne désactivez pas les triggers.
2. Isolez la pile ou la base concernée et conservez une copie des logs.
3. Identifiez le premier maillon incohérent à partir de la réponse API ou de la
   base restaurée sur un environnement d'investigation.
4. Remontez l'incident comme atteinte à l'intégrité ; restaurez uniquement
   depuis une sauvegarde saine et documentez la perte.

### Fuite de secret

- Révoquez le secret concerné côté fournisseur ou autorité émettrice.
- Remplacez la clé JWT ou le certificat TLS et redémarrez/rechargez.
- Pour une compromission de `TEGBESSOU_MASTER_KEY`, traitez comme une
  compromission du coffre : rotation planifiée et notification aux responsables.

## 7. Tâches d'exécution et egress

### Cycle normal d'une tâche

1. Créer un engagement actif (autorisation + scope) avec un compte `lead`.
2. Mettre en file une tâche avec un compte `analyst` :
   `POST /engagements/{id}/tasks/noop`, `/subfinder` ou `/httpx`.
3. Poller `GET /engagements/{id}/tasks/{task_id}` jusqu'à `done`, `failed`,
   `killed` ou `orphaned`.
4. Pour `subfinder`/`httpx`, le poll final persiste les actifs dans le schéma
   de l'engagement et ajoute une entrée `task.run`.

### Tâche bloquée ou à arrêter

```bash
curl -fsS -X POST "http://127.0.0.1:8001/engagements/$EID/tasks/$TID/kill" \
  -H "Authorization: Bearer $TOKEN"
```

Le kill positionne `job:cancel:<task_id>` dans Redis ; le worker arrête le
sous-processus et clôt la tâche en `killed`. Si le job arq n'existe plus, le
poll suivant clôt la tâche en `failed` avec `reason=orphaned`. Consultez
`docker compose logs worker gateway`.

### Worker sans connectivité réseau

Le worker ne doit **jamais** avoir de route Internet directe. En cas de sorties
vides ou de jobs réseau en échec silencieux :

```bash
docker compose ps
docker compose logs worker worker-netinit egress-gateway
docker compose exec worker sh -c "grep -c ' 00000000 ' /proc/net/route"   # doit valoir 1
docker compose exec worker python3 -c "import socket; socket.create_connection(('1.1.1.1', 22), timeout=5)"
```

La dernière commande doit échouer. Si la route manque après recréation du seul
worker : `docker compose up -d worker-netinit`. Si l'egress est en cause :
`docker compose restart egress-gateway` puis vérifiez les logs `deny.log`,
`http-deny.log` et `tls-egress.log`. Toute destination absente des allowlists
doit rester bloquée ; ne modifiez pas les allowlists pour « faire passer » un
job hors scénario autorisé.

### DNS filtré, panne de dnsmasq ou de l'amont

Le worker résout uniquement via `egress-gateway` (`dnsmasq` local, port 53).
dnsmasq n'a **aucun** serveur par défaut (`no-resolv`, `no-negcache`) ; il
n'interroge l'unique amont `EGRESS_DNS_UPSTREAM` que pour les noms de la
politique active A∪B (fragment `/etc/dnsmasq.d/egress.conf`), et refuse le
reste (`REFUSED`). En v1, l'amont est un **littéral** IPv4/IPv6 avec port
optionnel `#port` (défaut documenté `9.9.9.9`, jamais de hostname ni de
second résolveur). Une variable **vide** est refusée (seule l'absence de la
variable utilise le défaut). Ne modifiez jamais `EGRESS_DNS_UPSTREAM` pour
« débloquer » un nom : corrigez la politique signée ou l'exploitation, le
fail-closed doit rester actif.

Contrôles de santé DNS en développement :

```bash
# Fragment courant et état actif (sans server= = deny)
docker compose exec egress-gateway cat /etc/dnsmasq.d/egress.conf
docker compose exec egress-gateway cat /etc/nginx/generated/active.json

# Processus dnsmasq et journal
docker compose exec egress-gateway pgrep -a -x dnsmasq
docker compose exec egress-gateway tail -n 80 /var/log/egress/dnsmasq.log

# Résolution depuis le worker : un nom hors politique doit être REFUSED
docker compose exec worker python3 - <<'PY'
import socket, struct
def q(name):
    p = struct.pack("!HHHHHH", 1, 0x0100, 1, 0, 0, 0)
    for label in name.split("."):
        p += bytes([len(label)]) + label.encode()
    p += b"\x00" + struct.pack("!HH", 1, 1)
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.settimeout(5)
    s.sendto(p, ("10.90.0.2", 53)); data, _ = s.recvfrom(4096); s.close()
    print(name, "rcode=", struct.unpack("!H", data[2:4])[0] & 0xF)
q("blocked.example.org")  # doit afficher rcode= 5 (REFUSED)
PY

# Configuration d'amont : refus immédiat au démarrage si invalide (code 2)
docker compose exec -T -e EGRESS_DNS_UPSTREAM=resolver.example.com \
  egress-gateway python3 -m app.security.egress_watcher \
  --policy-dir /etc/egress/dynamic --state-dir /tmp/dns-check \
  --public-key /etc/egress/keys/egress-policy.pub; echo "rc=$?"
```

Conduite en incident :

- **Amont DNS injoignable** : les réponses déjà en cache positif restent
  servies jusqu'à leur TTL ; tout nouveau nom échoue fail-closed (timeout ou
  `SERVFAIL`, jamais de réponse positive inventée). Vérifier la joignabilité
  de l'adresse `EGRESS_DNS_UPSTREAM` depuis le sas, corriger le réseau/amont
  puis rejouer une requête : la reprise se fait sans redémarrage de dnsmasq
  (le fragment est inchangé). Ne basculez pas improvisément sur un autre
  résolveur : un changement d'amont est une décision d'exploitation (D4 v1).
- **dnsmasq arrêté/crashé** : la boucle de supervision de `entrypoint.sh` le
  relance sous 0,2 s avec le fragment courant ; `pgrep -a -x dnsmasq` montre
  un nouveau PID sans que nginx ni le conteneur n'aient redémarré. Si le
  conteneur redémarre en boucle, lire `docker compose logs egress-gateway`
  (erreur de conf, binaire absent, permissions) ; ne contournez pas en
  supprimant le filtrage.
- **Activation refusée pour amont invalide** : l'erreur `amont DNS invalide`
  est journalisée et le fragment deny précédent est conservé (fail-closed).
  Corriger `EGRESS_DNS_UPSTREAM` (littéral IPv4/IPv6, port optionnel
  `#port`), recréer le sas avec
  `EGRESS_DYNAMIC=1 EGRESS_WATCHER_ENABLED=1` puis vérifier le fragment et le
  journal avant de republier.
- **Révocation pendant panne** : le chemin deny n'écrit aucun `server=` et
  n'est pas bloqué par un amont invalide ; il doit toujours pouvoir
  remplacer le fragment par le deny et redémarrer dnsmasq (PID changé, cache
  vidé). En cas de PIDfile obsolète, le repli `pgrep` retrouve le processus
  réel ; une erreur réelle d'arrêt est journalisée et le watcher réessaie.
- **Après incident** : vérifier `active.json`, absence de `server=` en deny,
  `target.test` refusé hors politique et aucun élargissement A∪B. Réserves
  hors périmètre : R1 (CNAME complet amont vers cible publique hors
  politique), R5 (`EGRESS_DNS_REBIND_OK` alias de test → B5.2.5.3), preuve
  réseau complète Worker→Egress pour réponses privées.

Procédures détaillées et commandes de reproduction : `egress-gateway/README.md`
section « Résilience dnsmasq et amont DNS (B5.2.3.4) ».

### Jobs `subfinder`/`httpx` et allowlist

En développement, `egress-gateway` charge
`policy/allowlist-osint.conf` et `policy/allowlist-target-test.conf`. La cible
active autorisée par défaut est la cible de test (`example.com`) ; les sources
OSINT passives de subfinder sont dans l'allowlist B. Pour vérifier une cible
autorisée, suivez `egress-gateway/README.md` et contrôlez les logs du sas. La
génération dynamique de l'allowlist A par engagement n'est pas encore
implémentée.

## 8. Diagnostic par symptôme

| Symptôme | Premiers gestes |
|---|---|
| `POST /auth/login` renvoie `401` | Vérifier email/mot de passe ; si `REQUIRE_MFA=true`, vérifier le code TOTP et l'heure de l'authenticator |
| `GET /health/ready` renvoie `503` | Lire `db`/`redis` dans la réponse ; vérifier `docker compose ps` et les logs PostgreSQL/Redis |
| Gateway en redémarrage | Vérifier `TEGBESSOU_MASTER_KEY`, `JWT_PRIVATE_KEY_PATH` lisible, secrets montés |
| Erreur TLS ou redirection incorrecte | Vérifier `PUBLIC_DOMAIN`, `fullchain.pem`, `privkey.pem`, puis `nginx -t` |
| Dashboard vide ou `/api/*` en `404` en production | Limite connue du BFF squelette : seuls `/health` et `/api/health` sont relayés |
| `409` à la création d'autorisation | Une autorisation existe déjà pour cet engagement ; ne pas en créer une seconde |
| `409` à l'activation | L'engagement n'est pas `draft` ou une opération incompatible est en cours |
| Assets absents après un job `done` | Vérifier les logs worker/sas, la route par défaut et l'allowlist ; le poll doit être appelé après la fin du job |
| Résolutions DNS en `REFUSED` | Vérifier l'état actif et le fragment dnsmasq (`server=` absent = deny), la politique signée et le journal dnsmasq ; ne pas élargir `EGRESS_DNS_REBIND_OK` ni modifier l'amont |
| Noms autorisés en timeout/`SERVFAIL` | Panne de l'amont `EGRESS_DNS_UPSTREAM` ou dnsmasq arrêté : vérifier `pgrep -a -x dnsmasq`, logs dnsmasq/entrypoint et joignabilité de l'amont ; le cache positif reste borné au TTL |
| Activation refusée : `amont DNS invalide` | `EGRESS_DNS_UPSTREAM` vide/hostname/injection : utiliser un littéral IPv4/IPv6 (`#port` optionnel), recréer le sas avec `EGRESS_DYNAMIC=1 EGRESS_WATCHER_ENABLED=1` ; le deny précédent est conservé |
| `GET /admin/audit` renvoie `403` | Le compte n'a pas le rôle `admin` |
| Base corrompue ou perdue | Restaurer dump + volume `authorizations` + clé maître, puis vérifier l'audit avant reprise |
