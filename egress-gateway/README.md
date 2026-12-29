# egress-gateway (E3a + allowlist B réelle E3b)

Sidecar d'egress du worker. Deny-par-défaut : le worker ne peut atteindre
que ce que cette passerelle autorise explicitement. Voir
`docs/E3_EGRESS_DESIGN.md` (suivi privé) pour la conception complète.

## Ce que ça fait

- Le worker n'a **aucune route Internet directe** : il est sur `worker_net`
  (`internal: true`, donc aucune NAT Docker vers l'extérieur). Le service
  jetable `worker-netinit` (partage le netns du worker, `NET_ADMIN` le temps
  d'une seule commande, puis s'arrête) réécrit sa route par défaut vers l'IP
  statique d'egress-gateway — le worker lui-même ne reçoit jamais cette
  capability.
- **HTTP** (port 80) : filtrage par en-tête `Host`, en clair.
- **HTTPS** (port 443) : filtrage par **SNI** (lu dans le ClientHello TLS,
  `ssl_preread`), **sans déchiffrer** — aucune clé privée, aucune CA
  injectée dans le worker. La connexion autorisée est relayée en TCP brut,
  octet pour octet, vers la vraie origine.
- **DNS** : le worker pointe directement sur cette passerelle comme
  résolveur (`dns:` dans docker-compose.yml) — le résolveur interne de
  Docker (127.0.0.11) refuse de transiter les requêtes externes sur un
  réseau `internal: true`, donc ce n'est de toute façon pas une option pour
  le worker. nftables redirige en plus tout `:53` sortant du worker vers
  `dnsmasq` local, qui est le seul résolveur que le worker peut atteindre.
- **Tout le reste** (autre port/protocole) : bloqué par nftables
  (chaîne `forward`, `policy drop` + règle terminale loggée via ulogd).

## Piège worker-netinit (route par défaut perdue après un rebuild)

`worker-netinit` est un service jetable (`restart: "no"`) : il tourne une
fois, pose `ip route replace default via 10.90.0.2` dans le netns du worker,
puis s'arrête. Il ne se relance **pas automatiquement** juste parce que le
conteneur `worker` est recréé (rebuild d'image, `docker compose up -d --build
worker` ciblé, etc.) — un `network_mode: "service:worker"` s'attache au netns
du worker *actuel* à son propre démarrage, pas en continu.

Symptôme si la route manque : un job réseau (httpx, subfinder) ressort
`status: done`, `exit_code: 0`, mais **`stdout` vide** — aucune exception,
aucun log d'erreur, car `network is unreachable` est avalé silencieusement
par l'outil. Aucun asset n'est jamais persisté, mais rien ne le signale côté
job. C'est un piège vécu en pratique (voir historique de
`app/wrappers/httpx.py`), pas hypothétique.

Deux filets contre ça :
1. Le worker attend lui-même sa route par défaut avant de laisser tourner
   arq (`gateway/scripts/wait_for_egress_route.py`, appelé par le `command`
   du service `worker` dans docker-compose.yml) — si `worker-netinit` n'a
   jamais tourné ou a échoué, arq ne démarre jamais et le conteneur
   s'arrête (visible dans `docker compose ps`), plutôt que de traiter des
   jobs qui échoueront tous en silence.
2. Si vous recréez le worker manuellement en ciblant seulement ce service
   (au lieu de `docker compose up -d` sur toute la stack), relancez aussi
   explicitement :
   ```
   docker compose up -d worker-netinit
   ```
   Vérification rapide de la route :
   ```
   docker compose exec worker sh -c "grep -c ' 00000000 ' /proc/net/route" # doit être 1
   ```

## Provisionnement de l'environnement de test runtime Egress (M2)

Les harnais runtime (`runtime_egress_b5219.py`, `runtime_dns_b5236.py`)
exigent un environnement **entièrement provisionné**. Sans cela, en
environnement propre (runner CI jetable, volumes locaux neufs), le harnais
échoue en cascade : schéma PostgreSQL absent (erreur SQLAlchemy `f405` sur
`users` dans le driver) et clé privée Ed25519 générée avec le UID de
l'hôte/runner, non lisible par `appuser` (UID 1000) du conteneur gateway
(`PermissionError /run/egress-keys/egress-policy.key`). Les démonstrations
B5 réussies dépendaient d'un état local préexistant (volume pgdata déjà
migré, UID hôte == appuser) — le script suivant supprime cette dépendance.

Provisionnement : `gateway/scripts/provision_egress_runtime.sh` (idempotent,
fail-closed — chaque prérequis est vérifié **dans les conteneurs réels**) :

```bash
# 1. Clés Ed25519 éphémères — AVANT l'up : le watcher du sas charge la clé
#    publique au démarrage (entrypoint.sh, pid critique).
bash gateway/scripts/provision_egress_runtime.sh keys

# 2. Stack complète (profil test) + attente de readiness (cf. egress-ci.yml)
EGRESS_DYNAMIC=1 EGRESS_WATCHER_ENABLED=1 EGRESS_DNS_UPSTREAM=127.0.0.11 \
EGRESS_ENVIRONMENT=test EGRESS_DNS_REBIND_OK=target.test,other.test \
  docker compose --profile egress-test up -d --build

# 3. Provisionnement : permissions des clés (propriétaire exact = appuser,
#    600 — jamais élargi), dynamic/ accessible (gateway + hôte), migrations
#    alembic, premier utilisateur, vérifications fail-closed dans les
#    conteneurs.
bash gateway/scripts/provision_egress_runtime.sh env

# 4. Harnais (60 vérifications, rapport JUnit) puis DoH/DoT (réutilise
#    l'engagement ENG_A créé par le setup de b5219).
python3 gateway/tests/runtime_egress_b5219.py --junit artifacts/runtime-junit.xml
python3 gateway/tests/runtime_dns_b5236.py
```

La même procédure est exécutée par le job `egress-runtime-docker` du
workflow `egress-ci` — procédures locales et CI identiques (M2, portabilité).

Invariants de sécurité : la clé privée reste **600** avec pour propriétaire
exact `appuser` (UID résolu depuis l'image — jamais world-readable, jamais
de clé dans `dynamic/`) ; `dynamic/` ne contient que des **politiques
signées publiques** (a+rwX, mécanisme éprouvé du commit d004dcf) ; les
identifiants du premier utilisateur sont des **credentials de test
éphémères** (générés si absents, jamais commités, base de test jetable
uniquement).

## Fournir la politique (allowlist)

Un fichier par politique, un nom d'hôte par ligne, `#` pour commentaire.
Monté en lecture seule dans le conteneur (`/etc/egress/policy/...`) — **le
worker n'y a ni accès réseau ni accès disque**, il ne peut jamais la modifier.

Pour appliquer un changement de politique :
```
docker compose restart egress-gateway
```
(l'entrypoint régénère les maps nginx au démarrage à partir du fichier monté)

- `policy/allowlist-test.conf` : allowlist de TEST (E3a), `example.com` — sert
  aux vérifications manuelles de la barrière ci-dessous, à vide de tout outil
  réel.
- `policy/allowlist-osint.conf` : **allowlist B (E3b)**, sources passives fixes
  de subfinder, sans clé API — voir ce fichier pour la correspondance exacte
  source → endpoint (vérifiée contre le code source de subfinder v2.16.0, pas
  supposée) et les sources volontairement exclues.
- `policy/allowlist-target-test.conf` : **allowlist A de TEST (E3 final)**,
  `example.com` — la cible in-scope pour httpx (trafic ACTIF). Voir
  « Mécanisme de l'allowlist A » ci-dessous.

`EGRESS_POLICY_FILE` (dans `docker-compose.yml`) charge les deux fichiers
**ensemble**, séparés par `:` — c'est `entrypoint.sh` qui fusionne les hôtes
des deux dans les mêmes maps nginx. Toujours un seul sas, une seule politique
pour tout le stack ; tout hôte absent des deux fichiers reste refusé
(deny-par-défaut inchangé).

## Mécanisme de l'allowlist A (cibles in-scope, E3 final)

Contrairement à l'allowlist B (sources OSINT, curée une fois pour toutes),
l'allowlist A devrait en théorie suivre le scope de CHAQUE engagement,
résolu dynamiquement à l'activation (voir `docs/E3_EGRESS_DESIGN.md` §6).
Cette PR ne construit **pas** ce mécanisme dynamique : `allowlist-target-test.conf`
est un fichier **statique**, au même patron que `allowlist-osint.conf`,
contenant la cible du scénario de démonstration (`example.com`). C'est un
scaffolding de preuve — il prouve que httpx sort bien par l'allowlist A côté
sas, pas que l'allowlist A se régénère automatiquement par engagement.

La génération dynamique par engagement (résoudre le scope actif, pousser la
politique résultante à la passerelle — fichier régénéré + `docker compose
restart egress-gateway`, ou une future API interne) reste explicitement hors
périmètre, tracée comme itération séparée (B5, cf. §6/§10 du design doc) —
pas traitée ici. Ne pas confondre : le Scope Enforcer applicatif (barrière 1,
toujours actif, cf. plus bas) refuse déjà toute cible hors scope AVANT la
mise en file ; l'allowlist A statique de cette PR est la barrière 2 (réseau),
volontairement restreinte à la seule cible de démonstration pour ne pas
élargir le sas au-delà du strict nécessaire.

## Lire les logs de refus

```
docker compose logs -f egress-gateway
```
Trois flux fusionnés sur stdout :
- `deny.log` (nftables/ulogd) : tout paquet non-DNS/HTTP/HTTPS refusé au
  niveau L3/L4, avec IP/port source et destination.
- `http-deny.log` (nginx) : requêtes HTTP dont le `Host` n'est pas autorisé
  (403).
- `tls-egress.log` (nginx stream) : chaque connexion HTTPS interceptée, avec
  le SNI demandé et l'upstream choisi (`127.0.0.1:1` = refusé, non
  atteignable = refus immédiat côté client).

## Vérifier la barrière (E3a, à vide)

```
make up
docker compose exec worker python3 -c "
import socket, ssl
ctx = ssl.create_default_context()
s = ctx.wrap_socket(socket.create_connection(('example.com', 443), timeout=6), server_hostname='example.com')
print('OK', s.version())"                              # doit réussir

docker compose exec worker python3 -c "
import socket, ssl
ctx = ssl.create_default_context()
ctx.wrap_socket(socket.create_connection(('example.org', 443), timeout=6), server_hostname='example.org')"
                                                          # doit échouer (SSLEOFError)
docker compose logs egress-gateway | grep example.org    # refus loggé avec le SNI

docker compose exec worker python3 -c "
import socket
socket.create_connection(('1.1.1.1', 22), timeout=5)"    # doit échouer : aucune route directe

docker compose exec worker python3 -c "
import socket
socket.create_connection(('postgres', 5432), timeout=3)" # doit échouer (régression E1)
docker compose exec worker env | grep -i postgres        # doit être vide
```

## Vérifier subfinder à travers le sas (E3b)

Preuve de bout en bout : scope → enqueue → worker → sas d'egress (allowlist B)
→ résultat → persistance → audit.

```
make up
make create-admin   # ADMIN_EMAIL=... ADMIN_PASSWORD=... si non interactif

TOKEN=$(curl -s -X POST http://127.0.0.1:8001/auth/login -H "Content-Type: application/json" \
  -d '{"email":"<ADMIN_EMAIL>","password":"<ADMIN_PASSWORD>"}' | jq -r .access_token)

# 1. Engagement actif + cible in-scope.
EID=$(curl -s -X POST http://127.0.0.1:8001/engagements -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" -d '{"name":"e3b","mode":"ctf"}' | jq -r .id)
curl -s -X POST "http://127.0.0.1:8001/engagements/$EID/authorization" -H "Authorization: Bearer $TOKEN" \
  -F source_kind=program_url -F program_url=https://p/rules
curl -s -X POST "http://127.0.0.1:8001/engagements/$EID/activate" -H "Authorization: Bearer $TOKEN"
curl -s -X POST "http://127.0.0.1:8001/engagements/$EID/scope" -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" -d '{"kind":"domain","value":"hackerone.com","disposition":"in_scope"}'

# 2. Job subfinder réel sur la cible in-scope.
TID=$(curl -s -X POST "http://127.0.0.1:8001/engagements/$EID/tasks/subfinder" \
  -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
  -d '{"target":"hackerone.com"}' | jq -r .id)

# 3. Attendre la fin du job, puis poller (le poll persiste assets + audit).
sleep 20
curl -s "http://127.0.0.1:8001/engagements/$EID/tasks/$TID" -H "Authorization: Bearer $TOKEN"
# -> {"status":"done", ...}

# 4. Les 8 sources OSINT contactées apparaissent, AUCUNE en refus, dans les logs du sas.
docker compose logs egress-gateway | grep -E \
  "api.hackertarget.com|rapiddns.io|anubisdb.com|www.sitedossier.com|web.archive.org|certificatedetails.com|index.commoncrawl.org|api.sub.md"
docker compose logs egress-gateway | grep -iE "deny|403" | grep -E \
  "api.hackertarget.com|rapiddns.io|anubisdb.com|www.sitedossier.com|web.archive.org|certificatedetails.com|index.commoncrawl.org|api.sub.md"
# -> ne doit rien renvoyer : aucune des 8 sources n'a été bloquée.

# 5. Deny-par-défaut TOUJOURS intact : une destination hors allowlist reste bloquée.
docker compose exec worker python3 -c "
import socket, ssl
ctx = ssl.create_default_context()
ctx.wrap_socket(socket.create_connection(('example.org', 443), timeout=6), server_hostname='example.org')"
                                                          # doit échouer (SSLEOFError)
docker compose logs egress-gateway | grep example.org    # refus loggé

# 6. Scope enforcé : cible hors scope refusée avant même la mise en file.
curl -s -o /dev/null -w "%{http_code}\n" -X POST "http://127.0.0.1:8001/engagements/$EID/tasks/subfinder" \
  -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
  -d '{"target":"hors-scope.example"}'
# -> 403 (+ ligne audit "scope.violation" — voir table audit_log)

# 7. Régression E1/E3a : le worker n'a toujours aucun accès direct DB/Internet.
docker compose exec worker python3 -c "
import socket
socket.create_connection(('postgres', 5432), timeout=3)" # doit échouer
docker compose exec worker env | grep -i postgres         # doit être vide
```

Les sources sans clé peuvent renvoyer 0 résultat pour un domaine donné sans
que ce soit un échec de la barrière (c'est le contenu OSINT qui varie, pas le
filtrage réseau) — ce qui compte pour la preuve E3b est l'absence de refus
dans les logs du sas pour les 8 hôtes de l'allowlist B, pas le nombre exact de
sous-domaines trouvés.

## Refus HTTP identifiable (`X-Egress-Denied`) et non-persistance côté collecteur

Le bloc HTTP (port 8080) du sas répond `403` en clair à toute requête dont le
`Host` n'est pas autorisé — c'est une vraie réponse HTTP, pas un refus de
connexion. Sans précaution, un outil actif comme httpx interprète cette
réponse comme un hôte vivant et la ferait persister à tort comme asset. Deux
filets indépendants évitent ça (défense en profondeur — si l'un est
contourné/indisponible, l'autre rattrape) :

1. **En-tête distinctif** : `add_header X-Egress-Denied 1 always;` est ajouté
   juste avant le `return 403;` (`always` garantit l'envoi même sur cette
   réponse d'erreur). `HttpxWrapper.build_args` (`gateway/app/wrappers/httpx.py`)
   passe `-include-response-header` pour que httpx expose les en-têtes de
   réponse dans son JSON — sous la clé `header` (un objet, PAS `raw_header` :
   ce champ n'existe pas dans le JSON de httpx v1.12.0, confirmé contre
   `runner/types.go` ; une version antérieure du code s'y fiait à tort, ce
   qui rendait ce filet mort en silence, rattrapé par le seul repli
   signature ci-dessous). `HttpxWrapper.parse` écarte toute entrée dont
   `header.x_egress_denied` (clé normalisée, tiret -> underscore) est
   présent, avant toute création de `WrapperItem`.
2. **Repli signature** : au cas où l'en-tête ne serait pas émis/capturé
   (mauvaise version de httpx, flag oublié, autre chemin de refus…),
   `HttpxWrapper.parse` écarte aussi toute entrée dont le triplet
   `(webserver, status_code, content_length)` correspond exactement à la
   signature de la page d'erreur 403 nue de nginx observée en test :
   `nginx/1.27.5`, `403`, `153` octets. Ce repli n'écarte que cette
   signature exacte — un vrai 403 de la cible (autre serveur, autre taille)
   reste persisté normalement.

Le `403` lui-même n'est **pas** modifié (pas de `444`, pas de fermeture
brute) : c'est une réponse HTTP correcte, juste identifiable.

## httpx : échec rapide sur une cible bloquée par le sas

`HttpxWrapper.build_args` passe systématiquement `-timeout <n>` (défaut 7s,
configurable via le constructeur) et `-retries 0` : sans ça, httpx retente
la cible pendant ~30s avant d'être tué par le timeout du job
(`run_httpx`/`timeout_seconds`, défaut 60s, et `job_timeout` arq = 90s dans
`gateway/app/worker.py`) — un `exit_code -9` au lieu d'un échec propre en
quelques secondes. `-timeout 7` reste largement en-deçà de ces deux bornes,
donc une cible bloquée par le sas fait désormais échouer le job en
quelques secondes, pas en attendant le timeout global du job.

## Piège mem_limit (jobs httpx concurrents tués/ralentis en silence)

Le worker exécute jusqu'à `max_jobs = 4` (`gateway/app/worker.py`) jobs
subprocess en parallèle. Un seul processus httpx avec les flags par défaut
du wrapper (`-tech-detect` charge la base d'empreintes Wappalyzer en
mémoire) atteint **~230MB de RSS à lui seul**, mesuré via
`/proc/<pid>/status` (`VmRSS`). Avec l'ancien `mem_limit: 256m`, deux httpx
simultanés suffisaient à dépasser le cgroup et déclenchaient l'OOM killer
du noyau (visible dans `dmesg` : `Memory cgroup out of memory: Killed
process ... (httpx)`, et dans `/sys/fs/cgroup/memory.events` :
`oom_kill > 0`) :
- l'un des deux jobs est tué (`exit_code -9`/`137`) ;
- l'autre **survit mais est ralenti d'un facteur ~20-40** (d'~1s à 30-40s)
  par la pression mémoire du cgroup (reclaim), sans rapport avec les flags
  httpx, `-timeout`, ou une quelconque saturation du sas — vérifié en
  isolant la variable (même charge système, seul `mem_limit` change).

`mem_limit` est maintenant `1024m` (voir commentaire dans
`docker-compose.yml`), dimensionné pour 4 httpx concurrents avec marge.
Si vous ajoutez un outil plus gourmand en mémoire au worker, revérifiez ce
budget de la même façon (RSS solo × `max_jobs`, jamais en extrapolant).

## Vérifier httpx à travers le sas (E3 final)

Preuve de bout en bout : scope → enqueue → worker → sas d'egress (allowlist A,
cible de TEST) → résultat → persistance (assets `kind=host`) → audit. Suite
directe du scénario subfinder ci-dessus (même engagement, ou un nouveau).

```
TOKEN=$(curl -s -X POST http://127.0.0.1:8001/auth/login -H "Content-Type: application/json" \
  -d '{"email":"<ADMIN_EMAIL>","password":"<ADMIN_PASSWORD>"}' | jq -r .access_token)

EID=$(curl -s -X POST http://127.0.0.1:8001/engagements -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" -d '{"name":"e3-final","mode":"ctf"}' | jq -r .id)
curl -s -X POST "http://127.0.0.1:8001/engagements/$EID/authorization" -H "Authorization: Bearer $TOKEN" \
  -F source_kind=program_url -F program_url=https://p/rules
curl -s -X POST "http://127.0.0.1:8001/engagements/$EID/activate" -H "Authorization: Bearer $TOKEN"
# La cible in-scope DOIT être la même que l'allowlist A de test
# (policy/allowlist-target-test.conf) pour que le job sorte réellement du sas.
curl -s -X POST "http://127.0.0.1:8001/engagements/$EID/scope" -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" -d '{"kind":"domain","value":"example.com","disposition":"in_scope"}'

# 1. Job httpx réel sur la cible in-scope == cible de l'allowlist A.
TID=$(curl -s -X POST "http://127.0.0.1:8001/engagements/$EID/tasks/httpx" \
  -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
  -d '{"target":"example.com"}' | jq -r .id)

sleep 10
curl -s "http://127.0.0.1:8001/engagements/$EID/tasks/$TID" -H "Authorization: Bearer $TOKEN"
# -> {"status":"done", ...}

# 2. httpx a bien contacté example.com par le sas, aucun refus loggé pour cet hôte.
docker compose logs egress-gateway | grep -i "example.com" | grep -viE "deny|403"
docker compose logs egress-gateway | grep -iE "deny|403" | grep -i "example.com"
# -> ne doit rien renvoyer.

# 3. L'hôte vivant est persisté en assets (kind=host, discovered_by=httpx) + audit task.run.
SCHEMA=$(docker compose exec -T postgres psql -U ${POSTGRES_USER:-tegbessou_app} \
  -d ${POSTGRES_DB:-tegbessou} -tAc "SELECT schema_name FROM engagements WHERE id='$EID'")
docker compose exec -T postgres psql -U ${POSTGRES_USER:-tegbessou_app} -d ${POSTGRES_DB:-tegbessou} \
  -c "SELECT kind, value, discovered_by FROM \"$SCHEMA\".assets;"
# -> kind=host, discovered_by=httpx, value contient example.com

# 4. Scope enforcé : cible hors scope refusée avant même la mise en file.
curl -s -o /dev/null -w "%{http_code}\n" -X POST "http://127.0.0.1:8001/engagements/$EID/tasks/httpx" \
  -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
  -d '{"target":"hors-scope.example"}'
# -> 403 (+ ligne audit "scope.violation")

# 5. Le sas ne fait PAS confiance au seul scope applicatif : même en mettant
# artificiellement une cible in-scope QUI N'EST PAS dans l'allowlist A de
# test, le job doit rester bloqué au niveau réseau (timeout/échec du poll, ou
# `failed` selon le comportement de httpx sur une connexion refusée).
curl -s -X POST "http://127.0.0.1:8001/engagements/$EID/scope" -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" -d '{"kind":"domain","value":"example.org","disposition":"in_scope"}'
TID2=$(curl -s -X POST "http://127.0.0.1:8001/engagements/$EID/tasks/httpx" \
  -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
  -d '{"target":"example.org"}' | jq -r .id)
sleep 10
curl -s "http://127.0.0.1:8001/engagements/$EID/tasks/$TID2" -H "Authorization: Bearer $TOKEN"
# -> httpx échoue à se connecter (hôte hors allowlist A) : la tâche ne persiste aucun asset.
docker compose logs egress-gateway | grep -i "example.org"   # refus loggé (SNI/Host)

# 6. Étanchéité des deux allowlists chargées ensemble : subfinder n'atteint
# QUE les 8 sources OSINT (allowlist B), jamais example.com (allowlist A) ;
# httpx n'atteint QUE la cible donnée (ici example.com), jamais une source
# OSINT. Ce n'est pas une propriété du sas seul (les deux hôtes sont
# effectivement autorisés par la politique combinée) mais de la commande
# construite par chaque wrapper : `SubfinderWrapper.build_args` ne passe
# jamais `-u example.com`, `HttpxWrapper.build_args` ne référence jamais les
# hôtes OSINT. Le job subfinder de la section précédente (E3b) reste
# reproductible ici sans régression :
docker compose logs egress-gateway | grep -c "example.com"    # > 0 (httpx, cette section)
docker compose logs egress-gateway | grep -iE \
  "api.hackertarget.com|rapiddns.io|anubisdb.com|www.sitedossier.com|web.archive.org|certificatedetails.com|index.commoncrawl.org|api.sub.md" \
  | grep -c "example.com"                                      # -> 0 : aucune ligne ne mélange les deux

# 7. Régression E1/E3a/E3b : le worker n'a toujours aucun accès direct DB/Internet.
docker compose exec worker python3 -c "
import socket
socket.create_connection(('postgres', 5432), timeout=3)" # doit échouer
docker compose exec worker env | grep -i postgres         # doit être vide
```

## Limites connues (honnêtes, pour E3a)

- **DNS non filtré par nom** *(état E3a — supplanté par le mode dynamique
  B5.2.1/B5.2.3 : le filtrage par nom A∪B est désormais actif, voir la
  section « DNS : filtrage A∪B, réponses IP privées et rebinding » ci-dessous)* :
  le résolveur contrôlé (`dnsmasq`) résout
  actuellement n'importe quel domaine ; le contrôle réel se fait en aval,
  sur la connexion (Host/SNI + nftables), pas sur la résolution elle-même.
  Filtrer aussi les noms résolus (bloquer une résolution DNS vers un domaine
  hors allowlist, pas seulement la connexion qui suit) est une itération
  future, pas un besoin d'E3a puisqu'aucun outil réel n'est branché ici.
- **SNI chiffré (ECH)** : si une origine utilise Encrypted Client Hello, le
  SNI n'est plus lisible en clair et le filtrage par nom échoue pour cette
  connexion. Repli prévu : nftables (IP) ou refus — pas traité dans E3a.
- **Redis comme relais potentiel** : Redis est rattaché à `worker_net` pour
  que le worker le joigne directement (hors passerelle, cf. topologie). Ce
  n'est PAS une route de sortie réseau : Redis ne proxifie ni ne relaie de
  trafic arbitraire, et il n'est lui-même joignable par le worker que pour
  le protocole Redis (queue arq). Un abus applicatif de Redis comme canal de
  données (ex. faire transiter des octets arbitraires dans des clés/valeurs
  et que le worker les relaie ensuite) est une question de
  confiance applicative sur le contrat de job (couverte par le Scope
  Enforcer et la chaîne d'audit, hors périmètre réseau d'E3a), pas une
  brèche dans la barrière d'egress elle-même.

## DNS : filtrage A∪B, réponses IP privées et rebinding (B5.2.3, DEC-012)

État vérifié (missions B5.2.3.1/B5.2.3.2, preuves reproductibles —
`gateway/tests/dns_cname_probe_b5231.py`, `gateway/tests/dns_rebind_probe_b5232.py`,
`gateway/tests/runtime_dns_b5231.py`, `gateway/tests/test_egress_dns_filtering.py`,
`gateway/tests/test_egress_dns_rebinding.py`) ; comportement dnsmasq réel
vérifié sur le binaire du sas (2.90) et l'hôte (2.91) — identique.

### Filtrage par nom (B5.2.3.1)

Le watcher écrit un fragment dnsmasq (`/etc/dnsmasq.d/egress.conf`) avec une
ligne `server=/nom/<upstream>` par nom de la politique active A∪B (trié,
dédupliqué) ; la conf dynamique (`dnsmasq-dynamic.conf`) porte `no-resolv`
et **aucun serveur par défaut** : tout nom hors A∪B reçoit REFUSED sans
transiter. Parité AAAA vérifiée. Réserve R1 (B5.2.3.1, conservée) : une
chaîne CNAME **complète** fournie par l'amont récursif vers une cible HORS
politique relaie l'adresse publique de cette cible (le mécanisme fragment ne
filtre pas les enregistrements de réponse par nom propriétaire) ; les
adresses **privées** de chaînes sont quant à elles refusées (ci-dessous).
Décision propriétaire requise pour tout changement — aucune refonte engagée.

### Réponses vers IP privées — contrat D2 (B5.2.3.2)

En v1, **toute réponse DNS amont portant une adresse IP privée est refusée** ;
aucune exception générale. Mécanisme : `bogus-priv` + `stop-dns-rebind`
(toujours présents dans le fragment, y compris sans politique active).
Comportement réel vérifié (dnsmasq 2.90/2.91) :

- plages refusées dans les réponses : IPv4 privées (RFC1918), loopback,
  link-local, et plages non routables/documentation (TEST-NET…) ; IPv6 :
  ULA, link-local, loopback, adresses mappées vers un espace privé ;
- forme du refus : la réponse est **vidée** (NOERROR/NODATA) — aucune adresse
  interdite n'est remise au client ; une réponse mixte (adresse publique +
  adresse privée) est entièrement vidée (fail-closed) ;
- rebinding : motif « réponse publique à TTL court puis bascule vers IP
  privée » refusé de façon déterministe (chaque réponse amont est revérifiée) ;
- CNAME vers IP privée (chaîne complète ou saut suivant) : refusé ;
- `rebind-localhost-ok` n'est **jamais** émis : le loopback reste refusé ;
- reverse lookups : dans la conf dynamique, toute requête `in-addr.arpa` est
  REFUSED sans transiter (aucune ligne `server=` ne les couvre). L'effet
  bloquant documenté de `bogus-priv` n'a pas été observé sur les formes de
  serveur explicites (2.90/2.91) ; la protection effective est `no-resolv`
  + l'absence de serveur pour `in-addr.arpa`. `bogus-priv` reste au fragment
  par contrat (défense en profondeur).

**Conséquence documentée (D2, explicite)** : en v1, une cible interne
légitime dont le nom ne résout que vers une IP privée (RFC1918, loopback,
link-local) n'est **pas atteignable par résolution DNS contrôlée** (nftables
bloque de toute façon les IP privées en aval — chaîne `forward` en deny).
Seule exception autorisée : les enregistrements internes **explicites** de
la conf dynamique (`host-record=redis,10.90.0.3` pour le flux file de jobs —
les réponses locales ne sont pas des réponses amont, donc non soumises au
contrat rebinding). Toute exception future pour des cibles internes
légitimes serait une **décision du propriétaire** (nouveau contrat), pas une
option d'implémentation.

### `EGRESS_DNS_REBIND_OK` — alias de test uniquement

- Réservé aux **alias de test explicitement autorisés** (environnement de
  test local : `target.test`, `other.test` — aliases Docker résolus vers des
  IP privées contrôlées). **Vide par défaut** (`docker-compose.yml` :
  `${EGRESS_DNS_REBIND_OK:-}`) et **jamais peuplé en production** (DEC-011).
- Chargement : variable d'environnement du sas uniquement →
  `rebind_ok_from_environ` (validation stricte, garde B5.2.5.3) →
  `_apply_runtime` → `write_dnsmasq_fragment(rebind_ok=...)` → une ligne
  `rebind-domain-ok=/<alias>/` par entrée. **Jamais issue de la politique
  publiée** (le modèle `EgressPolicy` n'a aucun champ de ce type ; le volume
  partagé ne peut pas la porter).
- Effet vérifié : pour un domaine exempté, les réponses amont à IP privée
  sont autorisées (contrat des tests locaux) ; l'exemption **ne supprime
  pas** le filtrage par nom A∪B (couches indépendantes : un alias exempté
  mais hors politique reste REFUSED — vérifié en stack live).
- **Garde de production B5.2.5.3 (fail-closed, trois points)** :
  `entrypoint.sh` (avant tout service), `egress_watcher.main()` (retour 2 au
  démarrage) et `_apply_runtime` (refus avant écriture du fragment, état
  précédent conservé). Classification par `EGRESS_ENVIRONMENT` : absente ⇒
  `production` ; valeur hors {production, development, test} ⇒ refus.
  `EGRESS_DNS_REBIND_OK` absente/vide ⇒ aucun effet, tout environnement ;
  non vide hors `test` explicite (production ET développement) ⇒ refus de
  démarrage. En `test`, seuls les alias DNS minuscules sous `.test`
  (RFC 6761) sont acceptés ; whitespace-only, jeton vide, espace interne,
  `/`, `;`, wildcard ou casse différente ⇒ refus. Le générateur pur
  `write_dnsmasq_fragment` reste inchangé (recopie les entrées validées qui
  lui sont fournies — contrat B5.2.3.2 et ses probes directs préservés).
  La menace réaliste reste l'environnement opérateur (confiance), jamais la
  politique ni le volume ; aucun mécanisme ne permet d'activer l'exception
  pour un nom hors `.test`, même en posant `EGRESS_ENVIRONMENT=test`.

## Cache DNS, révocation et fenêtres de transition (B5.2.3.3)

État vérifié : `gateway/tests/test_egress_dns_cache_b5233.py` (73 tests avec
les suites DNS B5.2.3.1/.2), `gateway/tests/dns_cache_probe_b5233.py` (dnsmasq
réel 2.90/2.91, 20/20) et `gateway/tests/runtime_dns_b5233.py` (stack Docker
live, 32/32).

### Cache positif, NODATA et redémarrage

- `dnsmasq-dynamic.conf` porte `no-negcache` (hors fragment, pour conserver
  l'ordre exact du contrat `write_dnsmasq_fragment`) : le cache **positif**
  reste actif (TTL amont respecté), les réponses NODATA/NXDOMAIN ne sont plus
  mémorisées.
- Sonde `dns_cache_probe_b5233.py` : sans `no-negcache`, une chaîne CNAME
  seule (P2/R2) ou une cible hors politique vue en CNAME (R3) était mémorisée
  en NODATA et masquait la requête A directe suivante ; avec `no-negcache`,
  la cible directe autorisée résout, la cible hors politique reçoit
  `REFUSED` sans interrogation amont, le cache positif reste actif et son
  expiration réinterroge l'amont. Redémarrer dnsmasq avec le **même**
  fragment vide le cache (l'amont est réinterrogé avant le TTL) ; redémarrer
  vers le fragment deny refuse immédiatement malgré un TTL long ; un
  remplacement de politique ne laisse aucun ancien nom résoluble.
- TTL résiduel côté client : un client ayant reçu une réponse A peut la
  conserver jusqu'à son TTL (observé **600 s** sur le DNS Docker) même après
  révocation — c'est une borne du protocole, pas une fenêtre serveur. La
  révocation redémarre dnsmasq (cache serveur vidé, PID changé) et
  l'application Egress bloque les connexions actives (DEC-010) ; un client
  qui ignorerait le refus DNS ne contourne pas le filtrage Host/SNI. R1
  (chaîne CNAME complète vers cible publique hors politique fournie par
  l'amont) reste inchangée ; R5 et la preuve réseau Worker→Egress restent
  hors périmètre.

### Transitions, rollback et mesures

- Ordre d'application : écriture de l'état et des mappes nginx (prises en
  compte seulement au reload), coupure active d'abord pour révocation, puis
  `nginx -t`, `nginx -s reload`, écriture atomique du fragment dnsmasq, puis
  `SIGTERM` et redémarrage dnsmasq. En activation, l'ancienne politique reste
  en vigueur jusqu'au reload (aucun élargissement anticipé) ; en
  révocation/expiration, les mappes vidées/deny sont appliquées au reload et
  le fragment deny remplace les `server=` avant que dnsmasq ne redémarre. Le
  fragment n'est jamais écrit avant un reload valide ; une erreur à une étape
  restaure l'état actif, le plancher et les artefacts précédents
  (`_set_active`), journalise l'alerte et laisse le watcher réessayer
  (`REJECTED`/retry) au cycle suivant.
- Mesures stack live du 26/12/2026 (hôte de développement, incluant polling
  watcher 2 s et surcoût Docker) :
  - activation : publication → première résolution `target.test` en
    **6,70 s** (TTL réponse 600 s) ; `blocked.example.org` et `other.test`
    REFUSED, cache positif confirmé dans le journal dnsmasq ;
  - révocation publiée pendant le bail : publication → `REFUSED` en
    **4,48 s** (PID dnsmasq 84 → 167), alors que le TTL résiduel était 600 s ;
    fragment sans `server=`, `active.json` sans engagement ;
  - expiration (TTL politique 10 s, bail 20 s) : `REFUSED` **6,85 s** après
    `expires_at` (PID 167 → 238), deny durable, `blocked.example.org` REFUSED.
  - Ces durées ne sont pas un engagement temps réel : elles sont bornées par
    l'intervalle de polling (2 s), les opérations nginx/dnsmasq et la
    planification Docker ; aucune fenêtre permissive n'a été observée
    (prévol et deny REFUSED, mappes vidées avant reload, redémarrage dnsmasq
    avant retour `REFUSED`). Les seuils du harnais (< 10 s activation et
    révocation, < 12 s expiration) sont des garde-fous de test locaux.

## Résilience dnsmasq et amont DNS (B5.2.3.4)

État vérifié : `gateway/tests/test_egress_dns_resilience_b5234.py`,
`gateway/tests/dns_resilience_probe_b5234.py` (dnsmasq réel isolé) et
`gateway/tests/runtime_dns_b5234.py` (stack Docker live). Décision D4 v1 :
**un seul upstream**, littéral IPv4 ou IPv6 avec port optionnel `#port`
(`EGRESS_DNS_UPSTREAM`, défaut documenté `9.9.9.9`). Aucun second résolveur,
aucun fallback automatique, aucun serveur par défaut dans dnsmasq.

### Validation stricte de `EGRESS_DNS_UPSTREAM`

- Variable **non définie** → `9.9.9.9`. Variable **définie vide** → refus
  explicite (pas de retour silencieux au défaut).
- Accepté : littéral IPv4/IPv6 (`9.9.9.9`, `127.0.0.11`, `2001:db8::1`) avec
  port optionnel `1..65535` (`127.0.0.1#5353`).
- Refusé : espaces/contrôles, hostname, `/`, `,`, `@`, zone IPv6 `%`,
  newline, port nul/hors bornes/non numérique, `#` multiples. La validation
  intervient **avant** toute écriture `server=/nom/<upstream>/` (aucune
  injection possible dans le fragment) et au démarrage du watcher : une
  valeur invalide termine le processus avec le code `2` avant chargement de
  la clé publique et sans création d'état.
- Le chemin deny/révocation (`policy is None`) n'écrit aucun `server=` : il
  reste appliqué même si `EGRESS_DNS_UPSTREAM` est invalide (le deny n'est
  jamais bloqué par cette variable). En activation, une valeur invalide est
  refusée fail-closed : le fragment deny précédent est conservé et l'erreur
  `amont DNS invalide` est journalisée.

### Panne et reprise de l'amont

Sonde dnsmasq réelle (`dns_resilience_probe_b5234.py`, amont UDP contrôlé) :

- panne amont : une réponse positive déjà en cache reste servie jusqu'à son
  TTL ; un nom non mis en cache échoue **fail-closed** (timeout, aucune
  réponse positive inventée) ;
- reprise de l'amont sur le même port : le nom non caché résout à nouveau
  **sans redémarrage de dnsmasq** (le fragment n'a pas changé), donc sans
  vidage ni fenêtre permissive ;
- redémarrage sur fragment deny : ancien nom `REFUSED`, zéro interrogation
  amont ; remplacement de politique : ancien nom `REFUSED`, nouveau nom
  résout.

### Panne et supervision de dnsmasq

- `entrypoint.sh` supervise dnsmasq dans une boucle `while true` sous
  `set -euo pipefail` : un retour non nul (y compris SIGKILL, code 137) est
  capturé (`_dnsmasq_rc=$?` / `||`), journalisé, puis dnsmasq est relancé
  après 0,2 s **sans** tuer les autres services critiques ni arrêter le
  conteneur. Le fragment courant (deny ou politique active) est réappliqué
  au redémarrage ; une politique active reste donc filtrée A∪B après panne.
- `_terminate_dnsmasq` gère aussi les pannes d'arrêt : PID lu du pidfile puis
  repli `pgrep -x dnsmasq` ; pidfile absent/obsolète → processus réel
  retrouvé et arrêté ; `pgrep` rc 1 + sortie vide → déjà arrêté (succès) ;
  erreur réelle (permission, signal refusé, binaire absent) →
  `EgressApplyError` journalisée, jamais de faux succès.
- Redémarrage planifié après changement de politique : `SIGTERM` puis
  relance (PID changé, cache vidé) ; en cas de PIDfile obsolète, le repli
  `pgrep` empêche l'échec de révocation.
- Mesure runtime stack live (`runtime_dns_b5234.py`, 22/22) : après `SIGKILL`
  réel (`os.kill`, code 0) de dnsmasq sous politique active, nouveau PID
  observé en **0,71 s** (313 → 345), reconvergence DNS de `target.test` en
  **0,39 s**, `blocked.example.org` reste `REFUSED`, nginx (master et worker)
  et le compteur de redémarrage du conteneur restent inchangés, puis la
  révocation restaure le deny (`REFUSED`, fragment et `active.json` vidés).
  Les valeurs invalides testées (`""`, `resolver.example.com`, `9.9.9.9/24`)
  terminent le watcher avec le code `2` sans créer d'état.

Limites conservées : R1 (chaîne CNAME complète fournie par l'amont vers une
cible publique hors politique), R5 (`EGRESS_DNS_REBIND_OK` → B5.2.5.3) et
preuve réseau complète Worker→Egress pour réponses privées restent hors
périmètre B5.2.3.4. Les durées observées ne sont pas un engagement temps
réel (polling watcher 2 s et planification Docker). Procédures
opératoires : `docs/RUNBOOK.md` §7.

## DoH/DoT : frontière du sas (B5.2.5.4, DEC-010/DEC-012 D5)

**Ne jamais présenter ce dispositif comme un blocage universel du DoH.**
Le sas ne termine pas TLS, ne déchiffre rien et n’injecte aucune CA dans
le worker : il ne voit que le SNI en clair du ClientHello (`ssl_preread`)
et relaie les octets bruts. Le DoH est donc indiscernable d’un HTTPS pour
lui — seul le SNI décide, jamais le contenu, jamais une liste de
fournisseurs DoH à bloquer.

| Trafic depuis le worker | Mécanisme | Résultat |
|---|---|---|
| DNS classique :53 (udp/tcp) | redirect nftables → dnsmasq:5353, filtrage par nom A∪B | autorisé/refusé selon politique |
| DNS classique vers résolveur public (`dig @1.1.1.1`) | même redirect :53 (l’IP destination est inopérante) | intercepté par le sas contrôlé |
| DoT TCP :853 | aucun redirect ; `forward policy drop` | bloqué (y compris `dig +tls`) |
| HTTPS :443, SNI autorisé | redirect → nginx stream, relayé brut | autorisé |
| DoH :443, SNI autorisé | identique à HTTPS (ex. `target.test`) | **passe — limite de contrat DEC-010 assumée** |
| DoH/HTTPS :443, SNI hors politique | map par défaut `127.0.0.1:1` | refusé, journalisé (`sni=… upstream=127.0.0.1:1`) |
| IP directe :443 (CDN…) + SNI forcé | l’IP cliente est ignorée après redirect ; l’upstream autorisé est re-résolu **par nom** via dnsmasq | aucun fallback sur l’IP choisie |
| SNI absent ou illisible (ECH) | même défaut de map que le SNI inconnu | refusé |

Limites honnêtes, conservées :

- **ECH réel non reproductible localement** : l’API `ssl` stdlib ne génère
  pas d’ECH ; le cas reproductible « SNI absent » (`https_nosni`) emprunte
  exactement le même chemin nginx (défaut de la map). Un ECH dont le SNI
  externe visible serait un nom autorisé passerait opaque, comme tout
  HTTPS vers ce SNI — c’est la limite DEC-010, pas un contournement
  introduit. Aucune terminaison TLS n’est introduite pour « voir dedans ».
- **DoH sur SNI autorisé = passe** (y compris vrai client RFC 8484,
  `doh_wire`/`doh_wire_ip`) : comportement voulu du contrat gelé.
- Outils du worker : `dig` expose `+tls` (DoT) — le wrapper ne l’invoque
  jamais (audit `test_dns_resolver_contract.py`) et le réseau bloque :853
  quel que soit l’outil ; `dnsx`/`subfinder`/`httpx` n’ont aucun résolveur
  public codé en dur par défaut. Le filet réseau vaut pour tout outil,
  présent ou futur, qui tenterait un résolveur codé en dur.

Preuves (niveaux distincts, DEC-012 D6) :

- **Unitaire** : `gateway/tests/test_egress_doh_dot_b5254.py` (contrat
  statique nftables/nginx/dnsmasq : redirects limités à 53/80/443, aucun
  :853, défaut SNI `127.0.0.1:1`, aucune terminaison TLS, aucune liste de
  fournisseurs) et `test_dns_resolver_contract.py` (wrappers).
- **Runtime Docker** : `gateway/tests/runtime_dns_b5236.py` — cibles
  **locales contrôlées uniquement** (`egress-test-target` + extension DoH
  RFC 8484 de `e2e_target_server.py`, SNI forcés via `e2e_worker_check.py`
  modes `doh`/`doh_wire`/`doh_wire_ip`/`https_ip`/`https_nosni`/`direct`) ;
  câblé au job CI `egress-runtime-docker` après le harnais b5219 (qui
  crée l’engagement de test) et rejouable via `make egress-doh-runtime`.
  Aucun service DoH public externe n’est requis ni invoqué : les refus
  « hors politique » sont démontrés sur des noms/IP forcés vers le sas,
  pas contre Cloudflare/Google réels.

### Reproduction

```bash
# Tests unitaires/intégration (B5.2.3.1 à B5.2.3.4)
cd gateway
pytest tests/test_egress_dns_resilience_b5234.py \
  tests/test_egress_dns_cache_b5233.py tests/test_egress_watcher.py \
  tests/test_egress_dns_filtering.py tests/test_egress_dns_rebinding.py -q

# Sondes dnsmasq réelles (sans Docker)
cd ..
PYTHONPATH=gateway python3 gateway/tests/dns_resilience_probe_b5234.py
PYTHONPATH=gateway python3 gateway/tests/dns_cache_probe_b5233.py

# Runtime stack live : reconstruire puis relancer AVEC les variables de test
docker compose build egress-gateway
EGRESS_DYNAMIC=1 EGRESS_WATCHER_ENABLED=1 EGRESS_DNS_UPSTREAM=127.0.0.11 \
EGRESS_DNS_REBIND_OK=target.test,other.test \
  docker compose up -d --no-deps --force-recreate egress-gateway
python3 gateway/tests/runtime_dns_b5234.py
python3 gateway/tests/runtime_dns_b5233.py
# B5.2.5.4 (frontière DoH/DoT) : EGRESS_ENVIRONMENT=test requis (garde
# B5.2.5.3) et engagement de test ENG_A déjà créé (setup du harnais b5219)
EGRESS_DYNAMIC=1 EGRESS_WATCHER_ENABLED=1 EGRESS_DNS_UPSTREAM=127.0.0.11 \
EGRESS_ENVIRONMENT=test EGRESS_DNS_REBIND_OK=target.test,other.test \
  docker compose up -d --no-deps --force-recreate egress-gateway
python3 gateway/tests/runtime_dns_b5236.py   # ou : make egress-doh-runtime
```

Attention : relancer `egress-gateway` sans `EGRESS_DYNAMIC=1` et
`EGRESS_WATCHER_ENABLED=1` repasse sur la conf dnsmasq statique et désactive
le watcher ; penser aussi à `worker-netinit` si la route du worker a disparu
(voir le piège en tête de ce fichier).
