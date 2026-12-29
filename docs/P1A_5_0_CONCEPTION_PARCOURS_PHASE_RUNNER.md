# P1a.5.0 — Conception technique détaillée du parcours PhaseRunner Gateway

> **Nature : mission de conception et de cadrage technique uniquement.**
> Ce document ne déclare RIEN comme implémenté, testé, vérifié ou validé.
> Tout ce qui suit est une **proposition de conception** destinée aux missions
> d'implémentation P1a.5.1 → P1a.5.5. La distinction déclaré / implémenté /
> testé / vérifié / validé (DEC-001) est préservée : l'état vérifié du code est
> rapporté en §2 avec ses lacunes réelles ; rien ici ne transforme une
> intention en statut.
>
> Date : 2026-12-27. Dépôts : produit `TEGBESSOU/`, documentation `TEGBESSOU-suivi/`
> (source de vérité documentaire). Contraintes de mission respectées : aucun code
> produit modifié, aucun test lancé, aucune migration exécutée, aucune opération
> Git destructive, aucune vue documentaire générée modifiée.
>
> **Révision P1a.5.0.1 — 2026-12-27** : intégration des arbitrages D-01 à D-10
> **acceptés par le propriétaire** (mission P1a.5.0.1) et des corrections de
> cohérence C1 à C6. Ces arbitrages sont des décisions du propriétaire intégrées
> dans ce document ; ils ne créent **aucune** entrée DEC formelle (registres
> `DECISIONS.md` et `EVOLUTIONS_FUTURES.md` §C inchangés — leur formalisation
> éventuelle reste à la charge du propriétaire). Aucun code produit modifié.
>
> **Révision P1a.5.0.2 — 2026-12-27** : durcissement des garanties de reprise
> et de contrôle Gateway (mission P1a.5.0.2), avant approbation définitive de
> la conception. Clarifications : **C2** — conditions cumulatives exactes de la
> reprise rapide avec le même `run_id`, limites et règle fail-closed (§6.4,
> restructuré en §6.4.1–§6.4.5) ; **C4/D-10** — comportement en cas de perte de
> la connexion PostgreSQL dédiée portant le verrou de contrôle, avec la
> distinction des quatre faits (perte d'autorité PostgreSQL, arrêt effectif des
> composants de pilotage, protection contre les effets tardifs de l'ancien
> processus, acquisition du contrôle par une nouvelle instance) (§7.4), et
> question ouverte Q-01 (fencing Gateway distinct — non arbitré, §17.5).
> Scénarios de vérification futurs ajoutés (§15, §16 — missions P1a.5.2 et
> P1a.5.4). Re-vérification du code (§1.2) : le bail de contrôle PostgreSQL, sa
> surveillance de connexion et les conditions de reprise rapide **ne sont
> implémentées nulle part** — elles restent des exigences de réalisation et de
> vérification ; aucune garantie n'est déclarée démontrée au-delà du code lu.
> Aucun mécanisme d'autorité supplémentaire n'est introduit, aucun ACK Redis
> autoritaire n'est créé. Aucun code produit modifié, aucun test lancé, aucune
> opération Git. Cette révision ne vaut pas approbation définitive de P1a.5.0.
>
> **Révision P1a.5.0.3 — 2026-12-27** : consolidation des garanties d'autorité
> et de reprise (mission P1a.5.0.3), à la suite de la revue technique de
> P1a.5.0.2. Corrections : **C1** — règle cardinale de la reprise rapide
> formalisée (§6.4.1) : tant qu'une preuve suffisante de neutralisation de
> l'ancien pilote Gateway n'est pas disponible et démontrée, la reprise rapide
> est **interdite** ; les cinq preuves insuffisantes énumérées sans ambiguïté
> (§6.4.1–§6.4.2) ; la reprise rapide devient une capacité conditionnelle
> dépendante d'un arbitrage (Q-01) et d'un mécanisme approprié ; **C2** —
> distinction explicite connexion de contrôle dédiée / pool applicatif /
> opérations métier (§7.3–§7.4) : la perte de la connexion de contrôle ne fait
> **pas** échouer automatiquement les écritures du pool, toute opération
> sensible exige une vérification effective de l'autorité, une écriture via une
> autre connexion du pool n'est pas une preuve de détention du verrou, et la
> fenêtre vérification→effet n'est pas éliminée par une vérification préalable ;
> **C3** — Q-01 (§17.5) reste **ouvert** et non arbitré, conséquences sur la
> reprise rapide et les opérations sensibles documentées, aucun fencing Gateway
> introduit implicitement ; **C4** — scénarios de tests (§15, §16) distinguant
> au minimum les six faits (perte physique de la connexion, détection,
> neutralisation effective, effets déjà engagés, effets tardifs après perte
> d'autorité, comportement d'une nouvelle instance en reprise), mesurant et
> traçant la fenêtre résiduelle, et refusant la reprise rapide quand la
> neutralisation n'est pas démontrée. Aucun mécanisme de preuve de
> neutralisation n'est inventé. Aucun code produit modifié, aucun test créé ou
> modifié, aucune migration, aucune décision DEC nouvelle, aucune opération Git.
> Cette révision ne vaut pas approbation définitive de P1a.5.0.
>
> *Emplacement : déposé dans `TEGBESSOU/docs/` (écriture hors du dépôt produit
> refusée par les autorisations de session) ; à resynchroniser vers
> `TEGBESSOU-suivi/docs/` par la mission de suivi documentaire si requis (A8 :
> pas de régularisation générale dans cette mission).*

---

## Sommaire

1. Méthode et sources
2. État vérifié du code existant (et ses lacunes réelles)
3. Architecture cible et responsabilités (livrable 1) + parcours complet (livrable 2)
4. Machine à états de PhaseExecution (livrable 3)
5. Modèle de persistance et migrations (livrable 4)
6. Reprise et réconciliation après crash (livrable 5)
7. Idempotence et prévention des doubles exécutions (livrable 6)
8. Cycle complet du verrou Egress (livrable 7)
9. Protocole publication, activation, accusé et sonde Worker (livrable 8)
10. Révocation, drainage et récupération en cas d'échec (livrable 9)
11. Contrat API de lancement et de consultation (livrable 10)
12. Chemins legacy et question EGRESS-FENCING (livrable 11)
13. Intégration AgentRegistry / ModuleRegistry / AgentTaskGate / ArqAdapter (livrable 12)
14. Positionnement du LLM Router (livrable 13)
15. Stratégie de tests (livrable 14)
16. Découpage des missions P1a.5.1 → P1a.5.5 (livrable 15)
17. Arbitrages acceptés D-01–D-10, risques, dépendances (livrable 16)
18. Traçabilité des arbitrages A1–A8 et D-01–D-10 (acceptés)
19. Non-déclarations

---

## 1. Méthode et sources

### 1.1 Documents consultés (dépôt documentation `TEGBESSOU-suivi/`)

| Document | Usage dans cette conception |
|---|---|
| `DECISIONS.md` | DEC-001…DEC-012, question ouverte EGRESS-FENCING, réserves B5.2.1/B5.2.3/B5.2.5 |
| `PLAN_DIRECTEUR.md` | Statuts réels des tâches (P1b.2, P1b.10, P1b.12, P1b.13 validés ; P1b.4-M2…M9, P1b.8 non terminés), réserves R1–R3 de B5.2.5.1 |
| `docs/IMPLEMENTATION.md` | §5.2/5.3 (Phase Runner, orchestrateur natif DEC-002), §11 (schéma `public` + schéma par engagement : tasks, assets, findings, evidences), §18 (feuille de route) |
| `docs/EXECUTION_DESIGN.md` | Principes d'exécution E0 : worker seul en contact avec la cible, worker sans DB, deux barrières de périmètre, cycle de vie d'un job |
| `docs/ARCHITECTURE_MULTI_AGENTS.md` | §5.1 responsabilités Phase Runner (ce qu'il fait / ne fait pas), §5.2 workflow déclaratif, §5.3 Execution Adapter, DEC-005 (séparation Coordinateur / Phase Runner / Agents) |
| `docs/AGENTS.md` | Spécification RECON M1–M9, règle « le LLM raisonne, le code exécute », checkpoint humain de fin RECON, discipline anti-hallucination (secret candidat) |
| `docs/E3_EGRESS_ARCHITECTURE.md` | Contrat Egress, état au 2026-12-25 (DEC-012), hooks `egress_policy_activate/probe/revoke` visés par D1 |
| `docs/TECHNOLOGY_COVERAGE.md` | Principes « cœur léger, outils en périphérie », normalisation `WrapperItem`, déduplication |
| `docs/EVOLUTIONS_FUTURES.md` (§C) | Historique DEC-001…DEC-003 (les DEC formels résident là) |
| `docs/B5_2_1_8_INTEGRATION_RUNTIME_DOCKER_EGRESS.md`, `docs/B5_2_1_9_INTEGRATION_FINALE_EGRESS.md` | Chaîne réelle démontrée en harnais PhaseRunner → EgressLock → AgentTask → Arq → Worker → outil → sas → persistance ; réserves (dont « pas de scénario Docker complet PhaseRunner → Arq → M2 → outil réel » levé par B5.2.1.9, câblage production absent) |
| `docs/B5_2_5_1_CLOTURE_RECUPERATION_WORKER_ARQ.md` | `ResilientWorker`, garde de reprise anti-réexécution aveugle, réserves R1–R3 |

Documents du dépôt produit consultés : `docs/WORKFLOW_SCHEMA.md`, `docs/API.md`,
`docs/ARCHITECTURE.md` (état documenté phase 0), `docs/journal/` (rapports
B5.2.3.8 référencés).

> **Note P1a.5.0.2 (périmètre des sources re-vérifiées)** : dans le dépôt
> consulté pour cette révision, `TEGBESSOU-suivi/docs/` ne contient que les
> prévalidations `B5_2_1_PREVALIDATION_EGRESS_POLICY.md` et
> `B5_2_3_PREVALIDATION_DNS_FILTERING.md` ; `DECISIONS.md`, `IMPLEMENTATION.md`,
> `ARCHITECTURE_MULTI_AGENTS.md`, `AGENTS.md`, `E3_EGRESS_ARCHITECTURE.md`,
> `PLAN_DIRECTEUR.md` et `REFERENTIEL.md` n'y sont pas présents. Le tableau
> ci-dessus reflète la mission d'origine (P1a.5.0) ; la révision P1a.5.0.2 a
> re-vérifié le code (§1.2) et s'est appuyée sur les documents réellement
> disponibles (`docs/EXECUTION_DESIGN.md`, `docs/ARCHITECTURE.md`, prévalidations
> B5, journal `docs/journal/B5.2.3.8-…`) sans modifier ces références ni
> régulariser aucun document (A8).

### 1.2 Code inspecté (dépôt produit `TEGBESSOU/`, lecture seule)

Composants et fichiers réellement lus (références `fichier:ligne` vérifiées le
2026-12-27) :

- `gateway/app/execution/phase_runner.py` (942 l.) — PhaseRunner complet
- `gateway/app/execution/workflow_engine.py` (277 l.) — WorkflowEngine
- `gateway/app/execution/adapter.py` (266 l.) — contrat ExecutionAdapter/JobSpec
- `gateway/app/execution/arq_adapter.py` (318 l.) — ArqAdapter production
- `gateway/app/execution/inmemory_adapter.py` — double de test
- `gateway/app/execution/agent_task_gate.py` (111 l.) — AgentTaskGate
- `gateway/app/execution/agent_registry.py` (977 l.) — AgentRegistryService
- `gateway/app/execution/module_registry.py` (194 l.) — ModuleRegistryService
- `gateway/app/execution/worker_resilience.py` (330 l.) — ResilientWorker (B5.2.5.1)
- `gateway/app/execution/worker_tool_adapter.py` (237 l.) — sous-jobs d'outils avec fencing
- `gateway/app/security/egress_lock.py` (242 l.) — EgressLock + fencing (DEC-010)
- `gateway/app/security/audit.py` — seul `pg_advisory_xact_lock` du dépôt
  (chaîne d'audit, `audit.py:64`) ; **aucun verrou consultatif de contrôle
  Gateway n'existe** : le lifespan `main.py:26-37` ne pose aucun verrou et
  n'instancie aucun composant de pilotage (vérifié P1a.5.0.2 — §7.4)
- `gateway/app/security/egress_policy.py` (451 l.) — contrat EgressPolicy gelé
- `gateway/app/security/egress_policy_generator.py` (394 l.) — générateur + TTL 8 h par défaut
- `gateway/app/security/egress_policy_publisher.py` (404 l.) — publication atomique
- `gateway/app/security/egress_watcher.py` (912 l.) — watcher Egress (source unique, copié dans l'image)
- `gateway/app/models/tables.py` (727 l.) — schéma `public` ORM + seeds modules RECON
- `gateway/app/services/engagement_schema.py` — tables du schéma `eng_<uuid>`
- `gateway/app/services/execution.py` (116 l.) — persistance tâches legacy
- `gateway/app/services/assets.py` — insertion d'actifs dédupliquée (kind, value)
- `gateway/app/api/tasks.py` (404 l.) — endpoints legacy noop/subfinder/httpx
- `gateway/app/api/engagements.py`, `gateway/app/main.py` — câblage FastAPI existant
- `gateway/app/worker.py` (696 l.) — Worker arq (run_noop/run_subfinder/run_httpx/run_tool/run_agent_task, WorkerSettings)
- `gateway/app/agents/contracts.py` (597 l.) — AgentTask/AgentResult/AgentContext
- `gateway/app/agents/event_bus.py`, `gateway/app/agents/sync.py`, `gateway/app/agents/schemas.py` — bus et sync AgentSpec
- `gateway/app/llm/router.py` (799 l.) — LLMRouter (`complete`, `complete_for_task`)
- `gateway/app/security/agent_permissions.py` — AgentPermissions, kill switch
- `gateway/alembic/versions/v001…v006` — historique des migrations
- `docker-compose.yml` — montages volume politique (Gateway écrit, Egress lit), clés, `EGRESS_DYNAMIC`
- `orchestrator/flows/recon.yaml` — workflow déclaratif RECON
- `gateway/tests/` — inventaire des suites (test_phase_runner.py, test_workflow_engine.py, test_p1b13_integration.py, runtime_egress_b5219.py, runtime_egress_b5237.py, b5237_lifecycle.py, test_worker_redis_loss_b5251.py, etc.)

Méthode : chaque intention architecturale (DEC-002, DEC-005, DEC-008, DEC-010,
DEC-012 D1) a été confrontée au code réel. Les écarts sont consignés en §2 et
ne sont pas masqués : la conception cible part de l'existant vérifié.

---

## 2. État vérifié du code existant (et ses lacunes réelles)

### 2.1 Inventaire des composants

| Composant | Emplacement | État vérifié |
|---|---|---|
| PhaseRunner | `gateway/app/execution/phase_runner.py` | Implémenté et testé (P1b.2/P1b.13 `validated`) : ordre modules (topologique), construction AgentTask/AgentContext, autorisation AgentTaskGate, EventBus, checkpoints, persistance PhaseExecution/WorkflowExecution/Checkpoint, bail Egress + hooks politique injectés. **Non câblé en production** (aucun appelant hors tests). |
| WorkflowEngine | `gateway/app/execution/workflow_engine.py` | Implémenté et testé (P1b.3a/b/c `validated`) : chargement YAML, validation Pydantic, itération phases. `resume_from_checkpoint` avec `workflow_id="recon"` codé en dur (TODO ligne 238) ; `mode="pentest"` codé en dur (TODO ligne 157). **Non câblé en production.** |
| PhaseExecution | `gateway/app/models/tables.py:343` + migration v005 | Table `public.phase_execution` avec `UNIQUE (engagement_id, phase)` — **une seule ligne par phase, pas d'historique**. Statuts `pending/running/completed/failed/paused`. Pas de heartbeat, pas de run id, pas de liaison verrou/politique. |
| WorkflowExecution | `tables.py:379` + v005 | Pas de contrainte d'unicité (historique possible) ; `completed_modules` JSONB ; statuts identiques. Créée **deux fois** par exécution de phase quand WorkflowEngine délègue à PhaseRunner (une au niveau workflow engine, une au niveau phase — `phase_runner.py:355`). |
| Checkpoint | `tables.py:417` + v005 | `kind IN (human, auto)`, `status IN (pending, approved, rejected)`, FK phase_execution + workflow_execution. Fonctionnel. |
| AgentTaskGate | `gateway/app/execution/agent_task_gate.py` | Implémenté (P1b.12 `validated`) : charge AgentSpec, scope PG, kill switch global, audite, injecte permissions dans args_json. |
| AgentRegistryService | `gateway/app/execution/agent_registry.py` + v006 | Table `agent_registry` + `agent_versions` (historique immuable). Service complet (get_latest_active, versions, seed natifs). **L'API CRUD HTTP n'existe pas** (P1b.8 partiel : table et service oui, API non). |
| ModuleRegistryService | `gateway/app/execution/module_registry.py` | Charge `module_registry` (9 modules RECON seedés), tri topologique Kahn, filtres mode/engagement. |
| ArqAdapter | `gateway/app/execution/arq_adapter.py` | Implémentation production du contrat : enqueue JobSpec/AgentTask, poll borné, cancel par clés Redis, contextes agent en Redis (TTL 24 h). Mapping outil→fonction : noop/subfinder/httpx + `run_tool` générique. |
| ResilientWorker | `gateway/app/execution/worker_resilience.py` | B5.2.5.1 `implemented` : survit aux pertes Redis, garde de reprise `resume_refusal_reason` (job enfilé avant perte sans fencing vérifiable = refusé), finalisation bornée. Réserves R2 (fenêtres de perte non persistées entre processus) et R3 (jobs API legacy sans fencing) ouvertes. |
| Worker | `gateway/app/worker.py` | `run_agent_task` ne supporte que `recon.m01_osint` et `recon.m02_subdomains` (lignes 490-503) ; tout autre module → « Module non supporté ». `WorkerSettings.job_timeout = 90`, `retry_jobs = False`, `max_jobs = 4`. Fencing revérifié avant et pendant chaque job. |
| EgressLock | `gateway/app/security/egress_lock.py` | Verrou Redis Lua : acquisition atomique + epoch monotone, renouvellement/libération conditionnés au token, watchdog, `fencing_current()`. Conforme DEC-010. |
| EgressPolicy (contrat) | `gateway/app/security/egress_policy.py` | Contrat gelé DEC-010 : champs signés, content_hash SHA-256, signature Ed25519, A/B, TTL borné 7 j. |
| EgressPolicyGenerator | `gateway/app/security/egress_policy_generator.py` | Génère politique + révocation ; `policy_version` **fourni par l'appelant** (allocation monotone non persistée en production) ; `DEFAULT_POLICY_TTL = 8 h`. |
| EgressPolicyPublisher | `gateway/app/security/egress_policy_publisher.py` | Publication atomique (tmp + fsync + linkat + symlink `current` + rename), fencing re-vérifié avant bascule, `PublicationUncertainError` (succès jamais annoncé sur durabilité incertaine). |
| Watcher Egress | `gateway/app/security/egress_watcher.py` (copié dans l'image egress, source unique) | Scan idempotent, activation ≤ 1 politique, plancher anti-rejeu (`active.json` local au conteneur), expiration/révocation signée → désactivation + coupure (`SsKillCutoff` via `ss -K`), résultats `ScanOutcome` (ACTIVATED/AMBIGUOUS/…). **N'écrit aucun accusé lisible par la Gateway** (état local au conteneur egress). |
| LLMRouter | `gateway/app/llm/router.py` | P1b.11 `validated` : providers Anthropic/OpenAI/Ollama, 3 modes, BudgetTracker, CircuitBreaker, `complete_for_task`. **Aucun appelant dans le chemin d'exécution** (aucun module ne l'invoque). |
| Endpoints legacy | `gateway/app/api/tasks.py:166,200,250` | `POST .../tasks/noop|subfinder|httpx` : engagement actif requis, rate limit, Scope Enforcer (subfinder/httpx), enqueue arq direct. **Aucun verrou Egress, aucune politique, aucun fencing** (fencing=None). |
| Persistance tâches legacy | `gateway/app/services/execution.py` | Table `eng_<uuid>.tasks` (id, phase, module_id nullable, tool, target, args_json, status, output_ref) ; résultat chiffré dans le coffre. Le chemin AgentTask **n'écrit jamais dans `tasks`**. |
| Tables engagement | `gateway/app/services/engagement_schema.py` | `assets`, `asset_edges`, `tasks`, `findings`, `evidences`, `replay_scenarios`. **Aucune table `hypotheses`** alors que `AgentResult.hypotheses` existe dans le contrat. |
| Câblage FastAPI | `gateway/app/main.py` | Routers : auth, users, admin, engagements, tasks. **Aucun routeur « runs »/phases, aucun PhaseRunner/WorkflowEngine instancié au démarrage, aucun réconciliateur.** C'est le « câblage production » documenté comme manquant (DEC-012 D1, B5.2.3.7, arbitrage transféré au périmètre P1a). |

### 2.2 Lacunes réelles constatées (à ne pas masquer)

1. **Aucun point d'entrée HTTP ne lance une phase.** PhaseRunner n'est invoqué
   que par les tests et les harnais (`runtime_egress_b5219.py`,
   `b5237_lifecycle.py`). Le « câblage production » (DEC-012 D1) n'existe pas.
2. **Pas d'historique PhaseExecution** : `UNIQUE(engagement_id, phase)`
   (`tables.py:375`) force la réutilisation de la même ligne ; un re-run
   écrase `started_at`/`status` d'une phase déjà terminée. Contredit A7.
3. **Pas de reprise après crash Gateway** : si le processus meurt pendant
   `run_phase`, la ligne reste `running` indéfiniment ; aucun réconciliateur,
   aucun heartbeat, aucune classification. Le verrou Egress expire (bail), les
   jobs workers sont tués par le fencing, mais l'état PG ment (dit `running`).
4. **Double-exécution possible à la reprise** : `approve_checkpoint_and_continue`
   (`phase_runner.py:506`) et `WorkflowEngine.resume_from_checkpoint` relancent
   la phase **depuis le début** ; les modules sans checkpoint humain sont
   ré-émis (aucune clé d'idempotence posée : `AgentTask.idempotency_key` existe
   dans le contrat mais PhaseRunner ne la renseigne jamais ; `task_id` = uuid4
   neuf à chaque émission, `phase_runner.py:756`).
5. **Sémantique checkpoint incohérente avec le schéma workflow** : un checkpoint
   humain est créé avant tout module `llm_step: true`
   (`phase_runner.py:613`), alors que `WORKFLOW_SCHEMA.md` et
   `workflow_engine.py:48` définissent `checkpoint: true` comme un flag
   indépendant par module. Les deux mécanismes coexistent sans se parler.
6. **Révocation best-effort** : en fin de run, l'échec de révocation est
   journalisé mais le verrou est quand même libéré (`phase_runner.py:199-212`).
   Contredit A4 (« un échec de révocation ne doit jamais être assimilé à un
   succès », « le verrou reste détenu jusqu'à révocation effective »).
7. **Pas d'accusé d'activation** : le watcher valide, recharge et coupe, mais
   n'écrit rien que la Gateway puisse lire (état dans le conteneur egress).
   La « sonde » `egress_policy_probe` est un callback optionnel jamais branché
   en production ; sans lui, le run continue sans confirmation (le sas deny par
   défaut rend l'absence d'ouverture silencieuse, mais aucun horodatage
   d'activation n'existe). Contredit A3 (accusé horodaté requis).
8. **`policy_version` non alloué de façon persistante** : le générateur exige un
   numéro monotone fourni par l'appelant ; aucun compteur n'existe en production
   (le publisher refuse l'écrasement, donc un redémarrage qui recompute « 1 »
   ferait échouer la publication après la première politique publiée).
9. **Findings/hypothèses non persistés** : le worker renvoie
   `findings_created=[]`, `hypotheses=[]` codés en dur (`worker.py:544-545`) ;
   PhaseRunner ne persiste que les assets (`phase_runner.py:869-893`) ; aucune
   table `hypotheses` n'existe. Besoin identifié par A7.
10. **`agent_task` non persisté** : l'AgentTask n'existe qu'en mémoire + Redis
    (job arq + contexte 24 h). Aucun enregistrement PG par module exécuté →
    pas de plan de reprise, pas d'historique par module, pas de déduplication.
11. **Job timeout incohérent** : `WorkerSettings.job_timeout = 90` s (arq tue le
    job) alors que les modules peuvent recevoir `timeout_ms` supérieur
    (`phase_runner.py:793`, défaut 60 s mais configurable via
    `module.config_json.timeout_ms`) ; un module configuré > 90 s sera tué par
    arq avec un résultat incompréhensible.
12. **Legacy sans fencing ni verrou** : `run_subfinder`/`run_httpx` n'héritent
    d'aucun verrou Egress ni politique d'engagement ; en mode dynamique
    (`EGRESS_DYNAMIC=1`) ils sont de facto bloqués par le deny-par-défaut, en
    mode statique ils contournent la séquentialité DEC-010 (allowlists statiques
    non scopées par engagement au niveau sas). Question EGRESS-FENCING ouverte
    dans le registre — arbitrage D-05 accepté en conception (B court terme,
    C moyen terme ; §12.4), registre `DECISIONS.md` inchangé.
13. **Doublon WorkflowExecution** : WorkflowEngine + PhaseRunner créent chacun
    une ligne par phase (hiérarchie floue). À trancher dans la conception —
    **tranché par l'arbitrage D-07 accepté** : une seule `WorkflowExecution`
    par run ; `phase_execution` porte la progression de la phase (§5.1a).
14. **Réserve documentaire observée** : `PLAN_DIRECTEUR.md` (§3, réserve P1b.2)
    mentionne « modèles manquants dans tables.py (Checkpoint, PhaseExecution,
    WorkflowExecution) » — ces modèles existent désormais (v005 + tables.py).
    La réserve semble périmée ; **non corrigée ici** (A8 : pas de régularisation
    documentaire dans cette mission), signalée pour la mission de suivi.

### 2.3 Ce qui est réellement réutilisable tel quel

- EgressLock + fencing (contrat DEC-010 complet, testé).
- Contrat EgressPolicy + générateur + publisher (atomique, signés, fencing).
- Watcher Egress (activation unique, anti-rejeu, expiration, révocation signée,
  coupure `ss -K`) — il manque uniquement l'accusé.
- ResilientWorker + garde de reprise (B5.2.5.1) — la reprise « aveugle » est
  déjà refusée côté worker.
- AgentTaskGate, AgentRegistryService, ModuleRegistryService, EventBus,
  contrats AgentTask/AgentResult/AgentContext (idempotency_key, attempt,
  requeue déjà modélisés), ArqAdapter, InMemoryAdapter, LLMRouter,
  insert_discovered_assets (dédup kind/value), audit chaîné, scope/rate limit.
- Le harnais B5.2.1.9/B5.2.5.1 (runtime Docker) comme base de preuves runtime.

---

## 3. Architecture cible et responsabilités (livrable 1)

### 3.1 Principes directeurs (hérités, non renégociés)

- DEC-002 : orchestration native dans la Gateway, PostgreSQL source de vérité,
  arq comme moteur de jobs initial, n8n retiré.
- DEC-005 : Coordinateur (décide quoi/qui) ≠ Phase Runner (dans quel ordre) ≠
  Agents (comment). Cette mission ne couvre que le maillon Phase Runner
  Gateway → Agents → Worker ; le Coordinateur méta (agent de planification)
  reste hors périmètre P1a.5 (il consommera l'API de lancement définie §11).
- DEC-008 : le Worker n'a jamais accès à PostgreSQL ni aux secrets LLM ;
  deny-by-default ; kill switch ; audit chaîné.
- DEC-010 : séquentialité stricte par run (un seul engagement détient le
  verrou), publication YAML atomique sur volume partagé, signature Ed25519,
  révocation en trois temps, fencing par epoch monotone. Le mode Egress
  statique **n'est pas un contournement** de DEC-010 : le parcours PhaseRunner
  exécutant des modules réseau exige le mode dynamique (garde C6 — §12.2).
- DEC-012 D1 : intégration production par **câblage minimal** des hooks
  existants ; aucune refonte générale de PhaseRunner.

### 3.2 Composants cibles et responsabilités

| Composant | Rôle cible | Origine |
|---|---|---|
| **Run API** (nouveau routeur FastAPI `app/api/runs.py`) | Point d'entrée unique de lancement/consultation/annulation/reprise des runs de phase. Acquisition **synchrone** du verrou avant acceptation (A2). Idempotence par clé client. | Nouveau (câblage minimal DEC-012 D1) |
| **RunDriver** (nouveau, `app/execution/run_driver.py`) | Boucle d'exécution asynchrone côté Gateway : heartbeat, tick checkpoints, annulation, pulvérisation des résultats, persistance continue. Un seul driver par run (verrou d'écriture PG). | Nouveau, enveloppe PhaseRunner |
| **PhaseRunner** (existant) | Orchestration métier inchangée dans son rôle : ordre des modules, AgentTask, checkpoints, transitions. Modifications ciblées : persistance agent_task, idempotence, heartbeat, sémantique checkpoint (P-11), révocation bloquante (P-09). | Existant + correctifs ciblés |
| **Reconciliateur** (nouveau, `app/execution/reconciler.py`) | Au démarrage + périodique : classe les runs non terminaux au stale heartbeat, répare ce qui est prouvable, demande une décision opérateur sinon (A1). Révoque les politiques orphelines sous conditions strictes (P-10, arbitrage D-03 accepté — §6.5). Démarre uniquement sous le **bail de contrôle Gateway** (D-10/C4 — §7.3–§7.4) : le verrou Egress, lui, ne protège pas les réconciliateurs (transversaux aux engagements). | Nouveau |
| **ExecutionAdapter / ArqAdapter** (existants) | Frontière technique arq. Ajout : persistance PG avant enqueue, job_id = task.id conservé, poll inchangé. | Existant + correctifs |
| **Worker arq** (existant, ResilientWorker) | Exécution isolée, fencing, garde de reprise. Ajout : sonde complémentaire d'activation politique avant premier sous-processus réseau (P-08) ; alignement job_timeout (risque R-06). | Existant + correctif ciblé |
| **EgressLock** (existant) | Verrou + fencing. Inchangé. Utilisé par Run API (acquisition synchrone) et RunDriver (watchdog). | Existant |
| **PolicyGenerator/Publisher** (existants) | Génération + publication atomique sous bail. Ajout : allocation persistante de `policy_version` (table `egress_policy_log`). | Existant + correctif |
| **Watcher Egress** (existant) | Activation/désactivation/coupure. Ajout : **accusé d'activation horodaté** écrit sur un volume de receipts partagé (Gateway lit, Egress écrit — miroir du volume politique, DEC-010 §B respecté : aucun signal ne porte le contenu, l'accusé est une preuve, pas une autorité). | Existant + ajout accusé |
| **AgentTaskGate / AgentRegistry / ModuleRegistry** (existants) | Autorisation au démarrage, résolution agent/module. Inchangés dans leur rôle ; consommés par RunDriver. | Existant |
| **LLMRouter** (existant) | Routage LLM côté Gateway uniquement. Point d'intégration : étape de raisonnement après données normalisées (P-12, prérequis listés, non implémenté ici). | Existant |
| **EventBus** (existant) | `task.started/completed/failed`, `phase_checkpoint`. Ajout : événements `run.*` (accepted, interrupted, resumed, cancelled, revoked) pour le cockpit (P1a.4 ultérieur). | Existant + extension |

### 3.3 Diagramme du parcours complet (livrable 2)

```mermaid
sequenceDiagram
    actor OP as Opérateur (dashboard/CLI/BFF)
    participant API as Gateway — Run API
    participant PG as PostgreSQL (source de vérité)
    participant LK as Redis — EgressLock
    participant GEN as Gateway — PolicyGenerator/Publisher
    participant VOL as Volume partagé (Gateway rw / Egress ro)
    participant W as Watcher Egress (sas)
    participant ARQ as Redis — file arq
    participant WK as Worker arq (sandbox, sans DB)
    participant SAS as Sas Egress (nftables+nginx+dnsmasq)
    participant TGT as Cibles autorisées / sources OSINT

    OP->>API: POST /engagements/{id}/runs (clé d'idempotence)
    API->>PG: engagement actif ? idempotence ? (409 si rejoué)
    API->>LK: acquisition SYNCHRONE du verrou (Lua SET NX + epoch)
    alt verrou détenu par un autre engagement
        API-->>OP: 409 (holder disclosed) + audit egress.lock.refused
    else Redis indisponible
        API-->>OP: 503 fail-closed
    else acquired
        API->>PG: PhaseExecution(pending) + WorkflowExecution + lignes agent_task(pending) + egress_policy_log(version allouée)
        API-->>OP: 202 Accepted (run_id, epoch) — succès asynchrone annoncé APRÈS acceptation effective + verrou acquis (A2)
    end

    Note over API,WK: Phase asynchrone (RunDriver, heartbeat PG)
    API->>GEN: génération politique (scope A + sources B approuvées) sous bail
    GEN->>VOL: publication atomique v<N> (tmp+fsync+linkat+symlink current)
    VOL-->>W: scan (≤ 2 s) : validation schéma+signature+hash+version>active
    W->>SAS: maps nginx + fragment dnsmasq + reload séquencé
    W->>VOL: ACCUSÉ d'activation horodaté (receipt : version, content_hash, statut, ts)
    API->>VOL: probe : lit l'accusé, compare version+content_hash (timeout borné, fail-closed)
    API->>LK: relay Redis informateur egress:policy:active:<eng> (tondeur, PAS une autorité — A3)
    API->>ARQ: enqueue AgentTask (module M1) — fencing {epoch, token} propagé
    ARQ->>WK: run_agent_task
    WK->>LK: revérification fencing_current (autorité) + sonde politique (cohérence du contexte — A3/C3)
    WK->>SAS: sous-processus outil via le sas (deny-by-default sinon)
    SAS->>TGT: trafic filtré Host/SNI/DNS A∪B
    TGT-->>WK: réponses (via sas)
    WK-->>ARQ: AgentResult normalisé (assets ; findings/hypothèses vides en v1 déterministe)
    ARQ-->>API: poll get_agent_result
    API->>PG: agent_task(done) + assets dédupliqués + audit + EventBus
    Note over API: boucle modules suivants (M2… dans l'ordre module_registry)
    alt checkpoint humain (workflow checkpoint:true / synthèse RECON)
        API->>PG: PhaseExecution(paused) + Checkpoint(human, pending)
        OP->>API: POST .../checkpoints/{id} approve/reject
        API->>PG: approved/rejected → reprise ou failed
    end
    API->>GEN: révocation signée v<N+1> sous bail
    GEN->>VOL: publication révocation
    VOL-->>W: scan : révocation signée version ≥ plancher
    W->>SAS: désactivation + coupure (ss -K, nginx restart, dnsmasq SIGHUP)
    W->>VOL: ACCUSÉ de désactivation/révocation horodaté
    API->>VOL: probe accusé de révocation (borné)
    API->>LK: libération conditionnelle au token (Lua) — UNIQUEMENT après révocation effective (A4)
    API->>PG: PhaseExecution(completed|failed) + audit egress.lock.released
    alt échec de révocation après réessais bornés
        API->>PG: run failed + état incident révocation ; VERROU CONSERVÉ (A4)
        Note over API,LK: récupération contrôlée : réessai opérateur ou réconciliateur ; aucune nouvelle politique activée tant que l'état précédent n'est pas sûr
    end
```

Lecture du diagramme : les flèches « accusé » remontent du sas vers la Gateway
par le **volume** (pas Redis, pas HTTP) — conformément à DEC-010 §B (« aucune
API de rechargement obligatoire ; un éventuel signal ultérieur devra être
authentifié et ne portera jamais le contenu »). L'accusé est une **preuve
d'activation**, l'autorité restant la politique signée + le verrou.

---

## 4. Machine à états de PhaseExecution (livrable 3)

### 4.1 États

États existants conservés : `pending`, `running`, `completed`, `failed`,
`paused`. États ajoutés (migration v007, extension du CHECK) :

- `interrupted` — run non terminal détérioré par crash/redémarrage Gateway
  (heartbeat stale) ; attend réconciliation/classification. Non terminal.
- `cancelled` — annulation opérateur soldée. Terminal.
- `resumed` — exécution interrompue **soldée par une reprise explicite** ayant
  créé une exécution successeure (nouvelle identité, attempt+1 — C2). Soldée
  (non ré-ouvrable) mais **pas un résultat** (ni succès, ni échec, ni
  annulation) : la ligne, ses lignes `agent_task` et son historique restent
  intégralement consultables (aucune réécriture d'historique) ; elle enregistre
  la lignée vers le successeur (`resumed_from` côté successeur, §5.1a).

### 4.2 Transitions

```
pending ──driver start──▶ running
pending ──activation politique échouée──▶ failed        (révocation tentée ; verrou
                                                         libéré uniquement sur accusé
                                                         de désactivation ou de
                                                         non-activation — C1, §9.3/§10.3 ;
                                                         sinon incident bloquant)
pending ──cancel──▶ cancelled
running ──checkpoint humain requis──▶ paused
paused  ──checkpoint approuvé──▶ running
paused  ──checkpoint rejeté──▶ failed
paused  ──cancel──▶ cancelled
running ──tous modules done──▶ completed
running ──module échoué / timeout / fencing perdu──▶ failed
running ──réconciliateur : heartbeat stale──▶ interrupted
running ──cancel soldé──▶ cancelled
interrupted ──reprise rapide (même identité : TOUTES les
             conditions cumulatives §6.4.1 démontrées — verrou de
             contrôle détenu, PREUVE SUFFISANTE DE NEUTRALISATION DE
             L'ANCIEN PILOTE démontrée, bail Egress encore valide,
             token/epoch conformes, états Arq/modules vérifiés,
             réattache sans double effet — §6.4)──▶ running
             (capacité CONDITIONNELLE : la preuve de neutralisation n'est
              démontrable par aucun mécanisme existant — Q-01 non arbitré,
              §17.5 — donc cette transition est INTERDITE par défaut ;
              règle cardinale §6.4.1, C1/P1a.5.0.3)
interrupted ──reprise explicite opérateur (lead, D-01)──▶ resumed
             (crée une exécution SUCCESSEURE : nouveau run_id, attempt+1,
              lignée resumed_from — §5.1a, §11.3 ; C2)
interrupted ──abort opérateur──▶ failed
interrupted ──cancel opérateur──▶ cancelled
```

Soldées (non ré-ouvrables) : `completed`, `failed`, `cancelled`, `resumed`.
`resumed` n'est pas un résultat : l'exécution a été remplacée par une exécution
successeure créée par reprise explicite (C2) ; son historique est intégralement
préservé. `interrupted` est **explicitement non terminal** : aucune relance
automatique aveugle (A1) ; les seules voies vers la poursuite sont la reprise
rapide (même identité — toutes les conditions cumulatives §6.4.1 démontrées,
aucune condition substituable) et la reprise explicite créant un successeur
(§6.4, §11.3). **La reprise rapide est une capacité conditionnelle interdite
par défaut** (règle cardinale §6.4.1, C1/P1a.5.0.3) : la condition de preuve
suffisante de neutralisation de l'ancien pilote n'est démontrable par aucun
mécanisme existant (Q-01, §17.5) ; la reprise explicite (nouveau `run_id`,
historique conservé) demeure donc le comportement sûr et la voie de poursuite
par défaut tant que cette preuve n'existe pas.

### 4.3 Garanties et limites

- Chaque transition est persistée (PG) **avant** tout effet observable
  (enqueue, publication) — le PG est la source de vérité ; Redis/arq ne sont
  que le plan d'exécution.
- Le heartbeat (`heartbeat_at`, §5) est la seule preuve de vie du driver ;
  son absence au-delà du seuil (3 × intervalle + marge) déclenche
  `interrupted`, jamais une relance.
- **Limite assumée** : entre la mort du processus Gateway et la détection du
  réconciliateur, la ligne peut mentir (`running` alors que rien ne tourne).
  Fenêtre bornée par l'intervalle de réconciliation ; le verrou Egress expire
  de son côté (bail ≤ 30 s) et le fencing tue les jobs orphelins — la sécurité
  ne dépend jamais de l'honnêteté de la ligne PG, seulement de sa fraîcheur
  pour la reprise.
- **Limite assumée (C2)** : un heartbeat obsolète ne prouve pas, à lui seul,
  que l'ancien processus Gateway est mort — il peut vivre sans pilote utile
  (partition réseau ne touchant que PostgreSQL, blocage, perte de sa connexion
  de contrôle alors que Redis et le sas restent accessibles — §7.4). Son
  obsolétence déclenche la classification `interrupted` ; elle **n'autorise
  jamais, à elle seule, une reprise rapide** (conditions cumulatives §6.4.1).
- **Règle cardinale de reprise rapide (C1/P1a.5.0.3)** : tant qu'une preuve
  suffisante de neutralisation de l'ancien pilote n'est pas disponible et
  démontrée, la reprise rapide est **interdite** (fail-closed). Aucune preuve
  partielle ne la substitue : perte de la connexion PostgreSQL de contrôle,
  acquisition du verrou par une nouvelle instance, validité du bail Egress ou
  du fencing token, heartbeat obsolète, durée inférieure au bail Egress —
  aucune de ces preuves n'autorise, à elle seule, une reprise rapide
  (§6.4.1–§6.4.2). Aucun mécanisme permettant d'obtenir cette preuve n'est
  inventé ici : il relève d'un arbitrage dédié (Q-01, §17.5). La reprise
  explicite (nouvel identifiant, historique conservé — §11.3) demeure le
  comportement sûr tant que la reprise rapide n'est pas démontrée.

### 4.4 Statuts corollaires

- `agent_task.status` (nouvelle table, §5.1b) : `pending` (planifié, pas encore
  enfilé), `queued`, `running`, `done`, `failed`, `killed`, `partial`,
  `cancelled`, `unknown` (exécution incertaine — classification opérateur
  obligatoire), `skipped` (déjà fait / dédup sémantique).
- `Checkpoint.status` : inchangé (`pending/approved/rejected`).
- État révocation par run (colonne `revocation_state` sur phase_execution) :
  `not_needed` (pas de politique activée), `pending`, `confirmed` (accusé reçu),
  `confirmed_by_reconciler` (désactivation prouvée par l'accusé volume après
  crash du processus — §10.4), `failed_incident` (réessais épuisés, verrou
  conservé — incident bloquant tant que la désactivation n'est pas démontrée,
  C1/D-03).

---

## 5. Modèle de persistance et migrations (livrable 4)

### 5.1 Migration v007 — schéma `public` (existant, additif + contrainte)

Vérifications préalables faites sur le schéma réel (v001→v006) : aucune table
`agent_task`, aucun compteur de politique, pas de heartbeat ;
`phase_execution` porte l'unicité (engagement, phase). Proposition :

**a) `phase_execution` — historique + reprise**

- Suppression de `UNIQUE (engagement_id, phase)` ; remplacement par un index
  **partiel** : `UNIQUE (engagement_id, phase) WHERE status IN ('pending','running','paused','interrupted')`.
  Effet : au plus **un run actif par phase** (prévention des doubles lancements,
  compatible A2 « pas de file d'engagements »), historique complet des runs
  passés (A7 « une PhaseExecution par exécution réelle, avec historique »).
  Les états soldés (`completed/failed/cancelled/resumed`) sortent de
  l'ensemble actif : une exécution soldée `resumed` libère la place à son
  successeur — la reprise explicite (rôle lead, D-01) étant l'**seule** voie
  d'obtenir un successeur (§4.2, C2).
  Migration sur données existantes : une ligne par (engagement, phase)
  aujourd'hui — la conversion est sans perte (vérifier au préalable qu'aucune
  ligne active en double n'existe ; sinon échec de migration explicite).
- Colonnes ajoutées : `heartbeat_at TIMESTAMPTZ`, `workflow_execution_id UUID
  NULL REFERENCES workflow_execution(id)` (arbitrage **D-07 accepté** : **une
  seule `WorkflowExecution` par run** — celle du niveau run, créée par la Run
  API et référencée ici ; le `WorkflowExecution` **phase-level** créé par
  PhaseRunner est **supprimé** au profit de `phase_execution`, qui porte la
  progression de la phase ; correction du doublon §2.2-13), `egress_epoch BIGINT`,
  `egress_token TEXT` (token du bail, persisté pour reprise rapide §6.4),
  `policy_version INT`, `revocation_state TEXT` (§4.4), `cancel_requested_at TIMESTAMPTZ`,
  `idempotency_key TEXT` (clé client, `UNIQUE (engagement_id, idempotency_key)`
  partiel WHERE NOT NULL), `attempt INT NOT NULL DEFAULT 1` (run n° de la
  phase — réexécution explicite **ou reprise successeure** = nouvel attempt,
  même phase ; C2), `resumed_from UUID NULL REFERENCES phase_execution(id)`
  (lignée du successeur vers l'exécution interrompue qu'il remplace — C2 ;
  une seule lignée par exécution soldée `resumed`).
- `checkpoint_data` JSONB : conservé tel quel (non utilisé aujourd'hui) ;
  proposé pour le curseur de reprise `{completed_modules: [...], cursor:
  module_id}` — alternative préférée : dérivé des lignes agent_task (pas
  dupliqué).

**b) table `agent_task` (nouvelle, `public`)**

Une ligne par (run, module, tentative). Justification : A7 (relations
PhaseExecution/WorkflowExecution/AgentTask/Checkpoint/résultats), reprise
fine §6, idempotence §7, et fait que l'AgentTask n'existe aujourd'hui qu'en
Redis (24 h) — PostgreSQL doit redevenir la source de vérité (DEC-002).

```
agent_task (
  id                 UUID PK DEFAULT gen_random_uuid(),   -- = AgentTask.id = job_id arq
  phase_execution_id UUID NOT NULL REFERENCES phase_execution(id) ON DELETE CASCADE,
  engagement_id      UUID NOT NULL REFERENCES engagements(id) ON DELETE CASCADE,
  workflow_execution_id UUID NULL REFERENCES workflow_execution(id),
  module_id          TEXT NOT NULL REFERENCES module_registry(id),
  agent_id           TEXT NOT NULL,
  agent_version      TEXT,
  attempt            INT NOT NULL DEFAULT 1,
  status             TEXT NOT NULL DEFAULT 'pending'
      CHECK (status IN ('pending','queued','running','done','failed','killed','partial','cancelled','unknown','skipped')),
  idempotency_key    TEXT NOT NULL,          -- "{phase_execution_id}:{module_id}:{attempt}"
  task_input         JSONB NOT NULL,          -- snapshot de l'input (scope, cibles, config module, fencing {engagement_id, epoch, token} et champs politique engagement_id/policy_version/content_hash au moment de l'émission — C3, §9.4)
  context_ref        TEXT,                    -- agentctx:... (Redis, TTL 24 h ; PG fait foi)
  enqueued_at        TIMESTAMPTZ,
  started_at         TIMESTAMPTZ,
  finished_at        TIMESTAMPTZ,
  result_ref         TEXT,                    -- référence coffre (résultat normalisé chiffré), jamais le brut en base
  assets_count       INT,
  error              TEXT,
  fencing_epoch      BIGINT,
  UNIQUE (phase_execution_id, module_id, attempt),
  UNIQUE (idempotency_key)
)
```

Choix de schéma : `public` (et non `eng_<uuid>`) par cohérence avec
`phase_execution`/`checkpoint` (même pattern FK `engagements.id ON DELETE
CASCADE` — la purge d'engagement supprime le schéma dédié, la suppression de
l'engagement cascade ici). Isolation par engagement préservée par la colonne
`engagement_id` + RBAC Gateway (lecture via API filtrée). Alternatives écartées
et pourquoi : schéma par engagement (impossible — les runs sont créés avant
tout module et le schéma n'est provisionné qu'à l'activation ; de plus
phase_execution est déjà en `public`) ; table Redis (violque DEC-002/A1).

**c) table `egress_policy_log` (nouvelle, `public`)**

```
egress_policy_log (
  id              BIGSERIAL PK,
  engagement_id   UUID NOT NULL REFERENCES engagements(id) ON DELETE CASCADE,
  policy_version  INT NOT NULL,
  policy_id       UUID NOT NULL,
  content_hash    TEXT NOT NULL,
  status          TEXT NOT NULL CHECK (status IN ('published','revoked','expired','failed')),
  published_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
  activated_at    TIMESTAMPTZ,            -- horodatage de l'accusé watcher (§9)
  ack_content_hash TEXT,                  -- hash confirmé par l'accusé
  revoked_at      TIMESTAMPTZ,
  deactivated_at  TIMESTAMPTZ,            -- accusé de désactivation/révocation
  run_id          UUID NULL REFERENCES phase_execution(id),
  UNIQUE (engagement_id, policy_version)
)
```

Rôles : allocation monotone de `policy_version`
(`SELECT COALESCE(MAX(policy_version),0)+1` dans la transaction de run),
preuve persistante publication/activation/révocation (A3/A4/A7), et support de
la révocation de politique orpheline (P-10). Le publisher existant refusant
l'écrasement d'une version, le log est la source d'allocation ; le volume
publié reste la preuve physique (le log ne remplace pas le volume).

**d) index/utilitaires** : index `phase_execution (status) WHERE status IN
('pending','running','paused','interrupted') AND heartbeat_at < now() -
interval` (réconciliateur) ; index `agent_task (phase_execution_id, status)`.

### 5.2 Schémas d'engagements — table `hypotheses` reportée (arbitrage D-08 accepté)

Vérifié : `findings` existe (schéma engagement), `hypotheses` n'existe pas,
alors que `AgentResult.hypotheses` existe dans le contrat.

**Arbitrage D-08 accepté (P1a.5.0.1)** : la création de la table `hypotheses`
est **reportée** jusqu'à (a) stabilisation de son contrat et (b) identification
d'un premier producteur réel. **Aucun schéma spéculatif n'est créé** : la
migration v008 « hypotheses » est supprimée du découpage (C5) ; P1a.5.1 se
limite à la migration v007 (§16). Les relations PhaseExecution / WorkflowExecution /
AgentTask / Checkpoint et le journal Egress (v007) sont conservés tels quels —
seule la table `hypotheses` est reportée.

Le schéma ci-dessous demeure une **proposition de forme** (non migrée, non
créée par cette conception), à valider avec le premier producteur réel —
l'étape de synthèse LLM (§14), unique producteur identifié : les modules
déterministes M1/M2 n'y contribuent pas (le worker renvoie `hypotheses=[]`
aujourd'hui, fait vérifié) :

```
hypotheses (                            -- PROPOSITION reportée (D-08), NON migrée
  id              UUID PK DEFAULT gen_random_uuid(),
  engagement_id   UUID NOT NULL,
  phase_execution_id UUID NULL,
  agent_task_id   UUID NULL,
  statement       TEXT NOT NULL,
  confidence      NUMERIC NOT NULL DEFAULT 0,
  status          TEXT NOT NULL DEFAULT 'pending'
      CHECK (status IN ('pending','validated','rejected','superseded')),
  evidence_refs   JSONB NOT NULL DEFAULT '[]',
  provenance      JSONB NOT NULL DEFAULT '{}',   -- module, source/preuve, plan de validation
  created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at      TIMESTAMPTZ NOT NULL DEFAULT now()
)
```

- La création (migration itérant les schémas `eng_<hex>` existants +
  `engagement_schema.py` pour les futurs engagements — patron déjà utilisé)
  sera portée par la mission du **premier producteur réel** (branchement
  LLM/synthèse — ultérieure, §14.3), avec son contrat validé à ce moment.
- `findings` : inchangé. Le chemin PhaseRunner ne l'alimente pas encore ;
  l'alimentation (secrets candidats « candidate », discipline AGENTS.md)
  relève des modules qui produiront des findings (M7+) — identifié comme
  besoin, pas implémenté ici.

### 5.3 Consommateurs existants et impacts

- `GET .../tasks/{id}` (legacy) : inchangé (legacy gelé, §12).
- `insert_discovered_assets` : inchangé (dédup kind/value déjà là — réserve
  « dédup assets » B5.2.1 conservée).
- Purge d'engagement (P0.4) : le DROP du schéma dédié ne touche pas `public` ;
  les lignes `public` (phase_execution, agent_task, egress_policy_log) cascment
  sur la **suppression de l'engagement**, pas sur la purge. Comportement
  existant de phase_execution conservé ; à documenter (la purge laisse les
  lignes d'audit/exécution en `public` — cohérent avec R7 « conserver l'audit,
  purger les données métier »).
- Audit : nouvelles actions (voir §17.4 liste) via `append_audit` existant —
  chaîne chaînée préservée.
- Tests P1b.2 non collectables (réserve PLAN_DIRECTEUR §3) : les modèles
  existent désormais ; diagnostiquer séparément (pas dans cette mission).

---

## 6. Reprise et réconciliation après crash (livrable 5)

### 6.1 Mécanisme de reprise choisi : réconciliateur PostgreSQL dans le processus Gateway

Conformément à A1 (et DEC-002 « reprise hybride ») : pas de supervisor externe,
pas de rejeu automatique. Un **réconciliateur** tourne (a) au démarrage de la
Gateway (avant d'accepter nouveaux runs) et (b) périodiquement (proposition :
30 s), uniquement sous le **bail de contrôle Gateway** (D-10/C4 — §7.3–§7.4) : le
verrou Egress ne protège pas les réconciliateurs (opérations transversales aux
engagements). Il ne relance jamais un module lui-même : il **classe**, **répare
ce qui est prouvable**, et **demande une décision** sinon. L'évaluation d'une
éventuelle reprise rapide d'un run `interrupted` (§6.4) est faite par le
processus redémarré, sous ce même bail de contrôle, après acquisition du
verrou PostgreSQL (§7.4-4) — et **doit aboutir à un refus** tant que la preuve
suffisante de neutralisation de l'ancien pilote n'est pas démontrable
(règle cardinale §6.4.1 — C1/P1a.5.0.3).

### 6.2 Détection

- Run non terminal (`pending/running/paused/interrupted`) avec
  `heartbeat_at` antérieur à `now() - (3 × heartbeat_interval + marge)`
  (proposition : intervalle 10 s, seuil ≈ 45 s) ou `heartbeat_at IS NULL`
  pour un `pending` ancien (> 5 min) → candidat à la réconciliation.
- `paused` avec checkpoint `pending` : **pas** un crash — état humain légitime,
  aucun traitement (sauf annulation).

### 6.3 Classification par module (lignes agent_task du run)

Pour chaque ligne `agent_task` d'un run `interrupted`, dans l'ordre :

| Situation vérifiée | Classification | Action |
|---|---|---|
| `status=done`, résultat persisté (result_ref) | Fait | `skipped` sémantique au reprise ; ne jamais ré-exécuter |
| `status=pending`, jamais enfilé (`enqueued_at NULL`) | Preuve que l'exécution n'a **pas** démarré | Ré-enfilable lors de la reprise (tentative module inchangée — l'exécution n'ayant jamais démarré) ; le réconciliateur ne relance rien lui-même : la reprise reste explicite (reprise rapide §6.4 — **refusée par défaut** tant que la neutralisation de l'ancien pilote n'est pas démontrée, §6.4.1 — ou successeur §11.3) — seul cas de ré-enfilement sans décision module (C2) |
| `status=queued/running`, job arq **avec résultat** disponible (rétention `keep_result` explicite 24 h — D-09 ; défaut arq ~1 j vérifié `arq/worker.py:180`) | Terminé côté worker | Réattacher : persister le résultat (assets dédupliqués — idempotent), `done`. La persistance PG (result_ref) est la condition de réutilisabilité ultérieure (C2) |
| `status=queued/running`, job arq `in_progress` **et** bail encore courant (rare : redémarrage < bail) | Exécution possiblement vivante | Attendre la fin bornée ; si le bail a expiré entre-temps, le fencing tue le job (§6.4) → classification suivante |
| `status=queued/running`, job arq terminal `killed/failed` (fencing_lost, timeout, outage) | Terminé en échec | Laisser le statut terminal ; le run reste `interrupted` |
| `status=queued/running`, job arq `not_found` **et** résultat expiré/introuvable | **Incertain** | `unknown` — **jamais de relance automatique** (A1) ; décision opérateur obligatoire |
| `status=unknown` déjà | Incertain | Décision opérateur |

Règle cardinale (A1) : **« never blindly relaunch »** est implémentée par
l'exclusion de toute relance automatique hors « preuve de non-démarrage ».
La garde worker existante (`resume_refusal_reason`, B5.2.5.1) couvre le cas
symétrique côté exécution (job enfilé avant une perte Redis sans fencing =
refusé) ; le réconciliateur couvre le cas Gateway. Les deux sont complémentaires
et n'introduisent pas un second mécanisme de récupération.

### 6.4 Bail Egress et reprise rapide (même `run_id`) — conditions cumulatives (correction C2)

Deux voies de poursuite d'un run interrompu, strictement distinguées :

- **reprise rapide** : poursuite de **la même exécution** — même `run_id`,
  mêmes lignes `agent_task`, même lignée d'exécution. Exception bornée,
  **capacité conditionnelle interdite par défaut** (règle cardinale §6.4.1 —
  C1/P1a.5.0.3) ;
- **reprise explicite** (§11.3) : création d'une exécution **successeure** —
  nouveau `run_id`, `attempt+1`, lignée `resumed_from`, ancien run soldé
  `resumed` et conservé dans l'historique. Voie par défaut dès qu'une seule
  condition de reprise rapide n'est pas démontrable — et, depuis la règle
  cardinale §6.4.1 (C1/P1a.5.0.3), la condition 2 (preuve suffisante de
  neutralisation de l'ancien pilote) n'étant démontrable par aucun mécanisme
  existant, la reprise explicite est **la voie de poursuite par défaut dans
  tous les cas** tant qu'un mécanisme de preuve approprié n'existe pas
  (Q-01, §17.5).

Le token du bail est persisté (`phase_execution.egress_token`, §5.1a) au moment
de l'acquisition ; l'epoch l'est aussi (`phase_execution.egress_epoch`). Aucune
de ces deux voies n'est une relance automatique : A1 (« never blindly relaunch »)
s'applique aux deux.

#### 6.4.1 Conditions cumulatives de la reprise rapide (toutes requises — aucune substituable)

**Règle cardinale (C1/P1a.5.0.3 — normative)** : tant qu'une preuve
suffisante de neutralisation de l'ancien pilote Gateway n'est pas disponible
et démontrée, **la reprise rapide est interdite** (fail-closed). Cinq preuves
sont **insuffisantes à elles seules** et aucune ne peut se substituer à la
preuve de neutralisation :

1. **la perte de la connexion PostgreSQL de contrôle** ne prouve pas que
   l'ancien processus Gateway est arrêté — il peut survivre à cette perte
   (§7.4-1) ;
2. **l'acquisition du verrou PostgreSQL par une nouvelle instance** ne prouve
   pas que l'ancien processus est neutralisé — elle ne prouve que la mort de
   sa session tenante (§7.4-1) ;
3. **la validité du bail Egress et du fencing token** ne constitue pas une
   preuve suffisante de neutralisation de l'ancien pilote — elle prouve la
   fraîcheur de l'autorité d'exécution, pas l'inertie du pilote (§6.4.2) ;
4. **un heartbeat devenu obsolète** ne constitue pas une preuve de mort du
   processus — il peut vivre sans pilote utile (§6.2, §7.4) ;
5. **une durée inférieure au bail Egress** (redémarrage « rapide ») ne suffit
   pas à autoriser une reprise rapide (§6.4.2).

Aucun mécanisme permettant d'obtenir une preuve suffisante de neutralisation
n'est inventé par cette conception : il dépend d'un arbitrage dédié (Q-01,
§17.5 — non arbitré). La reprise explicite par un nouveau run (nouvel
identifiant, historique conservé — §11.3) demeure le comportement sûr lorsque
les conditions de reprise rapide ne sont pas démontrées.

La reprise rapide avec le même `run_id` n'est autorisée que si **toutes** les
conditions ci-dessous sont vérifiées **et démontrées** par la nouvelle Gateway
avant toute réattache. Elles touchent deux autorités distinctes : l'**autorité
de pilotage** (conditions 1–2 — verrou de contrôle PostgreSQL, D-10, et
neutralisation démontrée de l'ancien pilote) et l'**autorité d'exécution
Egress** (conditions 3–5 — bail, token, epoch) ; la condition 2 ne se déduit
**jamais** des conditions 1, 3–5 (§6.4.2).

| # | Condition | Mécanisme qui la porte | Démontrée par |
|---|---|---|---|
| 1 | La nouvelle Gateway a acquis le verrou de contrôle PostgreSQL | bail de contrôle D-10 (§7.3–§7.4) — acquis au démarrage **avant** tout composant de pilotage | `pg_try_advisory_lock` réussi sur la connexion dédiée. Sans lui, aucune reprise n'est possible : une seconde instance est refusée au démarrage (§7.3) et une instance qui ne détient pas le verrou ne reprend aucun run, même « à l'identique » |
| 2 | **Preuve suffisante de neutralisation de l'ancien pilote** : ce processus est effectivement arrêté, ou démontrablement incapable de poursuivre des opérations de pilotage | **Aucun mécanisme existant ne fournit cette preuve.** Ce qui est démontrable aujourd'hui n'est qu'un proxéma **nécessaire mais insuffisant** : la mort de la session tenante de l'ancien verrou (condition 1) et l'obligation D-10 imposant à l'ancien processus l'arrêt fail-closed de ses composants de pilotage à la perte de sa connexion (§7.4-2) — obligation **non observable** par la nouvelle Gateway ; entre la perte de la connexion et sa détection par l'ancien processus, celui-ci peut achever une opération sensible en cours (fenêtre non fenceée, §7.4-3). Un mécanisme suffisant (ex. fencing Gateway distinct) relève de **Q-01** (§17.5) — non arbitré, non introduit ici (C3) | **Rien de disponible à ce jour** — cette condition est donc **actuellement non démontrable** → reprise rapide **interdite** (règle cardinale ci-dessus). Aucune preuve partielle ne la substitue : perte de la connexion de contrôle, acquisition du verrou par une nouvelle instance, validité du bail/fencing, heartbeat obsolète, durée inférieure au bail (§6.4.2) |
| 3 | Le bail Egress original est toujours valide | `EgressLock.verify` / état Redis (existant) | la clé `egress:lock` porte encore exactement le token persisté en PG ; Redis indisponible → condition non démontrable → refus (fail-closed) |
| 4 | Le token et l'epoch Egress correspondent toujours à l'autorité attendue | `fencing_current` (existant) + valeurs persistées (§5.1a) | token **et** epoch du bail courant égaux aux valeurs persistées du run ; toute rotation (nouvelle acquisition) change les deux → refus |
| 5 | Aucun changement de fencing n'a invalidé l'ancien contexte | epoch monotone (`INCR` Lua, existant) | epoch du run == epoch courant ; un epoch supérieur prouve qu'une acquisition a eu lieu entre-temps : l'ancien contexte (fencing porté par les jobs, clés informatives §9.4) est périmé → refus |
| 6 | L'état du job Arq et celui du module en cours ont été vérifiés | classification §6.3 (états arq : `in_progress`, résultat disponible, terminal, `not_found`) | chaque ligne `agent_task` du run se résout en un état **ré-attachable** (fait persisté, jamais enfilé, résultat disponible, en cours avec fin bornée). Toute situation `unknown` (job introuvable + résultat expiré, état indésignable) ou tout état terminal échoué → refus de la reprise rapide → décision opérateur (§6.3, §11.3) |
| 7 | La réattache du driver ne provoque ni double exécution ni duplication d'effets | unicité PG (§5.1b, §7.1), `job_id = agent_task.id` déterministe (`arq_adapter.py:221`), écriture avant enqueue, résultats persistés une fois (result_ref), assets dédupliqués (kind, value) | le driver ré-attaché ne ré-émet aucun (module, attempt) existant ; un job en cours est **attendu** (fin bornée §6.3), jamais ré-enfilé ; un résultat disponible est ré-attaché et persisté une seule fois (réattache idempotente — §15.2) |

Ordre d'évaluation : 1 → 2 (autorité de pilotage et neutralisation démontrée),
puis 3 → 5 (autorité d'exécution Egress), puis 6 → 7 (état vérifié, absence de
double effet). La première condition non démontrable interrompt l'évaluation :
**refus de la reprise rapide, fail-closed** ; le run reste `interrupted` et la
voie de poursuite est la reprise explicite (§11.3) ou la décision opérateur
(§6.3), jamais une relance aveugle (A1). **Dans l'état actuel de la
conception, l'évaluation s'arrête systématiquement à la condition 2** (preuve
de neutralisation non démontrable — aucun mécanisme existant, Q-01 non arbitré)
: la reprise rapide est **refusée par défaut**, et la reprise explicite est la
voie de poursuite.

Si — et seulement si — un mécanisme de preuve suffisante de neutralisation est
ultérieurement arbitré (Q-01, §17.5), implémenté et démontré, le processus
relancé : vérifie `verify(token)` (Redis), **prend le relais du watchdog** de
renouvellement du bail, et réattache le driver sur le module en cours
(identifiant de job arq persisté dans `agent_task.id`). C'est alors la seule
voie de « reprise à l'identique » — capacité conditionnelle, non active en
l'état (§6.4.3).

#### 6.4.2 Ce que chaque preuve ne prouve pas (limites — C2, consolidées C1/P1a.5.0.3)

Les cinq insuffisances de la règle cardinale §6.4.1, énoncées ici une à une :

- **La perte de la connexion PostgreSQL de contrôle ne prouve pas, à elle
  seule, que l'ancien processus Gateway est arrêté.** Le processus peut
  survivre à cette perte (partition réseau ne touchant que PostgreSQL, blocage)
  et continuer, le temps de sa détection, à achever des opérations en cours
  (§7.4-1, §7.4-3). La perte de la connexion de contrôle est un fait
  PostgreSQL, pas un fait d'arrêt du processus.
- **L'acquisition du verrou de contrôle PostgreSQL par une nouvelle instance
  ne prouve pas non plus que l'ancien processus est neutralisé.** Elle prouve
  que la session tenante de l'ancien verrou est morte (verrou lié à la
  session) ; le processus peut survivre à cette perte. La libération d'un
  advisory lock ne constitue **pas** un fencing token Gateway (§7.4-1,
  §7.4-3) et ne démontre pas la condition 2.
- **La validité du bail Egress et du fencing token ne constitue pas une preuve
  suffisante de neutralisation de l'ancien pilote.** Un token encore valide
  peut être celui que l'ancien pilote renouvelle lui-même : il prouve la
  fraîcheur du **bail** (autorité d'exécution), pas la mort ni l'inertie du
  **pilote** (autorité de pilotage). C'est pourquoi la condition 2 est distincte
  des conditions 3–5 et doit être démontrée séparément ; aucune condition 3–5
  ne la substitue.
- **Un heartbeat devenu obsolète ne constitue pas une preuve de mort du
  processus.** Il peut vivre sans pilote utile (§7.4). Son obsolétence
  déclenche la classification `interrupted` (§6.2) ; elle n'autorise jamais,
  à elle seule, la reprise rapide.
- **Une durée inférieure au bail Egress ne suffit pas à autoriser une reprise
  rapide.** Un redémarrage « rapide » (< bail) n'est pas une preuve de
  neutralisation : le bail peut rester valide précisément parce que l'ancien
  watchdog renouvelle encore (ancien processus vivant sans pilote utile, ou
  partition ne touchant que PostgreSQL) ; et un redémarrage lent n'y change
  rien — seule la démonstration de la condition 2 (preuve suffisante de
  neutralisation, actuellement non démontrable) ouvre ou ferme la voie. Aucune
  durée, aucune attente, aucun délai ne se substituent à cette démonstration.

#### 6.4.3 Limite résiduelle et règle fail-closed

Les garanties existantes — verrou de contrôle PostgreSQL (conçu D-10, non
implémenté à ce jour : §7.4) et fencing Egress (implémenté, §2.1) — **ne
permettent pas de démontrer formellement l'absence d'un ancien pilote encore
actif** : entre la mort de la connexion dédiée et sa détection par l'ancien
processus, celui-ci peut achever une opération sensible en cours (fenêtre
bornée, §7.4-3), et aucun mécanisme de fencing distinct n'existe pour
neutraliser un ancien processus qui ne se serait pas arrêté. **La protection
apportée par le verrou Egress et le fencing ne doit pas être présentée comme
une garantie complète de neutralisation du Gateway** (C3) : ils bornent les
effets d'exécution réseau des jobs (autorités d'exécution), ils ne prouvent
rien sur l'arrêt du processus de pilotage. En conséquence :

- **règle cardinale (C1/P1a.5.0.3)** : tant qu'une preuve suffisante de
  neutralisation de l'ancien pilote n'est pas disponible et démontrée, la
  reprise rapide est **interdite** (fail-closed) — et dans l'état actuel de la
  conception cette preuve n'est **pas** disponible (condition 2 non
  démontrable : §6.4.1) ;
- la reprise rapide exige par ailleurs la démonstration **cumulative** des
  conditions §6.4.1 ; toute condition non démontrable (preuve de
  neutralisation absente — cas actuel —, Redis illisible, état PG incohérent,
  état Arq indésignable, divergence epoch/token) → **refus fail-closed** de la
  reprise rapide, avec repli vers la reprise explicite ou la décision
  opérateur ;
- **aucun mécanisme d'autorité supplémentaire n'est introduit** par cette
  conception et **aucun ACK Redis n'est autorisé à faire autorité** (A3 :
  l'autorité reste la politique signée + le verrou + PostgreSQL ; les clés
  Redis restent informatives ou de fencing, jamais des accusés d'autorité) ;
  aucun mécanisme de preuve de neutralisation n'est inventé (C1) ;
- un mécanisme de fencing Gateway distinct (epoch/jeton monotone de pilotage)
  supprimerait la limite résiduelle mais **n'est pas arbitré** : question
  ouverte **Q-01** (§17.5), nécessitant un arbitrage formel du propriétaire.
  Cette conception ne l'introduit pas implicitement (C3) ; tant qu'il n'est
  pas arbitré, **la reprise rapide reste interdite** (la limite est documentée,
  pas compensée) et la reprise explicite demeure la voie de poursuite par
  défaut. La reprise rapide est conservée comme **capacité conditionnelle
  future**, dépendante de cet arbitrage et de la mise en œuvre d'un mécanisme
  approprié démontrable.

#### 6.4.4 Bail expiré ou epoch changé : reprise rapide interdite, reprise explicite

Si le bail Egress a expiré (clé absente — expiration naturelle en ≤ bail après
le dernier renouvellement, l'ancien pilote ayant arrêté ses watchdogs sur perte
de l'autorité de pilotage §7.4-2 — mais cet arrêt est une **obligation de
réalisation D-10 non encore observable**, et non une preuve acquise de
neutralisation de l'ancien pilote —, ou mort du processus) ou si l'epoch a
changé
(nouvelle acquisition entre-temps), **la reprise avec le même `run_id` est
interdite** : le token persisté est périmé, l'ancien contexte de fencing est
invalidé, et tout job réseau porteur de l'ancien fencing est tué au poll
suivant (0,2 s, `worker.py:_watch_stop`) — le système **se settle tout seul en
échec**, jamais en double exécution. Le run passe `interrupted` avec modules
classés §6.3, puis s'applique le mécanisme de reprise explicite déjà défini
(§11.3, rôle lead — D-01) : ancien run conservé intégralement dans
l'historique (ligne, lignes `agent_task`, état `resumed` — aucune réécriture
d'historique), état approprié, **décision du Lead** sur les modules
d'exécution incertaine (`unknown` exigent une décision explicite — pas de
default), création d'une exécution successeure (nouveau `run_id`, `attempt+1`,
lignée `resumed_from`), reacquisition d'un **nouveau bail** (epoch incrémenté)
et nouvelle politique. Les résultats précédemment terminés ne sont réutilisables
que s'ils sont **persistés et vérifiables** en PG (result_ref) (§6.3, §11.3).
Conséquence assumée (C2) : une reprise complète d'un run long après crash >
bail n'existe pas en v1 — seule la reprise explicite la couvre.

**Réciproque (C1/P1a.5.0.3)** : la validité du bail n'ouvre pas davantage la
voie de la reprise rapide. Même lorsque le bail Egress est encore courant
(token/epoch conformes, conditions 3–5 démontrables), la condition 2 (preuve
suffisante de neutralisation de l'ancien pilote) reste non démontrable par
aucun mécanisme existant (§6.4.1) : la reprise rapide demeure **interdite dans
tous les cas** tant qu'un mécanisme de preuve approprié n'existe pas (Q-01,
§17.5). Aucune durée écoulée, aucun bail valide ne lève cette interdiction.

#### 6.4.5 C1 — nuance bail/révocation

L'expiration du bail Redis met fin à l'**autorité d'exécution** du run
(fencing périmé, jobs orphelins tués) ; elle ne prouve **pas** que la politique
a été désactivée côté sas. La désactivation effective ne se prouve que par
l'accusé du watcher (`deactivated_revoked` / `deactivated_expired`) ou une
désactivation démontrée (§10.2) ; sans cela, l'incident de révocation reste
bloquant (§6.5, §10.3).

### 6.5 Réconciliation des politiques orphelines

Cas : run crashé **après** activation de la politique, **avant** révocation ;
le bail expire mais la politique signée reste `current` et active côté watcher
jusqu'à `expires_at` (TTL défaut générateur : 8 h — trop long pour bloquer la
séquentialité v1 : un second engagement candidat déclenche `AMBIGUOUS` et
reste bloqué, `egress_watcher.py:479-486` ; D-02 accepté : TTL dorénavant borné
au run — §16 P1a.5.3 — ce qui réduit cette fenêtre, sans la supprimer).

Procédure (P-10 — **arbitrage D-03 accepté** : le réconciliateur peut traiter
les politiques orphelines **sous conditions strictes** ; une révocation non
confirmée reste un **incident bloquant**. Le contrat DEC-010 n'est pas modifié :
publication toujours sous bail avec token valide) :

1. Préconditions strictes (toutes vérifiées) : run `interrupted`/`failed` sans
   run actif pour l'engagement ; bail expiré (epoch courant ≠ epoch du run) ;
   aucun job arq rattaché au run encore `in_progress` ; heartbeat stale depuis
   > seuil ; `egress_policy_log` montre une politique `published` sans
   `deactivated_at`.
2. Action : le réconciliateur **acquiert le verrou au nom de l'engagement
   orphelin** (acquisition Lua normale — si le run est réellement vivant quelque
   part, l'acquisition échoue et rien ne se passe), publie la **révocation
   signée** version N+1 sous ce bail (fencing re-vérifié par le publisher
   existant), attend l'accusé de désactivation (timeout borné) ; **ne libère le
   bail que si l'accusé est reçu** (C1 — §10.2/§10.3).
3. Effet : watcher → `DEACTIVATED_REVOKED` + coupure ; séquentialité débloquée.
4. Preuve : audit `egress.policy.revoked` (acteur = reconciliateur) +
   `egress.lock.acquired/released` + ligne `egress_policy_log.revoked_at`.
5. **Échec de confirmation (C1/D-03)** : si l'accusé de désactivation ne
   revient pas (watcher mort, volume perdu, timeout), la révocation **n'est pas
   considérée effective** : l'incident reste **bloquant** (`revocation_state=failed_incident`,
   run `failed`, audit) et aucun nouveau run ne peut être accepté tant que la
   désactivation n'est pas démontrée (§10.3 — côté sas, le watcher maintient
   son état `AMBIGUOUS` qui refuse l'activation d'une seconde politique : la
   séquentialité n'est pas relâchée). Le réconciliateur peut **réessayer** la
   révocation sous un **nouveau bail** et un **fencing token valide** (nouvelle
   acquisition Lua ; si l'epoch a changé entre-temps, l'ancien token est refusé
   — fail-closed), à chaque passage de réconciliation, dans la limite des
   réessais bornés par passage. **L'expiration du bail Redis ne constitue pas
   une preuve de désactivation** ; l'expiration du TTL de la politique non plus
   en l'absence d'accusé : seule l'expiration *vérifiée* par l'accusé
   `deactivated_expired` (watcher l'ayant effectivement désactivée) rend la
   libération légitime (§10.3).

Alternative écartée : laisser le TTL expirer seul (blocage jusqu'au TTL =
inacceptable opérationnellement — d'autant que l'expiration du TTL sans accusé
n'est pas une preuve de désactivation, C1) ; ou révoquer sans verrou (violerait
le fencing DEC-010).

### 6.6 Idempotence de la réconciliation

Le réconciliateur est lui-même idempotent : chaque action est conditionnée à
un état PG verrouillé (`SELECT ... FOR UPDATE` sur la ligne phase_execution /
agent_task) ; deux passages successifs ne peuvent pas double-classer (statuts
terminaux non ré-ouverts) ; l'audit trace chaque classification.

---

## 7. Idempotence et prévention des doubles exécutions (livrable 6)

### 7.1 Couches

1. **Clé d'idempotence client (lancement)** — `Idempotency-Key` (header ou
   corps), unique par engagement (contrainte PG §5.1a). Rejeu identique =
   même run (202 + `idempotent_replay: true`) ; même clé + charge différente =
   409. Sans clé : lancement non idempotent (documenté ; le dashboard CLI en
   fournira une).
2. **Unicité du run actif** — index partiel §5.1a : impossible de lancer deux
   runs `pending/running/paused/interrupted` sur la même phase (409 « run actif
   déjà en cours »). Couvre le double-clic et les deux opérateurs. Une
   exécution soldée `resumed` sort de l'ensemble actif : seul un successeur
   créé par reprise explicite (lead, D-01) peut lui succéder — pas de second
   lancement direct sur une phase dont un run `interrupted` non soldé existe
   (§4.2, C2).
3. **Unicité du module par tentative** — `UNIQUE (phase_execution_id,
   module_id, attempt)` + `idempotency_key` dérivée : le driver ne peut pas
   émettre deux fois le même (module, attempt) dans une exécution ; une reprise
   successeure crée une **nouvelle exécution** (nouvelles lignes `agent_task`,
   tentative module reprenant à 1 dans le successeur — l'historique de
   l'exécution précédente, y compris ses lignes, est préservé, C2/§5.1a).
4. **Identifiant arq déterministe** — `job_id = agent_task.id` (déjà le cas,
   `arq_adapter.py:221`) : un double enqueue du même id est refusé/déTECTable
   côté arq (job id existant) ; le driver vérifie PG avant enqueue (écrit
   d'abord, enqueue ensuite — ordre inverse = fenêtre orpheline déjà gérée par
   la classification `not_found`).
5. **Fencing Egress** — tout job réseau porte `{engagement_id, epoch, token}` ;
   worker et sous-jobs revérifient avant et pendant l'exécution
   (`worker.py:170,437`, `worker_tool_adapter.py:141`). Un run périmé ne peut
   pas produire d'effet réseau même si Redis/PG mentent.
6. **Garde de reprise worker** — `resume_refusal_reason` (B5.2.5.1) : job
   enfilé avant une perte Redis sans fencing vérifiable = refusé explicitement.
7. **Côté résultats** — persistance des assets dédupliquée par (kind, value)
   (`services/assets.py:65`) : ré-attacher un résultat déjà persisté ne crée pas
   de doublon d'actifs. Les résultats de modules sont persistés une fois
   (result_ref) ; la collecte est idempotente par construction.

### 7.2 Comportements de rejeu définis (A2)

| Scénario | Comportement |
|---|---|
| Rejeu du POST de lancement, même clé, même charge | Même run retourné (202, `idempotent_replay: true`), aucun nouvel effet |
| Rejeu, même clé, charge différente | 409 (conflit d'idempotence), audit |
| Rejeu sans clé pendant qu'un run actif existe | 409 (unicité run actif §7.1-2) |
| Rejeu sans clé, aucun run actif | Nouveau run (attempt +1 de la phase) — comportement normal, pas un rejeu |
| Rejeu de `POST .../checkpoints/{id}` après traitement | 409 (« checkpoint déjà traité » — comportement existant `phase_runner.py:523` conservé) |
| Rejeu de `cancel` | Idempotent : 200/202 avec état courant ; terminal déjà `cancelled` → 200 no-op |
| Rejeu de `resume` sur run non `interrupted` | 409 |
| Rejeu de `resume` après création du successeur | Repli idempotent : le successeur existant est retourné (même run_id successeur, lignée `resumed_from`), aucun second successeur (C2/A2) |

### 7.3 Prévention des doubles exécutions — garanties réelles et limites

- **Garanti** : pas de double exécution réseau du même module dans le même run
  (unicité PG + fencing) ; pas de double run de phase (index partiel) ; pas de
  reprise réseau après perte d'autorité d'exécution Egress (fencing + garde
  worker).
- **Limite assumée 1** : un module `done` peut être **ré-exécuté dans un
  nouveau run** (attempt+1) — c'est voulu (re-run de phase) ; la déduplication
  sémantique des assets couvre le double-compte, pas le double-trafic. Le
  re-run d'une phase déjà `completed` exige un run actif absent (vérifié) et
  est audité.
- **Limite assumée 2** : exécution « au moins une fois » côté worker entre
  enqueue et mort subite du processus worker **pendant** l'exécution réseau :
  le fencing tue le job, mais le trafic déjà émis avant la mort n'est pas
  rétractable. C'est la nature même du fencing (DEC-010) — jamais « exactement
  une fois » en réseau ; la séquentialité v1 bornée l'impact (un seul
  engagement à la fois).
- **Garantie (D-10/C4) — instance Gateway unique protégée techniquement** : la
  v1 n'expose qu'une seule Gateway active, et ce singletons n'est **pas** une
  simple convention de déploiement. Mécanisme : un **bail de contrôle
  PostgreSQL** (verrou consultatif de session — `pg_try_advisory_lock` sur une
  connexion dédiée, détenu tant que le processus vit) est acquis au démarrage de
  la Gateway, **avant** tout démarrage des composants de pilotage et de
  réconciliation (RunDriver, réconciliateur, watchdog, câblage
  publication/révocation). PG est la source de vérité (DEC-002) et le verrou
   est lié à la session : la mort du processus relâche le bail immédiatement
   (pas de TTL périmé à attendre) ; une perte de la connexion tenante est
   traitée comme perte d'autorité de contrôle → la détentrice cesse d'accepter
   et de poursuivre les runs (fail-closed, patron watchdog Egress) —
   comportement cible détaillé en **§7.4** (correction C4).
   - **Distinction des connexions (correction C2/P1a.5.0.3)** : la connexion
     PostgreSQL **dédiée** qui porte le verrou advisory de session est
     distincte des **autres connexions du pool applicatif** (une seule usine à
     sessions/engine partagée par les opérations métier — `core/db.py` :
     `make_engine`/`make_sessionmaker`, `pool_pre_ping`). Cette connexion
     PostgreSQL dédiée au verrou advisory est un **mécanisme cible non encore
     implémenté** (§7.4 — exigence de réalisation pour P1a.5.2/P1a.5.4) : la
     distinction ci-dessous décrit le comportement cible, non un état actuel
     du code. La perte de la connexion de contrôle **ne fait pas échouer
     automatiquement** les écritures métier exécutées via les autres
     connexions du pool ; une écriture réussie via une autre connexion du pool
     **ne constitue pas**, à elle seule, une preuve de détention du verrou
     advisory. Toute opération sensible nécessitant l'autorité du Gateway doit
     donc être protégée par une **vérification effective** de cette autorité
     (§7.4 — exigence de réalisation), et cette vérification laisse une
     fenêtre résiduelle entre le contrôle et l'effet (Q-01, §17.5).
   - **Seconde instance** : `pg_try_advisory_lock` échoue → refus de démarrer
    les composants incompatibles (pilotage/réconciliation) et **sortie non
    nulle explicite** (log + audit `gateway.instance.refused`) — pas de mode
    dégradé silencieux en v1 (un mode lecture seule dégradé est une évolution
    ultérieure, non présumée).
  - **Pourquoi le verrou Egress ne suffit pas** : le verrou Egress protège la
    **politique réseau par engagement** (un détenteur, fencing) ; il ne protège
    pas les réconciliateurs — le réconciliateur opère **transversalement** aux
    engagements (il acquiert des bails au nom d'engagements orphelins, publie
    des révocations, classe des runs) : deux réconciliateurs concurrents
    double-classeraient et double-publieraient malgré l'idempotence PG (§6.6),
    et deux RunDriver/publishers créeraient des fenêtres de publication
    concurrentes. Le bail de contrôle PG est donc la protection dédiée (D-10) ;
    l'idempotence §6.6 reste une ceinture, pas le mécanisme primaire.
  - **Limite assumée** : pas de failover automatique (crash Gateway =
    interruption, réconciliation §6) — la multi-instance Gateway (orchestration
    répliquée) reste une évolution ultérieure explicite, à ne pas présumer.

### 7.4 Perte du verrou de contrôle PostgreSQL — comportement cible (correction C4 / D-10)

**État vérifié du code (dépôt lu le 2026-12-27)** : aucun bail de contrôle
PostgreSQL n'existe aujourd'hui — le lifespan FastAPI (`main.py:26-37`) ne pose
aucun verrou consultatif et n'instancie aucun composant de pilotage ; le seul
`pg_advisory_xact_lock` du dépôt est celui de la chaîne d'audit
(`security/audit.py:64`), sans rapport avec le pilotage. **Tout ce qui suit est
donc une exigence de réalisation et de vérification pour P1a.5.2/P1a.5.4
(§16), pas une capacité démontrée** ; aucune garantie de cette section ne doit
être lue comme implémentée.

**Distinction des connexions PostgreSQL (correction C2/P1a.5.0.3)** — trois
entités à ne jamais confondre :

1. **la connexion PostgreSQL dédiée** qui détient le verrou advisory de
   session (bail de contrôle D-10) — elle porte l'autorité de pilotage ;
2. **les autres connexions utilisées par le pool applicatif** (usine à
   sessions/engine partagée — `core/db.py` : `make_engine`/`make_sessionmaker`,
   `pool_pre_ping`) — elles sont indépendantes de la connexion dédiée ;
3. **les opérations métier ou persistantes exécutées via ces autres
   connexions** (écritures `agent_task`, `egress_policy_log`, progression de
   run, audit) — elles **réussissent** même lorsque la connexion de contrôle
   est perdue : la perte de la connexion dédiée **ne fait pas échouer
   automatiquement** ces écritures.

Il s'ensuit deux exigences normatives : (a) une écriture réalisée via une
autre connexion du pool **ne constitue pas, à elle seule, une preuve de
détention du verrou advisory** ; (b) **toute opération sensible nécessitant
l'autorité du Gateway doit être protégée par une vérification effective de
cette autorité** (contrôle que la session dédiée est vivante et détient le
verrou) avant d'engager son effet — et cette vérification laisse une fenêtre
résiduelle entre le contrôle et l'effet, que **n'élimine pas** une simple
vérification préalable (§7.4-3, Q-01, §17.5).

La conception doit garantir le comportement suivant. Quatre faits **distincts**
sont à ne jamais confondre :

1. **La perte de l'autorité PostgreSQL** (fait automatique, côté PostgreSQL).
   Le verrou consultatif est lié à la session : la perte de la connexion
   dédiée — processus mort, connexion coupée, partition réseau affectant
   PostgreSQL — le relâche immédiatement. Cette perte est observable par
   PostgreSQL (un `pg_try_advisory_lock` d'une autre instance réussira), mais
   elle **ne prouve pas** que l'ancien processus Gateway a cessé de fonctionner
   : le processus peut survivre à la perte de sa connexion. **L'advisory lock
   ne fournit pas, à lui seul, un fencing token** : il ne porte aucune valeur
   monotone que les opérations de pilotage pourraient porter et prouver.
2. **L'arrêt effectif des composants de pilotage** (obligation côté ancien
   processus — exigence de réalisation). La connexion dédiée est **surveillée
   pendant toute la durée de vie des composants de pilotage** (RunDriver,
   réconciliateur, watchdogs, câblage publication/révocation, acceptation des
   runs). Sa perte entraîne **immédiatement après sa détection** :
   - l'arrêt de l'acceptation de nouveaux runs (la Run API refuse : 503
     fail-closed, audit — aucune poursuite d'acceptation) ;
   - l'arrêt de toute progression de run, publication ou révocation : la
     Gateway **ne poursuit aucune opération sensible sans preuve de détention
     du verrou**. La preuve de détention est locale (la session dédiée est
     vivante et détient le verrou ; elle n'est pas explicitement libérée) et
     non portable : elle **n'est pas transmise automatiquement** aux autres
     connexions du pool applicatif — les écritures métier exécutées via ces
     connexions continuent de réussir après la perte de la connexion de
     contrôle (correction C2/P1a.5.0.3, bloc « Distinction des connexions »
     ci-dessus). Chaque opération sensible exigeant l'autorité du Gateway
     doit donc inclure, avant d'engager son effet, une **vérification
     effective de cette autorité** (contrôle que la session dédiée est
     vivante et détient le verrou) ; une écriture réussie via une autre
     connexion du pool ne constitue pas une preuve de détention. Cette
     vérification laisse une fenêtre résiduelle entre le contrôle et l'effet,
     non éliminée par une vérification préalable (§7.4-3, Q-01) ; l'ordre
     « écriture d'abord, effet ensuite » (§7.1-4, §13.2) reste nécessaire
     mais **non suffisant** ;
   - l'arrêt des drivers actifs et des watchdogs de bail Egress des runs
     pilotés : les drivers sont interrompus ou rendus incapables de produire
     des effets non autorisés ; le bail expire alors de lui-même en ≤ bail et
     le fencing tue les jobs orphelins au poll suivant (0,2 s,
     `worker.py:_watch_stop`) — un bail renouvelé indéfiniment par un processus
     qui ne peut plus piloter est interdit (il bloquerait la réconciliation
     des politiques orphelines, §6.5, qui exige un bail expiré) ;
   - la sortie en mode **arrêt explicite** — audit + événement bus
     (`gateway.control_lock.lost`, §17.4). **La perte du verrou ne doit jamais
     provoquer une poursuite silencieuse en mode dégradé** ; pas de mode réduit
     non plus (évolution ultérieure, non présumée — §7.3).
   - La détection de la perte est bornée par une sonde de connexion à intervalle
     borné (exigence de réalisation ; proposition : sonde bornée < 1 s ou
     détection par échec d'écriture — valeur à fixer en P1a.5.2). La fenêtre
     entre la perte réelle et sa détection par l'ancien processus est la
     fenêtre non fenceée du point 3.
3. **La protection contre les effets tardifs de l'ancien processus** (bornée,
   non nulle).
   - Les opérations sensibles (allocation de version `egress_policy_log`,
     ligne `agent_task` avant enqueue, progression de run, audit de run) ne
     doivent engager **aucun nouvel effet** après la perte d'autorité. Cela
     n'est **pas automatique** (correction C2/P1a.5.0.3) : ces opérations
     écrivent via les connexions du pool applicatif, qui continuent de
     fonctionner après la perte de la connexion de contrôle — la protection
     exige donc une **vérification effective de l'autorité de contrôle** pour
     chaque opération sensible (exigence de réalisation, §7.3, bloc «
     Distinction des connexions »), et cette vérification laisse une fenêtre
     résiduelle entre le contrôle et l'effet, non éliminée par une simple
     vérification préalable (§7.4-3, Q-01, §17.5).
   - Les effets **déjà engagés avant la perte** sont pistés en PostgreSQL
     (lignes `agent_task`, `egress_policy_log`) et classés par le
     réconciliateur de la nouvelle instance (§6.3) ; un job arq en cours reste
     sous fencing Egress : porteur du même token/epoch, c'est un effet
     légitime du run (pas un effet non autorisé), ré-attachable ou classé.
   - Les workers et tâches Arq restent soumis aux mécanismes de fencing Egress
     existants (revérification `fencing_current` avant et pendant chaque job —
     `worker.py:170,437`, `worker_tool_adapter.py:141`, surveillance 0,2 s) :
     la perte du verrou de contrôle ne modifie **rien** à ce fencing.
   - **Limite (à ne pas masquer)** : entre la perte de la connexion et sa
     détection par l'ancien processus, celui-ci peut achever une opération en
     cours ; l'advisory lock ne fence pas cette fenêtre (pas de token). Un
     mécanisme de fencing Gateway distinct (epoch/jeton monotone de pilotage,
     revérifié par les opérations sensibles — analogue du epoch Egress DEC-010
     côté pilotage) est **évoqué comme option** mais **n'est pas arbitré** —
     question ouverte **Q-01** (§17.5), nécessitant un arbitrage formel du
     propriétaire ; cette conception ne l'introduit pas implicitement et ne
     choisit pas de solution technique à sa place (C3). Ne pas prétendre qu'une
     garantie est déjà implémentée : cette limite est documentée comme telle,
     la conduite fail-closed (§6.4.3) s'applique — dont l'**interdiction de la
     reprise rapide** tant que la neutralisation de l'ancien pilote n'est pas
     démontrée (règle cardinale §6.4.1, C1) —, **il ne doit pas être déclaré
     qu'aucun effet tardif n'est possible** tant que le mécanisme correspondant
     n'existe pas, et la fenêtre résiduelle (perte d'autorité → détection →
     neutralisation effective) doit être **mesurée et tracée** par les tests
     (§15, missions P1a.5.2/P1a.5.4), pas niée.
4. **L'acquisition du contrôle par une nouvelle instance** (D-10, §7.3). Une
   nouvelle Gateway ne pilote qu'après `pg_try_advisory_lock` réussi ; au
   démarrage, son réconciliateur classe les runs existants (§6) : runs au
   heartbeat obsolète → `interrupted`. La reprise rapide du même `run_id` n'est
   possible que si **toutes** les conditions cumulatives §6.4.1 sont démontrées
   (verrou de contrôle détenu, **preuve suffisante de neutralisation de
   l'ancien pilote démontrée**, bail Egress encore valide, token/epoch
   conformes, états Arq/modules vérifiés, réattache sans double effet) ; sinon,
   reprise explicite (§11.3) ou décision opérateur (§6.3). **L'acquisition du
   verrou par la nouvelle instance ne prouve pas la neutralisation de l'ancien
   processus** (elle ne prouve que la mort de sa session tenante — §7.4-1,
   §6.4.2) ; la condition de neutralisation n'étant démontrable par aucun
   mécanisme existant (Q-01 non arbitré), **la reprise rapide est refusée par
   défaut** (règle cardinale §6.4.1, C1/P1a.5.0.3). Le nouveau détenteur ne
   présume **jamais** que l'ancien processus est mort : il ne se fie qu'aux
   preuves (verrou acquis, bail vérifié, états PG/Arq contrôlés) — et l'absence
   de preuve de neutralisation interdit la reprise rapide.

**Exigences de réalisation et de vérification (résumé — détaillées §15/§16)** :
connexion dédiée surveillée pendant toute la durée de vie des composants de
pilotage ; arrêt immédiat de l'acceptation de nouveaux runs à sa perte ; aucune
opération sensible sans **vérification effective** de la détention du verrou
(une écriture via une autre connexion du pool n'est pas une preuve de
détention — C2) ; drivers actifs interrompus ou rendus incapables d'effets non
autorisés ; workers/Arq toujours sous fencing Egress existant ; aucune
poursuite silencieuse en mode dégradé ; nouvelle Gateway devant acquérir le
verrou avant toute reprise des opérations de pilotage ; **reprise rapide refusée
par défaut tant que la neutralisation de l'ancien pilote n'est pas démontrée**
(règle cardinale §6.4.1 — C1) ; runs existants classés par le réconciliateur
prévu (§6). Ces exigences seront implémentées en P1a.5.2 (bail de contrôle,
surveillance, arrêt fail-closed, vérification d'autorité des opérations
sensibles, conditions de reprise rapide) et vérifiées en P1a.5.2/P1a.5.4
(scénarios §15.2/§15.3 : perte de connexion processus vivant, partition PG
seule, démarrage simultané, redémarrage bail valide/expiré, effets tardifs,
réattache idempotente — avec distinction des six faits §15.0 et mesure de la
fenêtre résiduelle).

---

## 8. Cycle complet du verrou Egress (livrable 7)

Séquence cible (chaque étape : comportement attendu / composant réutilisé /
modification / garantie / limite / preuve) :

1. **Acquisition synchrone** (avant acceptation — A2)
   - Attendu : `SET egress:lock NX PX` + INCR epoch atomique (Lua existante).
     Conflit → 409 avec engagement détenteur disclosed ; Redis down → 503
     fail-closed. Jamais de file d'attente (A2 v1).
   - Réutilisé : `EgressLock.acquire` (egress_lock.py:108).
   - Modification : aucun (appel direct depuis la Run API, hors watchdog ; le
     watchdog démarre quand le driver prend le relais).
   - Garantie : pas deux détenteurs (atomicité Lua) ; audit
     `egress.lock.acquired/refused` (callback existant).
   - Limite : l'acquisition et le commit PG ne sont pas atomiques — si le
     commit PG échoue après acquisition, compensation : libération immédiate
     (token) + audit. Si le processus meurt entre les deux : ligne PG absente,
     bail expire seul (≤ lease) — pas de run fantôme.
   - Preuve : tests d'intégration Redis réel (conflit, panne, compensation).

2. **Détention pendant le run** — watchdog existant (renouvellement lease/3,
   perte signalée `handle.lost`), fencing re-vérifié avant chaque enqueue
   (`phase_runner.py:752`) et par le worker. Token persisté en PG (§6.4).

3. **Politique publiée sous bail** — generator+publisher existants ; ajout
   allocation version via `egress_policy_log` (§5.1c) ; publication
   `PublicationUncertainError` = échec (jamais de succès annoncé sur
   durabilité incertaine — comportement existant conservé).

4. **Activation + accusé** — §9 (watcher + receipt + probe). Échec de
   confirmation dans le timeout borné → run `failed` (fail-closed), tentative
   de révocation ; **libération uniquement sur accusé prouvant la
   désactivation ou la non-activation** (`deactivated_*` / `rejected`) ; accusé
   absent, `ambiguous` ou révocation échouée → incident bloquant, verrou
   conservé (C1 — §9.3, §10.3).

5. **Exécution** — modules séquentiels, chaque job fenced ; perte de bail en
   cours de run → interruption immédiate (mécanisme existant
   `_assert_egress_lease_current` + `fencing_lost` worker).

6. **Révocation en trois temps** (DEC-010 §C, A4) — §10.

7. **Libération** — UNIQUEMENT après accusé de désactivation/révocation reçu
   (ou expiration *vérifiée* par l'accusé `deactivated_expired` — l'expiration
   du bail Redis, comme l'expiration du TTL sans accusé, ne constituent jamais
   à elles seules une preuve de désactivation : C1) ; libération conditionnelle
   au token (Lua existante). **Modification A4** : aujourd'hui le code libère
   même si la révocation échoue (`phase_runner.py:197-212`) ; la cible retient
   le verrou en cas d'échec de révocation (§10.3).

8. **Crash / expiration du bail / fencing** — §6.4/§6.5. Le bail expire sans
   renouvellement ; le prochain acquéreur incrémente l'epoch ; les anciens
   renouvellements échouent (token périmé — Lua RENEW existante) ; les workers
   vérifient le token avant exécution et meurent au poll ; les clés
   d'annulation existantes tuent les jobs orphelins (mécanismes DEC-010 déjà
   en place, vérifiés dans `egress_lock.py` et `worker.py`).

---

## 9. Protocole publication, activation, accusé et sonde Worker (livrable 8)

### 9.1 Publication (inchangée — DEC-010 §B)

Volume partagé `policy/<engagement_id>/v<N>.yaml`, écriture tmp + fsync +
linkat (jamais d'écrasement) + symlink `current` atomique ; Gateway seule
écrivaine (montage rw côté Gateway, ro côté Egress — vérifié
`docker-compose.yml:104,274`) ; signature Ed25519 (clé privée confinée à la
Gateway) ; `content_hash` SHA-256. Réutilisé tel quel
(`egress_policy_publisher.py`).

### 9.2 Accusé d'activation (nouveau — A3)

- **Canal** : nouveau volume partagé `receipts/` — **Egress écrit, Gateway
  lit** (miroir exact du volume politique ; montage ro côté Gateway). Aucun
  ACK Redis comme mécanisme d'autorité (A3 respecté : le relay Redis §9.4 est
  informateur, l'accusé volume est la preuve).
- **Écriture** : le watcher écrit un fichier `receipt-<engagement>-v<N>.json`
  **après** `_set_active` réussi (maps + runtime appliqués — nginx/dnsmasq
  rechargés), de façon atomique (tmp+rename, patron existant `_write_state`).
  Contenu : `engagement_id`, `policy_version`, `policy_id`, `content_hash`,
  `status`, `outcome` (activated | deactivated_revoked | deactivated_expired |
  rejected | ambiguous), `activated_at` (horodatage UTC), `watcher_instance`.
- **Lien version+contenu** (A3) : l'accusé embarque `policy_version` ET
  `content_hash` — la Gateway compare les deux à sa politique attendue.
- **Anti-rejeu** : l'accusé porte un horizon monotone par watcher
  (compteur + horodatage) ; un accusé plus ancien que le dernier traité est
  ignoré. Le plancher anti-rejeu du watcher (`active.json`) reste la barrière
  côté sas.
- **Limite assumée** : le volume receipts est une preuve **fichier** ; si le
  conteneur Egress perd le volume (recréation), les accusés sont perdus — la
  Gateway les traite comme « activation incertaine » → fail-closed (A3).
  La persistance durable des accusés côté Gateway (table
  `egress_policy_log.activated_at`) fait foi ensuite.
- **Modification image egress** : montage du volume + écriture watcher
  (additif ; contrat DEC-010 inchangé — aucun signal ne porte le contenu).

### 9.3 Probe Gateway (accusé horodaté après validation et reload effectif)

- Le RunDriver, après publication, **attend** l'accusé `activated` pour
  (engagement, version, content_hash) avec timeout borné (proposition : 30 s,
  configurable ; poll fichier 0,5 s — patron existant `_await_policy_activation`
  `phase_runner.py:214`, qui devient probe **réelle** au lieu du callback
  optionnel jamais branché).
- Sans accusé dans le timeout → **fail-closed** : run `failed`, tentative de
  révocation (l'absence de confirmation est un refus, jamais une ouverture —
  principe déjà documenté `phase_runner.py:218-220`). **Libération du verrou
  conditionnée (C1)** : uniquement sur un accusé prouvant la désactivation ou la
  non-activation de la politique (`deactivated_revoked` / `deactivated_expired`
  / `rejected`) ; accusé absent, `ambiguous` ou révocation échouée → incident
  bloquant (`revocation_state=failed_incident`, verrou conservé, §10.3) — le
  watcher maintient de son côté l'état qui refuse l'activation d'une seconde
  politique.
- Preuve : horodatage `activated_at` persisté dans `egress_policy_log` +
  audit `egress.policy.activated`.

### 9.4 Sonde Worker complémentaire et cohérence de politique (A3/C3)

- **Autorités de sécurité (hiérarchie explicite, C3)** : (1) la **politique
  signée** Ed25519, validée par le watcher (schéma + signature + hash + version)
  avant activation ; (2) le **fencing Redis** (`fencing_current` : token de bail
  + epoch monotone), revérifié avant et pendant chaque job. Ces deux mécanismes
  restent les **autorités** (inchangés). La sonde politique et la clé Redis
  informative sont **complémentaires** : elles confirment que le sas a
  effectivement activé la politique de l'engagement avant le premier trafic
  réseau, et que le contexte de la tâche est cohérent avec cette politique
  active. **Aucune clé Redis informative ne devient une autorité concurrente** :
  sa présence ne suffit jamais à autoriser (le fencing et la politique signée
  font foi), son absence refuse (fail-closed).
- **Contexte de tâche cohérent avec la politique active (C3)** : à l'émission,
  le RunDriver grave dans le snapshot `task_input` de la ligne `agent_task`
  (§5.1b) et propage au job arq : `engagement_id`, `policy_version`,
  `content_hash` (tels alloués/publiés dans `egress_policy_log`) et le fencing
  `{engagement_id, epoch, token}`. Le worker, avant le premier sous-processus
  **réseau** d'un job porteur de fencing, vérifie :
  1. **autorité** — `fencing_current` (mécanisme existant, inchangé) ;
  2. **existence** — la clé informative `egress:policy:active:<engagement_id>`
     existe (posée par la Gateway après accusé d'activation, TTL = expires_at
     politique + marge, supprimée à la révocation/désactivation — accusé) ;
  3. **cohérence du contexte** — les champs de la clé (`policy_version`,
     `content_hash`, `epoch`) correspondent aux champs du contexte de tâche
     (`engagement_id`, `policy_version`, `content_hash`, epoch du fencing).
  Absence → refus fail-closed `policy_activation_unconfirmed` ; incohérence →
  refus fail-closed `policy_context_mismatch` ; dans les deux cas, job tué
  avant tout processus réseau.
- **Pourquoi Redis et pas le volume** : le worker n'a ni DB ni montage volume
  (DEC-008, `docker-compose.yml` worker sans volume) ; Redis est son seul canal.
  Pas d'ACK Redis comme autorité (A3 respecté : l'autorité = politique signée +
  accusé volume + verrou ; la clé n'est qu'un signal de cohérence dérivé de
  l'accusé).
- **Portée** : s'applique aux jobs avec fencing (chemin PhaseRunner) ; les jobs
  legacy sans fencing conservent le comportement existant (et sont de toute
  façon déniés au sas en mode dynamique — §12 ; refusés explicitement en mode
  dynamique pour `subfinder`/`httpx` — D-04, §12.3).
- **Limite** : si Redis est perdu entre pose et vérification, la clé disparaît
  → refus fail-closed (cohérent avec B5.2.5.1 : perte Redis = refus, jamais
  reprise aveugle).

---

## 10. Révocation, drainage et récupération en cas d'échec (livrable 9)

### 10.1 Révocation en trois temps (DEC-010 §C — mécanique existante)

1. **Logique** : publication signée `status=revoked` version N+1
   (`generate_revocation` + publisher existants, `allow_inactive_status`
   géré) ; audit immédiat.
2. **Nouvelles connexions** : watcher → maps vidées → reload → deny
   (`DEACTIVATED_REVOKED`, existant `egress_watcher.py:443-459`).
3. **Connexions existantes** : coupure active — `SsKillCutoff` (`ss -K`,
   existant), restart nginx, SIGHUP dnsmasq (mécanisme `_apply_cutoff`
   existant). Attribution fiable par la séquentialité v1 (DEC-010).

### 10.2 Accusé de désactivation

Le watcher écrit un accusé `outcome=deactivated_revoked` (même canal §9.2).
Le RunDriver attend cet accusé (timeout borné) **avant** de libérer le verrou.
C'est la preuve « révocation effective » requise par A4. **L'absence
d'accusé de désactivation ne permet jamais de considérer la révocation comme
réussie** (C1) : sans accusé, l'incident reste bloquant (§10.3) ; le verrou
n'est pas libéré tant que la sécurité de l'état Egress n'est pas démontrée.

### 10.3 Échec de révocation — comportement cible (A4, correction de l'écart §2.2-6)

- Réessais **bornés** sur la publication de la révocation (proposition : 5
  essais, backoff 0,2→2 s — patron `_retry_redis` de ResilientWorker) ; puis
  attente bornée de l'accusé (proposition : 30 s).
- Échec final : `revocation_state = failed_incident`, run `failed`, audit
  `egress.policy.revocation_failed` + événement bus, **le verrou n'est PAS
  libéré** (le watchdog continue de renouveler tant que le processus Gateway
  vit — rétention volontaire : aucune nouvelle politique ne sera activée tant
  que l'état précédent n'est pas sûr, A4).
- Récupération contrôlée (deux voies) :
  1. **Réessai opérateur** : `POST /engagements/{id}/egress/revoke-retry`
     (rôle lead) — relance publication+accusé ; succès → libération.
  2. **Réconciliateur** (crash Gateway pendant l'incident) : au redémarrage,
     le run `failed` avec `revocation_state=failed_incident` et bail expiré
     déclenche la voie P-10 §6.5 (révocation orpheline sous conditions).
- **Jamais** : assimiler un échec de révocation à un succès (A4) ; libérer le
  verrou sans accusé de désactivation (sauf expiration vérifiée : si la
  politique est `expires_at` dépassée et le watcher l'a désactivée — accusé
  `deactivated_expired` — la libération est légitime) ; traiter l'expiration
  d'un bail Redis — ou l'expiration du TTL d'une politique — comme preuve de
  désactivation en l'absence de l'accusé correspondant (C1). Le réconciliateur
  peut réessayer sous un **nouveau bail** et un **fencing token valide** (D-03,
  §6.5-5).
- **Conséquence assumée** : un incident de révocation bloque séquentiellement
  les lancements (409) tant qu'il n'est pas résolu — c'est le comportement
  sûr voulu (fail-closed), pas un bug.

### 10.4 Crash pendant la révocation

Crash Gateway après publication de la révocation mais avant accusé/libération :
le bail expire ; le watcher, lui, a reçu la révocation signée (le volume
dure) → désactivation + coupure + accusé (le conteneur Egress survit
indépendamment). Au redémarrage, le réconciliateur constate : politique
désactivée **prouvée par l'accusé** (`deactivated_revoked` ou
`deactivated_expired` — l'expiration seule du bail ou du TTL, sans accusé, n'est
pas une preuve de désactivation : C1) ; le bail du run mort est expiré de fait
(fait technique, pas preuve de désactivation). Le run est classé `failed` avec
`revocation_state=confirmed_by_reconciler` si l'accusé volume le prouve ; sinon
`failed_incident` (**bloquant** : aucun nouveau run tant que la désactivation
n'est pas démontrée, §10.3) et le réconciliateur réessaie la révocation sous
nouveau bail + fencing token valide (D-03, §6.5-5). Aucune nouvelle activité
réseau n'a lieu (sas déactivé). Cas limites (accusé perdu + TTL non expiré) →
voie P-10.

---

## 11. Contrat API de lancement et de consultation (livrable 10)

Nouveau routeur `app/api/runs.py`, monté dans `main.py`. Conventions existantes
conservées (erreurs `{"detail": ...}`, 409 conflits d'état, 422 validation,
JWT EdDSA, RBAC hiérarchique — `docs/API.md`).

### 11.1 Lancement

```
POST /engagements/{engagement_id}/runs
Authorization: Bearer <access_token>        -- rôle minimum : analyst (arbitrage D-01 accepté)
Idempotency-Key: <uuid>                     -- optionnel mais recommandé
Corps :
{
  "phase": "recon",                         -- requis — v1 : lancement de phase uniquement (D-06 accepté)
  "module_overrides": null,                 -- optionnel : {module_id: enabled} validé contre engagement_modules
  "egress": {"lease_ms": 30000}             -- optionnel, bornes [5000, 300000]
}
→ 202 Accepted :
{
  "run_id": "<uuid>",                       -- phase_execution.id
  "workflow_execution_id": "<uuid>",
  "engagement_id": "<uuid>", "phase": "recon", "attempt": 1,
  "status": "pending",
  "egress": {"lock_epoch": 42, "acquired_at": "…Z"},
  "idempotent_replay": false
}
Erreurs :
  401/403 auth/rôle ; 404 engagement ;
  409 engagement non actif ;
  409 verrou Egress détenu ({"detail": "…", "holder_engagement_id": "…", "since": "…"}) ;
  409 run actif déjà en cours sur la phase ;
  409 mode Egress statique et phase contenant des modules réseau (garde C6 — §12.2,
      audit run.refused_static_egress) ;
  409 idempotence (même clé, charge différente) ;
  422 validation (phase inconnue, lease hors bornes, champ non exposé en v1) ;
  503 Redis/PG indisponible (fail-closed, aucun run créé).
```

**D-06 accepté** : la première version expose le **lancement d'une phase
uniquement**. Le lancement générique de workflows YAML est **reporté** : le
contrat v1 n'expose aucun champ `workflow_id` (sa survenance dans une charge
est un 422 — champ non exposé) ; il sera défini dans une version ultérieure,
après correction des TODO WorkflowEngine (mode codé en dur,
`resume_from_checkpoint workflow_id="recon"` — §2.1).

**A2 respecté** : le 202 n'est émis qu'après acquisition effective du verrou
et commit PG du run ; le succès asynchrone (activation, exécution) n'est pas
annoncé à la création. Pas de file d'attente d'engagements en v1 (conflit =
409 immédiat).

### 11.2 Consultation

```
GET /engagements/{engagement_id}/runs?status=&limit=&offset=   -- liste paginée (viewer)
GET /engagements/{engagement_id}/runs/{run_id}                 -- détail (viewer) :
{
  "run_id": "…", "phase": "recon", "attempt": 1,
  "status": "running|paused|interrupted|…",
  "started_at": "…", "heartbeat_at": "…", "completed_at": null,
  "modules": [
    {"module_id": "recon.m01_osint", "status": "done", "attempt": 1,
     "task_id": "…", "started_at": "…", "finished_at": "…", "assets_count": 17, "error": null}, …
  ],
  "pending_checkpoint": {"id": "…", "module_id": "…", "status": "pending"} | null,
  "egress": {"lock_epoch": 42, "policy_version": 3, "policy_state": "active|revoked|…",
             "activated_at": "…", "revocation_state": "confirmed|failed_incident|…"},
  "error": null
}
GET /engagements/{engagement_id}/egress/state                  -- observabilité : verrou
  (détenteur, epoch), dernière politique + accusé, incidents (lead)
```

### 11.3 Checkpoints, annulation, reprise

```
POST /engagements/{engagement_id}/runs/{run_id}/checkpoints/{checkpoint_id}
  Corps : {"approved": true|false, "notes": "…"}   -- rôle minimum : lead (arbitrage D-01 accepté)
  → 200 (checkpoint traité + run repris ou failed) ; 409 déjà traité / run non paused

POST /engagements/{engagement_id}/runs/{run_id}/cancel
  → 202 {"status": "cancelling"} puis settles : annule les tâches agent en file
    (cancel_agent_task existant), tue les jobs en cours (clés cancel existantes),
    tente la révocation + libération (libération conditionnée à l'accusé — C1,
    §10.3) ; 409 si déjà terminal

POST /engagements/{engagement_id}/runs/{run_id}/resume
  Corps : {"decisions": [{"module_id": "…", "action": "rerun"|"skip"}]}
    -- rôle lead (opération de récupération — arbitrage D-01 accepté)
  → 202 avec la NOUVELLE exécution successeure :
    {"run_id": "<successeur>", "supersedes": "<run_id interrompu>",
     "attempt": N+1, "status": "pending", …}
  -- le run interrompu est soldé `resumed` (état consigné ; ligne + lignes
  -- agent_task + historique intégralement préservés — aucune réécriture, C2) ;
  -- le successeur porte une nouvelle identité d'exécution (run_id neuf,
  -- attempt+1, lignée `resumed_from`) et repart avec acquisition d'un NOUVEAU
  -- bail (epoch incrémenté) et nouvelle politique ;
  -- 409 si le run n'est pas interrupted ; chaque module "unknown" exige une
  -- décision explicite (pas de default) ; "rerun" = nouvelle ligne agent_task
  -- dans le successeur, "skip" = marqué skipped (audit) ;
  -- dispositions de la classification §6.3 consommées par le successeur :
  -- done+persisté (result_ref vérifiable) → skipped, jamais démarré →
  -- ré-enfilé (tentative module inchangée), failed/killed → ré-exécutés
  -- (sémantique d'une nouvelle tentative) ;
  -- rejeu après création du successeur : repli idempotent (successeur existant
  -- retourné — §7.2).

POST /engagements/{engagement_id}/egress/revoke-retry
    -- rôle lead (opération de récupération — arbitrage D-01 accepté, §10.3)
```

### 11.4 Événements (cockpit P1a.4 ultérieur)

Extension EventBus (patterns existants `task.*`, `phase_checkpoint`) :
`run.accepted`, `run.module_started/completed/failed`, `run.paused`,
`run.resumed`, `run.interrupted`, `run.cancelled`, `run.completed/failed`,
`egress.policy.published/activated/revoked/revocation_failed`,
`egress.lock.acquired/released/refused/lost` (audits déjà émis par le lock —
relayés sur le bus). Redis Pub/Sub éphémère (réserve P1b.10 conservée : pas de
garantie exactly-once ; le cockpit se resynchronise sur l'API §11.2).

---

## 12. Chemins legacy et question EGRESS-FENCING (livrable 11)

### 12.1 Inventaire vérifié

| Endpoint | Fichier | Nature réseau | Protection actuelle |
|---|---|---|---|
| `POST .../tasks/noop` | `api/tasks.py:166` | **Aucun** (echo/id/sleep local) | Engagement actif, rate limit, args typés |
| `POST .../tasks/subfinder` | `api/tasks.py:200` | **Réseau passif** (allowlist B statique) | + Scope Enforcer (403/audit), wrapper validé |
| `POST .../tasks/httpx` | `api/tasks.py:250` | **Réseau actif** (allowlist A statique) | + Scope Enforcer, wrapper validé |
| Worker : `run_noop`/`run_subfinder`/`run_httpx` | `worker.py:248,274,289` | — | timeout, kill switch, **fencing=None** (pas de verrou) |
| Mapping arq | `arq_adapter.py:131` | — | noop/subfinder/httpx → run_* dédiés |

Tâches réseau : `subfinder`, `httpx`. Sans réseau : `noop`.

### 12.2 Risque de contournement DEC-010 (analysé, pas supposé)

- **Mode dynamique (`EGRESS_DYNAMIC=1`)** : le sas est deny-par-défaut,
  activation uniquement par watcher sur politique signée + verrou détenu
  (`docker-compose.yml:250-253`). Les jobs legacy (sans verrou, sans politique)
  sont **déniés au niveau réseau** — pas de contournement possible, mais les
  jobs échouent en trafic refusé (bruit, pas de sécurité compromise).
- **Mode statique (`EGRESS_DYNAMIC=0`)** : allowlists statiques chargées au
  démarrage (`EGRESS_POLICY_FILE`) — **non scopées par engagement** au niveau
  sas (le scope n'est appliqué qu'à l'API). Les jobs legacy tournent sans
  séquentialité DEC-010 : ils peuvent s'exécuter **en parallèle** d'un run
  PhaseRunner (pas de verrou) et vers n'importe quel hôte des allowlists
  statiques, quel que soit l'engagement. C'est le comportement hérité E3a,
  pas une régression introduite — mais c'est une **incohérence avec le contrat
  v1** dès que le mode dynamique devient la norme.
- **Règle (correction C6, conforme DEC-010)** : le mode statique **n'est pas
  un contournement** de DEC-010 et ne doit jamais être présenté comme une
  configuration conforme pour le parcours PhaseRunner. Le parcours PhaseRunner
  exécutant des modules **réseau** exige le mécanisme Egress **dynamique**
  (`EGRESS_DYNAMIC=1`) : la Run API **refuse** (409 + audit
  `run.refused_static_egress`, §11.1) tout lancement de phase contenant des
  modules réseau lorsque le stack est en mode statique — le mode statique
  n'offre ni scope par engagement ni séquentialité inter-engagements, l'autoriser
  reviendrait à contourner DEC-010. Les phases sans modules réseau (ex. `noop`
  uniquement) ne sont pas concernées. Le mode statique reste cantonné aux
  chemins legacy gelés et aux harnais de test (B5.2.1.9/B5.2.5.x), jamais au
  parcours de production. Combiné à D-04 (legacy réseau refusé en mode
  dynamique), les deux modes sont chacun fermés au chemin qui leur est
  incompatible : le trafic réseau de production n'existe que via PhaseRunner +
  mode dynamique. La connaissance du mode effectif côté Gateway est une entrée
  de configuration (miroir de la variable compose, source de vérité unique) ;
  en cas d'incertitude sur le mode, le lancement réseau est refusé (fail-closed).
- **Fenêtre de reprise** : réserve R3 de B5.2.5.1 — jobs API legacy sans
  fencing ne sont pas repris automatiquement après perte Redis (classés
  explicitement, remise en file manuelle). Comportement fail-closed opérationnel.

### 12.3 Stratégie de transition (A5)

1. **Gel** : aucun nouveau consommateur des chemins legacy (règle
   contractuelle — à inscrire dans la documentation d'implémentation et
   vérifiée en revue ; les harnais/tests existants sont consommateurs
   légitimes gelés).
2. **Garde mode dynamique** (arbitrage **D-04 accepté**) : en
   `EGRESS_DYNAMIC=1`, les enqueues legacy réseau (`subfinder`, `httpx`) sont
   refusés **explicitement** (409 « chemin legacy indisponible en mode
   dynamique Egress — utiliser le parcours PhaseRunner » + audit
   `task.enqueue.refused_legacy`). `noop` (sans réseau) reste indépendant du
   réseau et n'est pas affecté. Effet : supprime le bruit de trafic refusé et
   rend la migration visible.
3. **Migration par module** :
   - `subfinder` legacy → remplacé par le module **M2** (`recon.m02_subdomains`,
     implémenté, démontré via harnais B5.2.1.9) dans le parcours PhaseRunner.
     Déprécation possible dès validation runtime du parcours complet (P1a.5.5).
   - `httpx` legacy → le remplaçant naturel est **M4** (`recon.m04_fingerprint`,
     `not_started` au PLAN_DIRECTEUR). **Conservé** tant que M4 n'existe pas ;
   - `noop` → conservé (plomberie E1, sans réseau, sans risque DEC-010).
4. **Retrait** : après P1a.5.5 et validation M4, dépréciation puis retrait des
   endpoints legacy réseau (migration de mission séparée — pas dans P1a.5).

### 12.4 EGRESS-FENCING — traité séparément ; arbitrage D-05 accepté, décision formelle distincte requise pour l'option A (A5)

État vérifié : question ouverte du registre (`DECISIONS.md` §« Decisions
ouvertes », proposition issue de B5.2.5.1) ; « aucune décision formelle créée
par la clôture B5.2.5.1 ». Options analysées :

- **Option A — étendre le fencing à tous les jobs réseau** : harmonise le
  contrat (tout job réseau porte un epoch vérifiable), supprime la réserve R3.
  Coût : touche les **contrats d'enqueue des endpoints E1/E3** (signature
  `enqueue_job(...)` sans fencing) — modification de contrat gelé E3, donc
  décision formelle du propriétaire requise.
- **Option B — statut quo** : garde de reprise B5.2.5.1 (refus explicite des
  jobs traversant une fenêtre de perte sans fencing vérifiable + revérification
  `fencing_current` pour les jobs porteurs d'un fencing). Opérationnel
  aujourd'hui.
- **Option C — rendre la question moot par la migration** : les chemins legacy
  réseau disparaissant (§12.3), tous les jobs réseau futurs porteront le
  fencing du parcours PhaseRunner ; la question ne porte plus que sur le
  legacy gelé.

**Arbitrage accepté (P1a.5.0.1, D-05)** : **option B à court terme** (garde de
reprise B5.2.5.1 opérationnelle : refus explicite des jobs traversant une
fenêtre de perte sans fencing vérifiable + revérification `fencing_current`
pour les jobs porteurs d'un fencing), **option C à moyen terme** (migration
§12.3 rendant la question moot sur le legacy gelé : tous les jobs réseau
futurs porteront le fencing du parcours PhaseRunner), **option A uniquement
par une décision formelle distincte** du propriétaire (extension aux contrats
d'enqueue des endpoints E1/E3). Note de traçabilité : cet arbitrage est intégré
en tant que D-05 ; la création d'une entrée DEC formelle et la mise à jour de
l'entrée du registre `EGRESS-FENCING` (`DECISIONS.md`) restent du
propriétaire — ce document n'en crée aucune et ne la modifie pas.

---

## 13. Intégration AgentRegistry, ModuleRegistry, AgentTaskGate, ArqAdapter (livrable 12)

### 13.1 Chaîne vérifiée aujourd'hui (P1b.13 `validated`)

`PhaseRunner._execute_module_as_agent_task` (phase_runner.py:729) :
résolution agent (`AgentRegistryService.get_latest_active(phase_name)`,
fallback `agent_id = phase_name` ligne 337) → ordre modules (Kahn) →
construction AgentTask (uuid4, context_ref déterministe) → `AgentTaskGate.
prepare_worker_args` (autorisation + permissions injectées + audit) →
`AgentContext.for_task` + scope résolu depuis PG (worker sans DB, DEC-008) →
`store_agent_context` (Redis) → EventBus `task.started` →
`ArqAdapter.enqueue_agent_task` (job_id = task.id) → poll `get_agent_result` →
EventBus résultat → persistance assets dédupliqués.

### 13.2 Modifications ciblées (conception)

| Composant | Modification | Justification |
|---|---|---|
| PhaseRunner | Écrire la ligne `agent_task` **avant** enqueue (statut `pending` → `queued` à l'enqueue réussi) ; renseigner `idempotency_key` (déjà modélisé dans le contrat, jamais utilisé) ; persister `result_ref` (coffre) au lieu de ne garder que les assets ; heartbeat par module | Reprise §6, idempotence §7, A7 |
| PhaseRunner | `depends_on` d'AgentTask : toujours `[]` aujourd'hui (TODO ligne 795) — l'ordre vient du tri topologique module_registry, pas des dépendances de tâches. Conception : conserver l'ordre topologique comme autorité v1 ; `depends_on` d'AgentTask réservé à un futur parallélisme (hors P1a.5) | Périmètre |
| AgentRegistryService | Inchangé. Note : l'API CRUD HTTP n'existe pas (P1b.8 partiel) — le parcours n'en dépend pas (service + seed natifs suffisent) ; l'API CRUD reste une tâche P1b.8 distincte | Périmètre |
| ModuleRegistryService | Inchangé. Les surcharges `engagement_modules` sont déjà appliquées (phase_runner.py:305) | — |
| AgentTaskGate | Inchangé dans son rôle. Le kill switch global (`system:kill_switch`) est déjà revérifié worker + gate ; la Run API relit le kill switch avant acceptation (refus 409 si actif — proposition) | Cohérence DEC-008 |
| ArqAdapter | Inchangé dans son contrat. Ajout : `keep_result` **explicite à 24 h** à l'enqueue (arbitrage **D-09 accepté**), avec **limites de taille et de rétention explicites** : résultats bornés (stdout 64 KiB + AgentResult), rétention Redis plafonnée à 24 h (pas d'accumulation non bornée, pas de dépendance au défaut implicite d'arq). La fenêtre de ré-attachement §6.3 est bornée par cette rétention — au-delà, classification `unknown` (§6.3) ; impact mémoire Redis à vérifier en P1a.5.2 | Reprise |
| Worker | Sonde politique complémentaire avec cohérence de contexte (§9.4 : `engagement_id`, `policy_version`, `content_hash`, epoch/fencing — C3) ; alignement `job_timeout` (voir risque R-06) | A3/C3 |

### 13.3 Séparation DEC-005 préservée

Le RunDriver/PhaseRunner reste **sans logique d'agent** (pas de prompt, pas de
LLM dans la boucle d'orchestration — le LLM intervient au point prévu §14,
côté Router Gateway, jamais dans le worker). Le Coordinateur méta (hors
périmètre) consommera l'API §11 ; rien dans cette conception ne place de
décision méta dans le PhaseRunner.

---

## 14. Positionnement du LLM Router (livrable 13)

### 14.1 Principes (A6, DEC-006, DEC-008)

- Le **LLM Router reste côté Gateway** (`app/llm/router.py`, P1b.11 `validated`) ;
  le Worker exécute les tâches et **ne reçoit aucun secret LLM** (clés dans
  `llm_configs.api_key_enc` / config Gateway — DEC-008 ; le worker n'a ni DB ni
  secrets, vérifié compose).
- `llm_step` (raisonnement LLM sur données normalisées) et `checkpoint: true`
  (garde humaine) sont **dissociés** (correction de l'écart §2.2-5) :
  - `checkpoint: true` (workflow YAML, `WORKFLOW_SCHEMA.md`) → garde humaine
    après le module ; porté par PhaseRunner via Checkpoint(human).
  - `llm_step: true` (module_registry `config_json`) → étape de raisonnement
    Gateway **après** production des données normalisées par le module worker.
  - Le couplage actuel (checkpoint humain avant tout module llm_step,
    `phase_runner.py:613`) est remplacé ; les tests concernés
    (`test_phase_runner.py`) seront mis à jour dans la mission (changement de
    comportement — signalé, pas caché).
- Le parcours **M02 reste déterministe** (`llm_step: false` dans le seed,
  `tables.py:524`) — aucun appel LLM artificiel (A6 respecté).

### 14.2 Point d'intégration (conception, non implémenté ici)

```
Module worker (données normalisées : AgentResult.assets/output)
        │  (Redis → Gateway, contrat existant)
        ▼
PhaseRunner/RunDriver : si module.llm_step et données reçues
        ▼
LLMRouter.complete_for_task(agent_id, prompt=AgentSpec.prompt_system,
    llm_config=AgentSpec.llm_config, input=données normalisées bornées)
        │  budgets (BudgetTracker par agent+engagement), circuit breaker,
        │  fallbacks soumis permissions (DEC-006)
        ▼
Sortie structurée : Hypothesis[] (+ findings candidates éventuels)
        ▼
Persistance : hypotheses (table reportée — D-08 : créée avec le premier
producteur réel, contrat validé à ce moment) / findings (schéma engagement)
+ llm_usage
        ▼
Checkpoint humain si configuré (synthèse RECON → hypothèses priorisées, AGENTS.md)
```

Garanties : le LLM ne voit jamais de dump brut (données normalisées bornées —
AGENTS.md « le LLM raisonne, le code exécute ») ; toute sortie LLM est
`candidate` tant que non vérifiée (discipline anti-hallucination) ; traçabilité
provider/gateway/model/tokens/coût (DEC-006) via `llm_usage` (table existe).

### 14.3 Prérequis du premier branchement LLM réel (identifiés, NON implémentés dans cette mission)

1. Persistance `llm_configs` effective (table existe ; le Router MVP lit sa
   config — vérifier le chemin de résolution au branchement).
2. Persistance `llm_usage` (table existe ; réserve DEC-006 « à persister
   ultérieurement » — à câbler).
3. Résolution `AgentSpec.llm_config` → Router (mode general/specialized/auto —
   le mode `auto` complet est P3.0, non requis pour un premier branchement).
4. Budgets isolés par agent+engagement (BudgetTracker existe, P1b.11).
5. Template de prompt depuis `AgentSpec.prompt_system` (versionné/signé, DEC-007).
6. Table `hypotheses` (reportée — D-08 : créée quand le premier producteur réel
   est identifié, contrat validé à ce moment — §5.2) + chemin de persistance.
7. Politique d'erreur : échec Router → module `partial` ou run `failed`
   (proposition : `partial` + audit, configurable) ; jamais de retry LLM
   aveugle au-delà de la chaîne de fallbacks existante.
8. Tests avec provider simulé (pas d'appel réseau en test unitaire).

Ces prérequis constitueront la mission de premier branchement LLM réel
(ultérieure — hors P1a.5 ; cette mission ne fait que les identifier et poser
le hook de conception).

---

## 15. Stratégie de tests (livrable 14)

Quatre niveaux distingués (DEC-012 D6 — aucun ne vaut pour les autres) :

### 15.0 Faits à distinguer (C4/P1a.5.0.3 — normatif)

Tout test portant sur la perte d'autorité et la reprise doit distinguer au
minimum les **six faits** suivants — et ne jamais les confondre :

1. **la perte physique de la connexion PostgreSQL de contrôle** (fait côté
   PostgreSQL — le verrou de session est relâché) ;
2. **le moment où cette perte est détectée par le Gateway** (ancien processus
   — détection bornée par l'exigence de sonde/échec d'écriture, §7.4-2) ;
3. **le moment où l'ancien processus est effectivement arrêté ou
   neutralisé** (distinct des faits 1 et 2 — aucun mécanisme existant ne le
   prouve ni ne le garantit, Q-01, §17.5) ;
4. **les effets externes déjà engagés avant cette neutralisation** (pistés en
   PG — `agent_task`, `egress_policy_log` — et classés §6.3) ;
5. **les tentatives d'effets tardifs après la perte d'autorité** (l'ancien
   processus peut en engager entre les faits 1 et 3 — fenêtre non fenceée ; il
   ne doit pas être déclaré qu'aucun effet tardif n'est possible tant que le
   mécanisme correspondant n'existe pas) ;
6. **le comportement d'une nouvelle instance qui tente une reprise** (reprise
   rapide refusée tant que la neutralisation de l'ancien pilote n'est pas
   démontrée — règle cardinale §6.4.1 ; reprise explicite sinon).

Règles dérivées : **la perte instantanée de connexion ne doit pas être
assimilée à l'arrêt instantané du processus** ; les tests doivent **mesurer et
tracer la fenêtre résiduelle** entre perte d'autorité (fait 1), détection
(fait 2) et neutralisation effective (fait 3) — cette fenêtre est rapportée,
pas niée (Q-01, §17.5) ; la reprise rapide doit être **refusée** dans les
scénarios où la neutralisation de l'ancien pilote n'est pas démontrée.

### 15.1 Unitaires (pytest, doubles)

- Machine à états PhaseExecution : toutes les transitions §4.2, transitions
  interdites refusées, états soldés non ré-ouverts, lignée resumed/successeur
  (`resumed_from`, historique préservé — C2).
- Classification du réconciliateur : table §6.3 complète avec horloge et
  Redis/PG simulés (chaque situation → classification attendue) ; idempotence
  du réconciliateur (double passage).
- Dérivation et unicité des clés d'idempotence (lancement, module/attempt).
- Contrat API runs : schémas Pydantic, codes (202/409/422/503), rejeu
  idempotent, 409 verrou (EgressLock simulé).
- Lecture/écriture accusés watcher (parsing receipt, anti-rejeu horizon).
- Sonde worker : clés absentes/incohérentes/courantes et incohérences de
  contexte (`engagement_id`, `policy_version`, `content_hash`, epoch — C3) →
  refus/poursuite ; la clé informative n'autorise jamais seule (fencing fait foi).
- Bail de contrôle Gateway (D-10/C4) : seconde instance refusée au démarrage
  (`pg_try_advisory_lock` en échec → sortie non nulle, audit) ; perte de la
  connexion tenante → cessation fail-closed du pilotage (acceptation,
  progression, publication/révocation, watchdogs Egress arrêtés — §7.4-2) ;
  aucune opération sensible sans **vérification effective** de la détention du
  verrou ; une écriture réussie via une autre connexion du pool **n'est pas**
  traitée comme une preuve de détention (C2/P1a.5.0.3) ; la perte de la
  connexion de contrôle ne fait pas échouer automatiquement les écritures du
  pool (testée explicitement — C2).
- Reprise rapide (C1/C2, §6.4.1) : chaque condition cumulative testée
  individuellement — condition manquante ou non démontrable → refus
  fail-closed (jamais de repli implicite vers une relance) ; **chaque preuve
  insuffisante testée individuellement comme telle** : heartbeat obsolète seul,
  token/bail Egress valides seuls, perte de la connexion de contrôle seule,
  acquisition du verrou par une nouvelle instance seule, durée inférieure au
  bail seule → chacun **insuffisant** à autoriser la reprise rapide (§6.4.2) ;
  condition de neutralisation non démontrable (cas actuel — aucun mécanisme
  existant, Q-01) → **refus par défaut** (règle cardinale §6.4.1) ; epoch
  changé ou bail expiré → reprise rapide interdite (§6.4.4) ; état `unknown`
  → refus + décision opérateur.
- Sémantique checkpoint dissociée (llm_step sans checkpoint automatique ;
  checkpoint:true du workflow respecté).

### 15.2 Intégration (PostgreSQL + Redis réels — infrastructure test existante)

- Migration v007 sur BD réelle (v008 `hypotheses` reportée — D-08) : conversion
  de l'unicité (données existantes), index partiels, contraintes ; rollback propre.
- Reprise successeure (C2) : run `interrupted` → resume → successeur (nouvelle
  identité, ancien run soldé `resumed`, historique préservé, dispositions §6.3
  appliquées — done+persisté skipped, jamais démarré ré-enfilé, unknown =
  décision explicite) ; rejeu de resume idempotent.
- Reprise rapide avec le même `run_id` (C1/C2, §6.4.1) : **refus par défaut**
  tant que la preuve suffisante de neutralisation de l'ancien pilote n'est pas
  démontrable (condition 2 — aucun mécanisme existant, Q-01 non arbitré —
  règle cardinale §6.4.1) ; chaque preuve insuffisante (heartbeat obsolète
  seul, bail/token valides seuls, perte de connexion de contrôle seule,
  acquisition du verrou seule, durée < bail seule) testée individuellement →
  refus (§6.4.2) ; une seule condition manquante ou non démontrable → refus
  fail-closed (§6.4.3) ; la voie de poursuite vérifiée est la reprise
  explicite (successeur, historique préservé — §11.3). Le scénario
  d'**acceptation** de la reprise rapide (même identité, réattache idempotente,
  aucune double exécution) ne sera activable que si un mécanisme de preuve de
  neutralisation est arbitré (Q-01), implémenté et démontré — scénario ultérieur,
  non planifié par les missions P1a.5.2/P1a.5.4 en l'état.
- Seconde instance Gateway refusée (bail de contrôle PG — D-10/C4) ; lancement
  d'une phase à modules réseau en mode Egress statique refusé (409 — C6).
- Perte de la connexion PostgreSQL dédiée alors que le processus Gateway reste
  vivant et que Redis/Egress restent accessibles (§7.4, §15.0) : les six faits
  sont distingués et horodatés — perte physique (fait 1), détection par
  l'ancien processus (fait 2), neutralisation effective (fait 3), effets déjà
  engagés (fait 4), effets tardifs tentés (fait 5), comportement d'une nouvelle
  instance en reprise (fait 6) ; cessation fail-closed du pilotage **à
  compter de la détection** (acceptation, progression, publication/révocation,
  watchdogs Egress) ; aucune poursuite silencieuse en mode dégradé ; aucun
  nouvel enqueue ni publication après la détection (opération sensible =
  vérification effective d'autorité — C2) ; **les effets engagés entre la perte
  et la détection/neutralisation sont pistés en PG et classés §6.3, pas
  déclarés impossibles** ; la fenêtre résiduelle (perte → détection →
  neutralisation) est **mesurée et tracée** (§15.0).
- Partition réseau affectant uniquement PostgreSQL (Redis et sas joignables) :
  même comportement que la perte de connexion ; les jobs en cours restent sous
  fencing Egress existant ; l'ancien processus peut survivre (fait 1 ≠ fait 3 —
  §15.0) et son bail Egress peut rester renouvelé : la reprise rapide demeure
  interdite (condition 2 non démontrable — §6.4.1).
- Démarrage simultané de deux instances Gateway (course sur
  `pg_try_advisory_lock`) : exactement une instance pilote, l'autre sort en
  non nul explicite (audit `gateway.instance.refused`).
- Redémarrage avec bail Egress encore valide : reprise rapide **refusée**
  (condition 2 — neutralisation de l'ancien pilote — non démontrable ; bail
  valide insuffisant, §6.4.2/§6.4.4) ; redémarrage après expiration du bail
  Egress : reprise rapide refusée (token périmé, §6.4.4) ; dans les deux cas →
  run `interrupted` → reprise explicite (successeur). La durée du
  redémarrage (< bail ou > bail) n'autorise aucune reprise rapide (§6.4.2).
- Réattachement idempotent d'un job Arq existant : deux réattachements
  successifs du même job (même `job_id`) → un seul résultat persisté, aucun
  double enqueue (job_id déterministe, §7.1-4).
- Parcours complet avec InMemoryAdapter/ArqAdapter + Redis réel : lancement →
  verrou → publication (publisher sur tmpdir) → « watcher » simulé écrivant
  l'accusé → modules → checkpoint → révocation → accusé → libération ;
  asserts sur PG (historique, agent_task, egress_policy_log) et audit.
- Conflit de verrous deux engagements (409 + disclosed) ; panne Redis
  (503 fail-closed, aucun run créé) ; compensation commit échoué (libération).
- Crash simulé (tuer le driver) → réconciliateur : chaque classe §6.3 avec
  vrais jobs arq (worker réel ou simulé) ; cas `unknown` → resume opérateur.
- Révocation en échec (publisher simulé en erreur) → verrou conservé,
  `failed_incident`, revoke-retry, libération après succès.

### 15.3 Runtime Docker (stack complète — extension du harnais B5.2.1.9/B5.2.5.1)

- Nouveau harnais `runtime_phase_runner.py` (adapté de `runtime_egress_b5219.py`) :
  parcours complet **via l'API** (pas d'appel interne) : POST runs → verrou →
  politique signée → watcher réel → M1/M2 réels (subfinder passif, cible de
  test) → checkpoint humain → révocation → coupure → libération ; vérifications
  chiffrées (style 56/56 B5.2.1.9).
- Scénarios de crash : kill Gateway en cours de run → redémarrage →
  réconciliateur classe (jobs tués par fencing, `interrupted`, resume
  opérateur) ; kill pendant révocation ; perte Redis en cours de job
  (fail-closed, garde B5.2.5.1).
- **Arrêt brutal du processus Gateway** (SIGKILL, sans arrêt gracieux) en cours
  de run → redémarrage : le verrou de contrôle est relâché (session morte —
  fait 1, pas preuve de neutralisation — fait 3, §15.0), le bail Egress expire
  en ≤ bail, les jobs orphelins sont tués par le fencing ; **la reprise rapide
  est refusée quelle que soit la durée du redémarrage** (condition 2 —
  neutralisation de l'ancien pilote — non démontrable ; durée < bail
  insuffisante, §6.4.2, règle cardinale §6.4.1) ; la voie de poursuite est la
  reprise explicite (successeur). Les six faits (§15.0) sont distingués et
  horodatés ; la fenêtre résiduelle est mesurée et tracée.
- **Perte de la connexion PostgreSQL processus Gateway vivant** (partition
  affectant uniquement PG — Redis/Egress/sas accessibles) : arrêt fail-closed
  du pilotage **à compter de la détection** (§7.4-2), aucune poursuite
  silencieuse ; les drivers actifs sont interrompus, leurs watchdogs Egress
  arrêtent → expiration du bail → fencing ; les six faits (§15.0) sont
  distingués et horodatés, la fenêtre résiduelle mesurée et tracée ; la
  reprise rapide demeure interdite (condition 2 non démontrable — §6.4.1).
- **Neutralisation d'un ancien worker Arq par le fencing** : après expiration
  du bail ou changement d'epoch, tout job réseau porteur de l'ancien fencing
  est refusé/tué (revérification avant et pendant l'exécution, poll 0,2 s) ;
  l'ancien worker ne produit aucun effet **réseau non autorisé**. **Portée à
  ne pas étendre (C3)** : ce résultat borne les effets d'exécution des **jobs**
  (autorité d'exécution Egress) ; il ne prouve **rien** sur l'arrêt du
  **processus Gateway** (autorité de pilotage) — la protection du verrou Egress
  n'est pas une garantie complète de neutralisation du Gateway (§6.4.3, Q-01).
- **Effets tardifs d'un ancien pilote — fenêtre mesurée, absence niée** : après
  perte du verrou de contrôle, les effets **déjà engagés avant la
  neutralisation** sont pistés en PG (`agent_task`, `egress_policy_log`) et
  classés §6.3 (fait 4, §15.0) ; entre la perte de la connexion et sa
  détection/neutralisation, l'ancien processus **peut** engager des effets
  (fenêtre non fenceée — fait 5) : il **ne doit pas être déclaré** qu'aucun
  effet tardif n'est possible tant que le mécanisme correspondant (Q-01)
  n'existe pas ; les écritures via le pool applicatif **n'échouent pas**
  automatiquement après la perte de la connexion de contrôle (C2) —
  la protection des opérations sensibles exige leur vérification effective
  d'autorité (§7.4) ; la fenêtre résiduelle (perte d'autorité → détection →
  neutralisation effective, §15.0) est **mesurée et tracée** (horodatages,
  audit), pas niée (limite §7.4-3, Q-01) ; la reprise rapide est **refusée**
  dans ce scénario tant que la neutralisation n'est pas démontrée (règle
  cardinale §6.4.1).
- **Réattache idempotente d'un job existant** en stack réelle : un module en
  cours de réattache (même `job_id`) n'est jamais ré-enfilé ; son résultat est
  persisté une seule fois.
- Scénario politique orpheline (P-10) : crash après activation → réconciliateur
  révoque → séquentialité débloquée pour l'engagement suivant.
- Legacy en mode dynamique : enqueue subfinder/httpx refusé explicitement (garde
  §12.3-2, D-04 accepté) ; noop inchangé (indépendant du réseau).

### 15.4 Simplement rapporté

- Tout résultat non rejoué indépendamment (pas de bundle v3) reste « rapporté »
  (règle DEC-011/DEC-012) ; les statuts ne passent jamais à `validated` sur la
  seule base de cette conception.

---

## 16. Découpage des missions P1a.5.1 → P1a.5.5 (livrable 15)

Prérequis transverses : DEC-010/DEC-012 inchangés ; aucune refonte générale
(DEC-012 D1) ; chaque mission livre ses preuves au niveau D6 (§15).

### P1a.5.1 — Persistance, machine à états, idempotence (socle données)

- **Périmètre** : migration v007 (phase_execution : unicité partielle,
  heartbeat, epochs/token/politique, revocation_state, idempotency_key,
  attempt, workflow_execution_id, resumed_from, état `resumed` ; agent_task ;
  egress_policy_log) — v008 `hypotheses` **reportée** (D-08 accepté : aucun
  schéma spéculatif, C5) ; modèles ORM ; bibliothèque machine à états
  (transitions §4.2) avec garde-fous ; clés d'idempotence dérivées.
- **Composants** : tables.py, nouveaux modèles, alembic v007.
- **Modifications** : additif + conversion contrainte (sans changement de
  comportement runtime — PhaseRunner continue de fonctionner, les nouvelles
  colonnes sont renseignées par les missions suivantes).
- **Garanties** : historique PhaseExecution possible ; unicité run actif par
  phase ; plan de reprise possible ; lignée reprise/successeur possible
  (`resumed_from`, état `resumed` — C2).
- **Limites** : aucune reprise automatique encore (missions suivantes).
- **Preuves** : tests migration sur BD réelle (conversion données existantes,
  rollback) ; tests machine à états ; tests unicité/idempotence.
- **Dépend** : aucune. **Bloque** : P1a.5.2+.

### P1a.5.2 — Run API, verrou synchrone, driver asynchrone, câblage production

- **Périmètre** : routeur `app/api/runs.py` (§11.1–11.2, lancement de phase
  uniquement — D-06 accepté) ; RunDriver (boucle background, heartbeat, tick
  annulation, pulvérisation résultats, persistance agent_task avant/après
  enqueue) ; acquisition **synchrone** du verrou dans l'endpoint (409/503) ;
  compensation commit échoué ; **bail de contrôle Gateway au lifespan**
  (`pg_try_advisory_lock` — D-10/C4 : seconde instance refusée au démarrage,
  §7.3) ; **surveillance de la connexion dédiée pendant toute la durée de vie
  des composants de pilotage** — perte = arrêt fail-closed immédiat (acceptation
  de nouveaux runs, progression, publication/révocation, watchdogs Egress des
  runs pilotés), aucune poursuite silencieuse en mode dégradé (§7.4-2,
  correction C4) ; **vérification effective de l'autorité** pour chaque
  opération sensible (une écriture via une autre connexion du pool n'est pas
  une preuve de détention — C2/P1a.5.0.3) ; **conditions cumulatives de
  reprise rapide** évaluées au démarrage sous le bail de contrôle (§6.4.1 —
  C1/C2 : toute condition non démontrable → refus fail-closed ; la condition
  2 — preuve suffisante de neutralisation de l'ancien pilote — n'étant
  démontrable par aucun mécanisme existant, **la reprise rapide est refusée par
  défaut** jusqu'à l'arbitrage Q-01 et la mise en œuvre d'un mécanisme
  approprié) ; **garde mode Egress au lancement** (C6 :
  phase à modules réseau refusée en mode statique — §12.2) ; câblage `main.py`
  (instanciation PhaseRunner/registries/gate/adapter au lifespan — **câblage
  production DEC-012 D1**). Le chemin workflow YAML n'est **pas** exposé en v1
  (D-06 accepté) ; les TODO WorkflowEngine (mode codé en dur,
  `resume_from_checkpoint`) restent hors du périmètre v1.
- **Modifications** : phase_runner (persistance agent_task, idempotency_key,
  heartbeat) ; arq_adapter (keep_result explicite) ; main.py.
- **Garanties** : point d'entrée HTTP unique de lancement ; A2 tenu (409 sur
  conflit, 202 après acceptation + verrou) ; pas de double run (unicité PG).
- **Limites** : crash en cours de run non encore géré (P1a.5.4) ; politique
  pas encore publiée par le driver (P1a.5.3) — le driver peut tourner en
  mode « sans cycle de vie politique » (comportement historique
  `egress_policy_activate=None`) pour livrer l'API d'abord.
- **Preuves** : tests API (202/409/422/503, rejeu) ; intégration Redis/PG réel ;
  parcours M1/M2 via API avec InMemoryAdapter ; **scénarios de contrôle
  Gateway et de reprise rapide (§15.0–§15.2 — C1/C2/C4)** : perte de la
  connexion PG processus vivant (Redis/Egress accessibles — six faits §15.0
  distingués, fenêtre résiduelle mesurée et tracée), partition réseau affectant
  uniquement PG, démarrage simultané de deux instances (course), redémarrage
  avec bail Egress encore valide (**reprise rapide refusée** — condition 2
  non démontrable, §6.4.1/§6.4.4), redémarrage après expiration du bail
  (reprise rapide refusée), vérification effective d'autorité des opérations
  sensibles (écriture pool ≠ preuve de détention — C2), réattachement
  idempotent d'un job Arq existant.
- **Dépend** : P1a.5.1. **Bloque** : P1a.5.3 (partiellement), P1a.5.4.

### P1a.5.3 — Cycle Egress complet en production (publication → accusé → sonde → révocation bloquante)

- **Périmètre** : câblage generator/publisher en production (allocation
  `policy_version` via egress_policy_log) ; **TTL de politique dérivé du run**
  (arbitrage D-02 accepté : durée maximale autorisée du run + marge technique,
  dans les limites DEC-010 — valeur du budget : paramètre d'implémentation à
  fixer dans cette mission) ; **accusé watcher** (§9.2 : volume receipts +
  écriture watcher + anti-rejeu) ; probe Gateway lisant l'accusé (timeout borné,
  fail-closed) ; relay Redis informateur + **sonde worker avec cohérence de
  contexte** (§9.4, C3) ; révocation avec réessais bornés + **verrou conservé en
  cas d'échec** (corrections A4 §2.2-6 et C1) + `revoke-retry` ; suppression de
  la libération inconditionnelle (`phase_runner.py:197-212`).
- **Modifications** : egress_watcher.py (source unique — répercussion image
  egress, pas de copie divergente, risque B5.2.1.8 résorbé) ; phase_runner ;
  worker.py ; docker-compose (volume receipts) ; config.
- **Garanties** : A3 (accusé horodaté lié version+contenu, sonde worker, pas
  d'ACK Redis autoritaire, fail-closed) ; A4 (verrou tenu jusqu'à révocation
  effective ; échec ≠ succès).
- **Limites** : politique orpheline non traitée (P1a.5.4/P-10, D-03 accepté) ;
  TTL borné selon le run selon D-02 accepté (risque R-04).
- **Preuves** : unitaires (accusés, probes, garde libération) ; intégration
  (publisher+watcher tmpdir, faux runtime) ; runtime Docker (cycle complet
  signé + accusés + coupure).
- **Dépend** : P1a.5.1, P1a.5.2. **Bloque** : P1a.5.4.

### P1a.5.4 — Reprise, réconciliation, annulation, politiques orphelines

- **Périmètre** : réconciliateur (§6 : démarrage + périodique sous le bail de
  contrôle D-10, classification §6.3, évaluation de la reprise rapide par token
  persisté sous les **conditions cumulatives §6.4.1** — C1/C2 : toute
  condition non démontrable → refus fail-closed, §6.4.3 ; la condition 2
  (preuve suffisante de neutralisation de l'ancien pilote) n'étant
  démontrable par aucun mécanisme existant, **l'évaluation aboutit systématiquement
  à un refus de la reprise rapide** — capacité conditionnelle en attente de
  l'arbitrage Q-01, §17.5 —, révocation orpheline P-10 — arbitrage **D-03
  accepté** : conditions strictes, révocation non confirmée = incident
  bloquant, réessai sous nouveau bail + fencing valide — C1) ; endpoints
  `cancel`/`resume` (successeur `resumed`, C2)/`revoke-retry` (§11.3) ;
  événements bus `run.*` ; settles crash (kill Gateway → interrupted → resume
  opérateur créant le successeur) ; classification des runs existants après
  perte du verrou de contrôle (§7.4-4).
- **Modifications** : nouveau reconciler.py ; phase_runner (cancel/resume) ;
  main.py (lancement réconciliateur sous le bail de contrôle).
- **Garanties** : A1 (jamais de relance aveugle ; `unknown` = décision
  opérateur) ; reprise après crash définie et testée ; séquentialité débloquée
  après crash (P-10).
- **Limites** : pas de reprise « à l'identique » en v1 (condition 2 non
  démontrable — §6.4.1), au-delà du bail comme en deçà (§6.4) ;
  instance unique protégée par le bail de contrôle (R-08, D-10/C4).
- **Preuves** : unitaires (classification complète) ; intégration (crash
  simulé + vrai Redis/PG) ; runtime Docker (scénarios crash §15.3) ;
  **scénarios C1/C2/C4 (§15.0/§15.3)** : arrêt brutal du processus Gateway
  (SIGKILL — six faits §15.0 distingués et horodatés), neutralisation d'un
  ancien worker Arq par le fencing (portée jobs réseau, pas processus Gateway —
  C3), **effets tardifs d'un ancien pilote : fenêtre résiduelle mesurée et
  tracée, absence niée** (limite §7.4-3, Q-01 — il ne doit pas être déclaré
  qu'aucun effet tardif n'est possible sans mécanisme), réattache idempotente
  d'un job existant, **reprise rapide refusée par défaut** (condition 2 non
  démontrable) et refusée quand une condition §6.4.1 n'est pas démontrable.
- **Dépend** : P1a.5.2, P1a.5.3.

### P1a.5.5 — Checkpoints/LLM hook, legacy, preuves runtime consolidées

- **Périmètre** : dissociation `llm_step` / `checkpoint: true` (§14.1,
  migration tests) ; checkpoint workflow-driven (`checkpoint: true` du YAML
  respecté ; synthèse RECON = checkpoint configurable) ; **hook** d'étape LLM
  Gateway (prérequis §14.3 listés, **aucun appel LLM réel** dans cette mission
  — A6) ; garde legacy mode dynamique (§12.3-2, D-04 accepté) + documentation
  gel legacy ;
  harnais runtime `runtime_phase_runner.py` complet + CI (extension patron
  B5.2.5.2) ; documentation du parcours (RUNBOOK/API — sans régularisation
  générale, A8).
- **Modifications** : phase_runner (checkpoints), workflow_engine, tasks.py
  (garde), tests, harnais, CI.
- **Garanties** : sémantique checkpoint conforme au schéma workflow ; M02
  déterministe préservé ; legacy gelé et gardé ; preuves runtime reproductibles
  classées D6.
- **Limites** : premier branchement LLM réel = mission ultérieure (prérequis
  §14.3) ; M4 (remplaçant httpx legacy) reste not_started.
- **Preuves** : suite complète (§15) ; harnais runtime rejouable par commande
  documentée.
- **Dépend** : P1a.5.4.

---

## 17. Arbitrages acceptés D-01–D-10, risques, dépendances (livrable 16)

### 17.1 Arbitrages D-01 à D-10 — ACCEPTÉS par le propriétaire (P1a.5.0.1, 2026-12-27)

Ces arbitrages, proposés par cette conception puis **acceptés par le
propriétaire**, sont intégrés dans la révision présente. Ils **ne créent pas**
d'entrée DEC formelle : les registres `DECISIONS.md` et
`EVOLUTIONS_FUTURES.md` §C restent inchangés (formalisation éventuelle ultérieure
à la charge du propriétaire). Traçabilité détaillée : colonne « Intégré dans ».

| ID | Arbitrage accepté | Intégré dans |
|---|---|---|
| D-01 | Analyst autorisé à lancer une phase ; lead requis pour les checkpoints et les opérations de récupération (resume, revoke-retry) | §11.1, §11.3 |
| D-02 | TTL borné par la durée maximale autorisée du run et une marge technique, dans les limites DEC-010 | §16 (P1a.5.3), §17.2 (R-04) |
| D-03 | Le réconciliateur peut traiter les politiques orphelines sous conditions strictes ; une révocation non confirmée reste un incident bloquant | §6.5, §10.3–10.4, §16 (P1a.5.4) |
| D-04 | En mode Egress dynamique, les endpoints legacy `subfinder` et `httpx` sont refusés explicitement (409) ; `noop` reste indépendant du réseau | §12.3-2, §15.3 |
| D-05 | EGRESS-FENCING : option B à court terme, option C à moyen terme ; l'option A exige une décision formelle distincte | §12.4 |
| D-06 | La première version expose le lancement d'une phase uniquement ; le lancement générique de workflows YAML est reporté | §11.1, §16 (P1a.5.2) |
| D-07 | Une `WorkflowExecution` par run ; `PhaseExecution` porte la progression de la phase | §5.1a, §2.2-13 (corrigé) |
| D-08 | Reporter la création de la table `hypotheses` jusqu'à stabilisation du contrat et identification d'un premier producteur réel | §5.2, §14.2–14.3, §16 (P1a.5.1), §15.2 |
| D-09 | `keep_result` Arq de 24 heures, avec limites de taille et de rétention explicites | §13.2, §6.3, §17.2 (R-12) |
| D-10 | Une seule Gateway active en v1, avec une protection technique empêchant le démarrage concurrent de plusieurs instances incompatibles | §7.3–§7.4, §3.2, §6.1, §6.4, §16 (P1a.5.2/.4), §17.2 (R-08), §17.5 (Q-01) |

### 17.2 Risques techniques

| ID | Risque | Mitigation conception |
|---|---|---|
| R-01 | Migration v007 sur données existantes (conversion unicité) | Migration vérifiant l'absence de doublons actifs avant ; échec explicite sinon ; test sur BD réelle |
| R-02 | Changement sémantique checkpoint (llm_step→checkpoint retiré) casse des tests/attentes | Mission P1a.5.5 explicitement chargeuse de la mise à jour des tests ; changement signalé, pas silencieux |
| R-03 | Verrou conservé en cas d'échec de révocation = blocage séquentiel opéré | Volontaire (A4 ; D-03 : incident bloquant tant que la désactivation n'est pas démontrée — C1) ; réessais bornés + revoke-retry + réconciliateur (nouveau bail + fencing valide) ; alerte audit/bus |
| R-04 | TTL du générateur (8 h par défaut) : politique orpheline bloque la séquentialité | D-02 accepté (TTL = durée maximale autorisée du run + marge technique, dans les limites DEC-010) + P-10 (D-03). Conséquence documentée : un run en pause checkpoint au-delà de son budget maximal voit sa politique expirer — fail-closed au module suivant (la reprise successeur republie une nouvelle politique, §11.3) |
| R-05 | Perte du volume receipts (conteneur Egress recréé) → accusés perdus | Traité comme activation incertaine → fail-closed ; `egress_policy_log` fait foi côté Gateway |
| R-06 | `job_timeout=90` arq vs timeouts modules > 90 s → jobs tués avec résultat incompréhensible | Aligner WorkerSettings.job_timeout sur le budget max module (changement de comportement worker → mission dédiée, testé) |
| R-07 | Worker ne supporte que M1/M2 (`worker.py:490`) — tout autre module → « Module non supporté » | Le parcours v1 cible M1/M2 ; l'élargissement (M3+) est une mission module distincte (P1b.4-M3…) — ne pas présumer |
| R-08 | Instance Gateway unique : crash = interruption (pas de failover) ; perte de la connexion de contrôle avec processus vivant | D-10 accepté : bail de contrôle PG au démarrage (§7.3–§7.4/C4 — seconde instance refusée techniquement ; perte de la connexion dédiée = arrêt fail-closed du pilotage **à compter de sa détection**, §7.4-2) ; réconciliation rend l'interruption sûre et visible ; pas de failover en v1. **Reprise rapide interdite par défaut** tant que la neutralisation de l'ancien pilote n'est pas démontrée (règle cardinale §6.4.1 — C1/P1a.5.0.3 ; Q-01 non arbitré). La perte de la connexion de contrôle **ne fait pas échouer automatiquement** les écritures du pool applicatif : vérification effective d'autorité exigée sur les opérations sensibles (§7.3–§7.4, C2/P1a.5.0.3). Limite assumée : la fenêtre de détection n'est pas fenceée (advisory lock ≠ fencing token, §7.4-3) — effets tardifs bornés et pistés, fenêtre mesurée et tracée (§15.0), Q-01 non arbitré (§17.5) |
| R-09 | Redis éphémère (pub/sub, clés) : perte = refus fail-closed (jamais reprise aveugle) | Mécanismes B5.2.5.1 existants conservés ; PG fait foi |
| R-10 | Dérive watcher source/image (`watcher_app/` resynchronisation manuelle, réserve B5.2.1.8) | La conception modifie la **source unique** `gateway/app/security/egress_watcher.py` (déjà source de l'image, B5.2.1.9) — pas de copie |
| R-11 | `phase_execution.egress_token` en base = fencing token persisté (sensible mais non secret au sens DEC-010) | Le token ne donne pas l'accès réseau, seulement l'autorité de renouveler/libérer sous verrou Redis ; accès PG = Gateway/admin ; documenté |
| R-12 | Résultats arq expirés → modules `unknown` après panne longue | Classés `unknown` + décision opérateur (jamais relance aveugle) ; D-09 accepté : fenêtre explicite bornée à 24 h (`keep_result` + limites de taille/rétention) |

### 17.3 Dépendances

- **Amont (existant, vérifié)** : DEC-010 (contrat Egress gelé), DEC-012 D1
  (câblage minimal), B5.2.1 clôturé (implémenté, réserves), B5.2.3 clôturé
  (implémenté, réserves R1/R5 + câblage production → périmètre P1a = cette
  mission), B5.2.5 clôturé (ResilientWorker, réserves R2/R3), P1b.2/P1b.10/
  P1b.12/P1b.13 `validated`.
- **Inter-missions** : P1a.5.1 → P1a.5.2 → P1a.5.3 → P1a.5.4 → P1a.5.5 (§16).
- **Extérieures (non bloquantes pour P1a.5 mais liées)** : P1b.4-M3…M9 (modules
  — élargit ce que le worker peut exécuter), P1b.8 (API CRUD AgentRegistry —
  non requise par le parcours), P1a.4 (cockpit temps réel — consommera les
  événements §11.4), P1a.1 (dashboard — écran runs), premier branchement LLM
  réel (prérequis §14.3), M4 (remplaçant legacy httpx).
- **Documentaires** : aucune modification de statuts d'anciennes missions
  (A8) ; la réserve périmée P1b.2 (§2.2-14) est signalée, pas corrigée.

### 17.4 Nouvelles actions d'audit proposées (via append_audit existant)

`run.accepted`, `run.cancelled`, `run.resumed`, `run.interrupted`,
`run.completed`, `run.failed`, `run.refused_static_egress` (garde C6),
`egress.policy.activated` (accusé),
`egress.policy.revocation_failed`, `egress.policy.revocation_retried`,
`egress.lock.released_after_revocation`, `task.enqueue.refused_legacy` (D-04),
`checkpoint.approved/rejected` (déjà couvert par le flux checkpoint — vérifier),
`reconciler.classified`, `reconciler.orphan_policy_revoked`,
`gateway.instance.refused` (seconde instance — D-10/C4),
`gateway.control_lock.lost` (perte de la connexion dédiée de contrôle — arrêt
fail-closed du pilotage — D-10/C4, §7.4-2),
`run.fast_resumed` / `run.fast_resume_refused` (reprise rapide même `run_id`
et refus fail-closed — C2, §6.4).

### 17.5 Questions ouvertes nécessitant un arbitrage formel

- **Q-01 — Fencing Gateway distinct (non arbitré — signalé par C4/D-10,
  P1a.5.0.2 ; consolidé par C1/C2/C3, P1a.5.0.3)** : le verrou consultatif
  PostgreSQL (D-10) protège le démarrage concurrent et marque la perte
  d'autorité de pilotage, mais il **n'est pas un fencing token** : il ne porte
  aucune valeur monotone que les opérations de pilotage pourraient porter et
  prouver, et sa libération ne prouve pas l'arrêt effectif de l'ancien
  processus (§7.4-1, §7.4-3, §6.4.2, §6.4.3). Un mécanisme distinct —
  epoch/jeton monotone de pilotage, revérifié par les opérations sensibles
  (analogues du epoch Egress DEC-010, côté pilotage) — est **évoqué comme
  option** et supprimerait la fenêtre d'effets tardifs d'un ancien processus
  Gateway encore vivant ; **cette conception ne l'introduit pas**, ne choisit
  pas de solution technique à sa place, et son introduction implicite est
  interdite (périmètres P1a.5.0.2/P1a.5.0.3) ; il nécessite un arbitrage
  formel du propriétaire (portée, stockage, interaction avec D-10 et DEC-010,
  éventuelle création d'une entrée DEC). La question **reste identifiée comme
  non résolue et reportée à un arbitrage dédié**.

  **Conséquences tant que Q-01 n'est pas arbitré (C1/C2/C3 — P1a.5.0.3)** :

  1. **la reprise rapide est interdite** : tant qu'une preuve suffisante de
     neutralisation de l'ancien pilote n'est pas disponible et démontrée
     (règle cardinale §6.4.1), or aucune telle preuve n'existe avec les
     mécanismes actuels ; la reprise explicite (nouveau `run_id`, historique
     conservé — §11.3) demeure la voie de poursuite par défaut. La reprise
     rapide est conservée comme **capacité conditionnelle future**, dépendante
     de cet arbitrage et de la mise en œuvre d'un mécanisme approprié ;
  2. **les opérations sensibles conservent une fenêtre résiduelle** entre la
     vérification effective d'autorité et l'effet (§7.3–§7.4, C2) : la
     vérification ne l'élimine pas, et une écriture via une autre connexion du
     pool applicatif n'est pas une preuve de détention du verrou ;
  3. **la protection actuelle du verrou Egress / du fencing n'est pas une
     garantie complète de neutralisation du Gateway** : elle borne les effets
     d'exécution réseau des jobs (autorité d'exécution) ; elle ne prouve rien
     sur l'arrêt du processus de pilotage (§6.4.3) ;
  4. **il ne doit pas être déclaré qu'aucun effet tardif n'est possible** tant
     que le mécanisme correspondant n'existe pas : la fenêtre résiduelle
     (perte d'autorité → détection → neutralisation effective) est mesurée et
     tracée par les tests (§15.0, P1a.5.2/P1a.5.4) ; la limite est documentée
     (pas compensée) et la conduite fail-closed §6.4.3/§7.4-3 s'applique.

---

## 18. Traçabilité des arbitrages A1–A8 et D-01–D-10

Les arbitrages d'origine A1–A8 sont tracés ci-dessous. Les arbitrages D-01 à
D-10 (acceptés par le propriétaire — P1a.5.0.1) ont leur traçabilité propre en
§17.1 (colonne « Intégré dans ») ; ils ne sont pas des inventions de cette
conception et ne constituent pas des décisions DEC formelles.

| Arbitrage | Où il est respecté |
|---|---|
| **A1 Durabilité** | PG source de vérité (§3.2, §5) ; orchestration Gateway (DEC-002) ; réconciliateur PG dans le processus Gateway (§6.1) ; états/transitions/heartbeat/reprise par étape/idempotence/interruptions (§4–§7) ; jamais de relance aveugle (§6.3 règle cardinale, §7.3) ; DEC-008 worker sans DB (§9.4, §13.2) |
| **A2 Verrouillage/API** | Acquisition synchrone avant acceptation (§8.1, §11.1) ; 409 sur conflit (§11.1) ; pas de file v1 (§7.1-2, §11.1) ; succès asynchrone annoncé après acceptation+verrou (§11.1) ; rejeu/idempotence définis (§7.2) |
| **A3 Egress activation** | Publication volume partagé DEC-010 (§9.1) ; accusé lié version+contenu (§9.2) ; accusé horodaté après validation+reload effectif (§9.2–9.3) ; sonde Worker complémentaire (§9.4) ; pas d'ACK Redis autoritaire (§9.2, §9.4) ; fail-closed activation incertaine (§9.3) |
| **A4 Révocation/libération** | Verrou tenu jusqu'à révocation effective + drainage (§8.7, §10.2) ; échec ≠ succès (§10.3) ; réessais bornés + incident explicite + récupération contrôlée (§10.3) ; crash/expiration bail/fencing (§6.4, §10.4) ; aucune nouvelle politique tant que l'état précédent n'est pas sûr (§10.3, §6.5) |
| **A5 Legacy** | Inventaire (§12.1) ; réseau vs sans réseau (§12.1) ; aucun nouveau consommateur (§12.3-1) ; migration définie (§12.3-3) ; risque contournement DEC-010 traité (§12.2) ; EGRESS-FENCING examiné séparément, non décidé (§12.4) |
| **A6 LLM/multi-agents** | Router côté Gateway (§14.1) ; worker sans secrets LLM (§14.1) ; llm_step ≠ checkpoint (§14.1) ; point d'intégration après données normalisées (§14.2) ; M02 déterministe (§14.1) ; prérequis premier branchement identifiés, non implémentés (§14.3) ; séparation Coordinator/PhaseRunner/Agents préservée (§13.3) |
| **A7 Persistance** | Une PhaseExecution par exécution réelle + historique (§5.1a, §4) ; identifiants stables/tentatives/clés (§5.1, §7) ; lignée reprise/successeur sans réécriture d'historique (C2 — §4, §5.1a, §6.4, §7) ; relations PhaseExecution/WorkflowExecution/AgentTask/Checkpoint/résultats (§5.1–5.2) ; consommateurs/migrations examinés (§5.3) ; besoins findings/hypothèses identifiés, `hypotheses` reportée (D-08 — §5.2) ; aucune table inventée sans vérification du schéma (§2.1, §5) |
| **A8 Documentation** | Pas de régularisation générale (ce document est un ajout daté) ; statuts anciens non modifiés (§17.3) ; distinction déclaré/implémenté/testé/vérifié/validé préservée (§0, §15.4, §19) |

Clarifications de la révision P1a.5.0.2 (mission P1a.5.0.2) : **C2** —
conditions cumulatives de la reprise rapide avec le même `run_id`, limites et
fail-closed (§6.4.1–§6.4.4) ; **C4/D-10** — perte du verrou de contrôle
PostgreSQL, distinction des quatre faits et exigences de réalisation/vérification
(§7.4) ; **Q-01** — fencing Gateway distinct, question ouverte non arbitrée
(§17.5). Ces clarifications respectent A1 (jamais de relance aveugle ; PG
source de vérité), A3 (aucun ACK Redis autoritaire ; aucun mécanisme d'autorité
supplémentaire inventé), A4 (révocation/libération inchangées) et A8 (pas de
régularisation) ; elles ne modifient aucun arbitrage D-01–D-10 et ne créent
aucune décision DEC formelle.

Clarifications de la révision P1a.5.0.3 (mission P1a.5.0.3) : **C1** — règle
cardinale de la reprise rapide formalisée (§6.4.1) : tant qu'une preuve
suffisante de neutralisation de l'ancien pilote n'est pas disponible et
démontrée, la reprise rapide est interdite ; cinq preuves insuffisantes
énumérées (§6.4.1–§6.4.2) ; reprise rapide = capacité conditionnelle
(§6.4.3–§6.4.4, §4.2–§4.3) ; **C2** — distinction connexion dédiée / pool /
opérations métier et vérification effective d'autorité (§7.3–§7.4) : la perte
de la connexion de contrôle ne fait pas échouer automatiquement les écritures
du pool, une écriture via une autre connexion du pool n'est pas une preuve de
détention, la fenêtre vérification→effet n'est pas éliminée par une
vérification préalable ; **C3** — Q-01 reste ouvert (§17.5), conséquences
documentées, aucun fencing Gateway introduit implicitement, aucune solution
technique choisie à la place d'une décision formelle ; **C4** — scénarios de
tests distinguant les six faits et mesurant la fenêtre résiduelle (§15.0,
§15.1–§15.3, §16). Ces clarifications respectent A1 (jamais de relance
aveugle), A3 (aucun mécanisme d'autorité supplémentaire inventé), A4
(révocation/libération inchangées) et A8 (pas de régularisation) ; elles ne
modifient aucun arbitrage D-01–D-10 et ne créent aucune décision DEC
formelle.

---

## 19. Non-déclarations explicites

Cette conception **ne déclare rien** comme :

- **implémenté** — aucun code produit n'a été modifié par cette mission ;
- **testé** — aucun test n'a été lancé ;
- **vérifié** — aucune preuve runtime n'a été produite ;
- **validée** — aucune validation formelle n'a eu lieu.

L'état vérifié du code existant (§2) reflète le dépôt lu le 2026-12-27 ; les
statuts officiels restent ceux du `PLAN_DIRECTEUR.md` et de `REFERENTIEL.md`
(dérivé). Les mécanismes proposés ici devront être implémentés, testés et
prouvés par les missions P1a.5.1 → P1a.5.5 selon les niveaux de preuve DEC-012
D6, sans jamais transformer une conception en statut.

Les arbitrages D-01 à D-10 (§17.1) sont des **décisions du propriétaire**
intégrées à la révision P1a.5.0.1 ; ils ne sont pas des inventions de cette
conception et ne constituent pas des décisions DEC formelles (registres
`DECISIONS.md` / `EVOLUTIONS_FUTURES.md` §C inchangés).

La révision P1a.5.0.2 ne déclare rien davantage : le bail de contrôle
PostgreSQL, la surveillance de sa connexion dédiée, l'arrêt fail-closed du
pilotage à sa perte, les conditions cumulatives de reprise rapide (§6.4.1) et
le comportement de perte du verrou (§7.4) **ne sont implémentés nulle part dans
le code vérifié** (§1.2, §2, §7.4 — seul `pg_advisory_xact_lock` du dépôt :
chaîne d'audit, `audit.py:64`) ; ils sont des **exigences de réalisation et de
vérification** pour P1a.5.2/P1a.5.4 (§16), à prouver aux niveaux DEC-012 D6.
La question ouverte Q-01 (fencing Gateway distinct, §17.5) n'est pas arbitrée
et n'est pas introduite par cette conception.

La révision P1a.5.0.3 ne déclare rien davantage : la règle cardinale de la
reprise rapide (§6.4.1), la distinction des connexions PostgreSQL et la
vérification effective d'autorité (§7.3–§7.4), les six faits à distinguer dans
les tests (§15.0) et la mesure de la fenêtre résiduelle sont des **exigences
normatives de conception**, à réaliser et à prouver aux niveaux DEC-012 D6 —
**aucun mécanisme de preuve de neutralisation de l'ancien pilote n'existe ni
n'est inventé ici** ; Q-01 (§17.5) reste **ouvert et non arbitré**, reporté à
un arbitrage dédié. Cette révision **ne vaut pas approbation définitive de
P1a.5.0** : elle prépare une nouvelle revue documentaire ; l'approbation de la
conception interviendra après examen du document révisé et une approbation
explicite du propriétaire, avant toute mission suivante.

*Fin de la conception P1a.5.0 (révision P1a.5.0.3).*
