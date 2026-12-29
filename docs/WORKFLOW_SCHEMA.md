# TEGBESSOU — Schéma des Workflows Déclaratifs

> Document de référence pour le format YAML des workflows TEGBESSOU.
> Version du schéma : `2026.08`

---

## 1. Vue d'ensemble

Les workflows TEGBESSOU sont définis sous forme de fichiers YAML versionnés, stockés dans `orchestrator/flows/`. Chaque workflow décrit une séquence de phases, chacune contenant des modules ordonnés avec leurs dépendances, arguments et points de contrôle (checkpoints).

Le moteur de workflow (`WorkflowEngine`) charge, valide et exécute ces définitions via le `PhaseRunner`.

---

## 2. Structure générale

```yaml
version: "2026.08"                    # Requis, format SemVer-like ou date
metadata:                              # Optionnel, métadonnées libres
  title: "Nom du workflow"
  description: "Description..."
  agent: "recon"                       # Agent responsable
  estimated_duration_minutes: 60
phases:                                # Requis, liste non vide
  - name: "recon"                      # Requis, nom de la phase
    modules:                           # Requis, liste (peut être vide)
      - id: "recon.m01_osint"          # Requis, identifiant unique du module
        checkpoint: true               # Optionnel, défaut false
        args:                          # Optionnel, arguments passés au module
          depth: "standard"
        depends_on: []                 # Optionnel, liste d'IDs de modules prérequis
        enabled: true                  # Optionnel, défaut true
```

---

## 3. Schéma détaillé (Pydantic)

### WorkflowConfig (racine)
| Champ | Type | Requis | Contraintes | Description |
|-------|------|--------|-------------|-------------|
| `version` | `str` | Oui | `min_length=1` | Version du workflow (ex: `"2026.08"`) |
| `phases` | `list[WorkflowPhaseConfig]` | Oui | `min_items=1` | Liste des phases ordonnées |
| `metadata` | `dict[str, Any]` | Non | — | Métadonnées libres (titre, description, agent, durée estimée...) |

### WorkflowPhaseConfig
| Champ | Type | Requis | Contraintes | Description |
|-------|------|--------|-------------|-------------|
| `name` | `str` | Oui | `min_length=1` | Nom de la phase (ex: `"recon"`, `"scan"`) |
| `modules` | `list[WorkflowModuleConfig]` | Oui | — | Modules de cette phase, dans l'ordre d'exécution |

### WorkflowModuleConfig
| Champ | Type | Requis | Défaut | Contraintes | Description |
|-------|------|--------|--------|-------------|-------------|
| `id` | `str` | Oui | — | `min_length=1` | Identifiant du module (ex: `recon.m01_osint`). Doit correspondre à un module enregistré dans `module_registry`. |
| `args` | `dict[str, Any]` | Non | `{}` | — | Arguments passés au module (libre, validé par le module lui-même). |
| `depends_on` | `list[str]` | Non | `[]` | — | Liste des IDs de modules dont ce module dépend. Doivent être dans le même workflow. |
| `checkpoint` | `bool` | Non | `false` | — | Si `true`, un checkpoint humain est requis après ce module. |
| `enabled` | `bool` | Non | `true` | — | Si `false`, le module est ignoré. |

---

## 4. Règles de validation

1. **Unicité des IDs** : Les `id` de modules doivent être uniques au sein du workflow.
2. **Dépendances valides** : Chaque entrée dans `depends_on` doit correspondre à l'`id` d'un module présent dans le workflow.
3. **Absence de cycles** : Le graphe de dépendances (`depends_on`) doit être un DAG (pas de cycles).
4. **Modules connus** : Chaque `id` de module doit exister dans la table `module_registry` (chargé via `ModuleRegistryService`).
5. **Version** : Le champ `version` doit suivre une convention de versionnement (ex: `YYYY.MM` ou SemVer).
6. **Non-vacuité** : Les champs `id`, `name`, `version` ne peuvent pas être des chaînes vides (`min_length=1`).

---

## 5. Exemple complet : Workflow RECON

```yaml
# orchestrator/flows/recon.yaml
version: "2026.08"

metadata:
  title: "Reconnaissance complète"
  description: "OSINT passif → sous-domaines → infrastructure → hôtes vivants → techno → CVE local → JS mining → points d'entrée → dorking"
  agent: "recon"
  estimated_duration_minutes: 60

phases:
  - name: "recon"
    modules:
      - id: "recon.m01_osint"
        checkpoint: true
        args:
          depth: "standard"
        depends_on: []

      - id: "recon.m02_subdomains"
        args:
          recursive: true
        depends_on: ["recon.m01_osint"]

      - id: "recon.m03_origin_ip"
        args:
          use_shodan: true
        depends_on: ["recon.m02_subdomains"]

      - id: "recon.m04_fingerprint"
        args:
          capture_screenshot: true
        depends_on: ["recon.m03_origin_ip"]

      - id: "recon.m05_technologies"
        args:
          use_wappalyzer: true
        depends_on: ["recon.m04_fingerprint"]

      - id: "recon.m06a_cve_local"
        checkpoint: true
        depends_on: ["recon.m05_technologies"]

      - id: "recon.m07_js_mining"
        args:
          use_katana: true
        depends_on: ["recon.m04_fingerprint"]
        checkpoint: true

      - id: "recon.m08_entry_points"
        args:
          use_arjun: true
        depends_on: ["recon.m07_js_mining"]

      - id: "recon.m09_dorking"
        args:
          mode: "deterministic"
        depends_on: ["recon.m08_entry_points"]
        checkpoint: true
```

---

## 6. Cycle de vie d'un workflow

1. **Chargement** : `WorkflowEngine.load_workflow(workflow_id)` charge le YAML, le valide via Pydantic (`WorkflowConfig`), et retourne un objet typé.
2. **Exécution** : `WorkflowEngine.execute_workflow()` crée une `WorkflowExecution`, itère sur les phases, et pour chaque phase délègue au `PhaseRunner`.
3. **Checkpoints** :
   - **Humain** (`checkpoint: true` sur un module) : pause l'exécution, attend validation humaine via `resume_from_checkpoint()`.
   - **Automatique** : créé après chaque module/phase réussi (`kind="auto"`, `status="approved"`).
4. **Reprise** : `resume_from_checkpoint(checkpoint_id, approved=True/False)` valide ou rejette le checkpoint et relance le workflow.
5. **Terminaison** : statut final `completed` ou `failed` avec détail des phases/modules complétés/échoués.

---

## 7. Versionnement et compatibilité

- Le champ `version` du workflow suit le format `YYYY.MM` (ex: `2026.08`).
- Les workflows sont versionnés avec le code (dans `orchestrator/flows/`).
- Une migration de workflow (changement de structure) doit incrémenter la version.
- Le moteur accepte seulement les versions qu'il connaît (vérification à l'implémentation).

---

## 8. Sécurité et périmètre

- **Validation stricte** : Pydantic rejette toute entrée non conforme (champs manquants, types incorrects, chaînes vides).
- **Pas d'exécution arbitraire** : Seuls les modules référencés dans `module_registry` (table `module_registry` en base) peuvent être exécutés.
- **Scope respecté** : Les modules reçoivent des cibles déjà validées par le Scope Enforcer avant exécution.
- **Checkpoints humains** : Les modules marqués `checkpoint: true` exigent une validation humaine explicite avant de continuer.

---

## 9. Extensibilité

Pour ajouter un nouveau type de workflow :
1. Créer un fichier YAML dans `orchestrator/flows/<workflow_id>.yaml`.
2. Respecter le schéma ci-dessus.
2. Ajouter les modules requis dans `module_registry` (seed P0.10a).
3. Tester via `WorkflowEngine.load_workflow()`.

Aucune modification du code moteur n'est nécessaire pour de nouveaux workflows.

---

## 10. Références

- `gateway/app/execution/workflow_engine.py` — Implémentation du moteur (`WorkflowEngine`, modèles Pydantic).
- `gateway/app/execution/phase_runner.py` — Exécution des phases/modules (`PhaseRunner`).
- `gateway/app/execution/module_registry.py` — Registre des modules (`ModuleRegistryService`).
- `orchestrator/flows/recon.yaml` — Exemple RECON.
- `docs/EXECUTION_DESIGN.md` — Architecture d'exécution.
- `docs/TECHNOLOGY_COVERAGE.md` — Stratégie de couverture technologique.

---

*Document créé dans le cadre de P1b.3a — Format déclaratif des workflows. Version 1.0 — Décembre 2026.*
