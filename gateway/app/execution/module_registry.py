"""Registre des modules d'exécution (P1b.2).

Charge les modules depuis la table `module_registry` (seed P0.10a),
résout les dépendances, gère les versions.
Utilisé par le Phase Runner pour déterminer l'ordre d'exécution.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.tables import ModuleRegistry


@dataclass(frozen=True, slots=True)
class ModuleSpec:
    """Spécification complète d'un module chargé depuis le registre."""

    id: str
    agent: str
    title: str
    ordering: int
    version: str
    status: str
    enabled_by_default: bool
    config_json: dict[str, Any]

    @property
    def is_active(self) -> bool:
        return self.status == "active"

    @property
    def tools(self) -> list[str]:
        return list(self.config_json.get("tools", []))

    @property
    def produces(self) -> list[str]:
        return list(self.config_json.get("produces", []))

    @property
    def guards(self) -> list[str]:
        return list(self.config_json.get("guards", []))

    @property
    def requires_mode(self) -> list[str]:
        return list(self.config_json.get("requires_mode", []))

    @property
    def depends_on(self) -> list[str]:
        return list(self.config_json.get("depends_on", []))

    @property
    def llm_step(self) -> bool:
        return bool(self.config_json.get("llm_step", False))

    @property
    def requires_network(self) -> bool:
        """Classification réseau du module, strictement fail-closed (C-R1a).

        Règles (revue indépendante S4, mission P1a.5.2-S4.1) :
        - un drapeau explicite (`requires_network`, `network`, `egress`)
          qui n'est pas un booléen JSON valide (`null`, `""`, `0`, `"false"`,
          …) = réseau : jamais converti par ``bool()`` (``bool(None)``,
          ``bool(0)`` et ``bool("")`` valent ``False`` — c'était le trou) ;
        - un booléen explicite `true` (l'un quelconque des trois drapeaux)
          = réseau, même si un autre drapeau vaut `false` ;
        - un booléen explicite `false` sur les trois drapeaux = non-réseau
          UNIQUEMENT si le comportement réellement exécuté est cohérent
          (aucun déclencheur réseau dans la configuration — voir
          `_behavioral_network_triggers`) : un `false` contredit par des
          outils effectifs ne localise jamais un module réseau ;
        - classification absente ou incomplète (aucun drapeau explicite)
          = réseau ; `tools: []` seul ne prouve pas le non-réseau (M1/M2
          ajoutent des outils par défaut ou actifs selon `depth` /
          `passive_only`), jamais supposé local.

        Seule attestation locale recevable : drapeau explicite `false`
        cohérent — c'est le cas du seed `recon.m06a_cve_local`
        (`tools: []` + `requires_network: false`, `models/tables.py`).
        Les surcharges d'activation (`module_overrides`) ne changent pas
        cette nature : elles activent/désactivent, elles ne reclassifient
        pas (`filter_enabled_for_engagement`).
        """
        return requires_network_from_config(self.config_json)


#: Modules connus pour exécuter du trafic réseau sortant par construction
#: (DEC-013 TC-1/TC-6) : même une configuration forgée les déclarant
#: locaux ne peut pas les exempter du fencing — ni à l'admission
#: (`ArqAdapter`), ni au worker (autorité finale). Ce sont les deux seuls
#: modules exécutés par `run_agent_task` aujourd'hui (M1 passive OSINT
#: sortante allowlist B, M2 énumération sortante).
KNOWN_NETWORK_MODULE_IDS: frozenset[str] = frozenset(
    {"recon.m01_osint", "recon.m02_subdomains"}
)


def requires_network_from_config(config: object) -> bool:
    """Classification réseau fail-closed d'une configuration de module.

    Extraction pure de la règle `ModuleSpec.requires_network` (C-R1a) pour
    les frontières sans accès DB (worker, adaptateurs) : le worker
    reclasse la `module_config` portée par la tâche avec EXACTEMENT la
    même règle que le registre — aucun mécanisme parallèle (DEC-013-B),
    aucun booléen libre fourni par l'appelant ne peut créer l'exemption.
    Absent/non-dict/non-booléen/contradictoire = réseau.
    """
    if not isinstance(config, dict):
        return True
    explicit = [
        config[key] for key in ("requires_network", "network", "egress") if key in config
    ]
    if not explicit:
        return True
    if any(type(value) is not bool for value in explicit):
        return True
    if any(explicit):
        return True
    return _behavioral_network_triggers(config)


def _behavioral_network_triggers(config: dict[str, Any]) -> bool:
    """Déclencheurs réseau du comportement réellement exécuté (M1/M2).

    Inspecte la configuration comportementale effective — celle que le
    PhaseRunner transmet telle quelle aux modules (`module_config` =
    `config_json`, `app/modules/recon_m1_osint.py`, `recon_m2_subdomains.py`) :

    - `tools` absent : M1 et M2 retombent sur leurs listes d'outils par
      défaut réseau (`config.get("tools", [...])`) = réseau ;
    - `tools` non-liste ou non vide = réseau ;
    - `deep_tools` non-liste ou non vide = réseau (M1, mode deep) ;
    - `depth` présent et différent de `"standard"` (notamment `"deep"`) :
      M1 exécute ses outils deep par défaut même si `tools: []` = réseau ;
      une valeur invalide est fail-closed = réseau ;
    - `passive_only` présent et différent du booléen `true` : M2 ajoute
      ses outils actifs par défaut (`ACTIVE_TOOLS`) et lance l'énumération
      active même si `tools: []` = réseau ; une valeur invalide (non
      booléenne `true`) est fail-closed = réseau.

    `tools: []` sans autre déclencheur ne suffit pas à lui seul dans
    `requires_network` (attestation explicite requise) ; ce prédicat ne
    sert qu'à invalider un `false` explicite incohérent.
    """
    if "tools" not in config:
        return True
    tools = config["tools"]
    if not isinstance(tools, list) or tools:
        return True
    deep_tools = config.get("deep_tools", [])
    if not isinstance(deep_tools, list) or deep_tools:
        return True
    depth = config.get("depth")
    if depth is not None and depth != "standard":
        return True
    if "passive_only" in config and config["passive_only"] is not True:
        return True
    return False


class ModuleRegistryError(Exception):
    pass


class ModuleNotFoundError(ModuleRegistryError):
    pass


class CircularDependencyError(ModuleRegistryError):
    pass


class ModuleRegistryService:
    """Service de chargement et de résolution des modules depuis PostgreSQL."""

    def __init__(self, session: AsyncSession) -> None:
        self._session = session
        self._cache: dict[str, ModuleSpec] = {}

    async def load_all(
        self, *, agent: str | None = None, force_reload: bool = False
    ) -> list[ModuleSpec]:
        """Charge tous les modules actifs, optionnellement filtrés par agent."""
        if not force_reload and self._cache:
            modules = list(self._cache.values())
        else:
            stmt = (
                select(ModuleRegistry)
                .where(ModuleRegistry.status == "active")
                .order_by(ModuleRegistry.ordering)
            )
            if agent:
                stmt = stmt.where(ModuleRegistry.agent == agent)
            result = await self._session.execute(stmt)
            modules = [
                ModuleSpec(
                    id=row.id,
                    agent=row.agent,
                    title=row.title,
                    ordering=row.ordering,
                    version=row.version,
                    status=row.status,
                    enabled_by_default=row.enabled_by_default,
                    config_json=row.config_json,
                )
                for row in result.scalars().all()
            ]
            self._cache = {m.id: m for m in modules}
        if agent:
            modules = [m for m in modules if m.agent == agent]
        return modules

    async def get(self, module_id: str) -> ModuleSpec:
        """Récupère un module par son ID, lève ModuleNotFoundError si absent."""
        if module_id in self._cache:
            return self._cache[module_id]
        row = await self._session.get(ModuleRegistry, module_id)
        if row is None or row.status != "active":
            raise ModuleNotFoundError(f"Module {module_id!r} introuvable ou inactif")
        spec = ModuleSpec(
            id=row.id,
            agent=row.agent,
            title=row.title,
            ordering=row.ordering,
            version=row.version,
            status=row.status,
            enabled_by_default=row.enabled_by_default,
            config_json=row.config_json,
        )
        self._cache[module_id] = spec
        return spec

    async def load_fresh(self, module_id: str) -> ModuleSpec:
        """Recharge un module depuis PostgreSQL, sans jamais servir le cache.

        Point d'exécution (S5/R1) : la classification réseau et la
        configuration réellement exécutée doivent refléter l'état courant
        de `config_json`, pas une copie chargée plus tôt (phase, checkpoint,
        contrôle Run API). Met à jour le cache au passage.
        """
        row = await self._session.get(ModuleRegistry, module_id)
        if row is None or row.status != "active":
            raise ModuleNotFoundError(f"Module {module_id!r} introuvable ou inactif")
        spec = ModuleSpec(
            id=row.id,
            agent=row.agent,
            title=row.title,
            ordering=row.ordering,
            version=row.version,
            status=row.status,
            enabled_by_default=row.enabled_by_default,
            config_json=row.config_json,
        )
        self._cache[module_id] = spec
        return spec

    def resolve_order(self, module_ids: list[str]) -> list[str]:
        """Résout l'ordre d'exécution en respectant les dépendances (tri topologique - Kahn).

        Args:
            module_ids: Liste des IDs de modules à ordonner.

        Returns:
            Liste ordonnée respectant depends_on (les dépendances viennent AVANT).

        Raises:
            CircularDependencyError: Si une dépendance circulaire est détectée.
            ModuleNotFoundError: Si une dépendance n'est pas dans la liste fournie.
        """
        # Construire le graphe: edge dep -> mid signifie "dep doit venir avant mid"
        graph: dict[str, set[str]] = {mid: set() for mid in module_ids}
        for mid in module_ids:
            spec = self._cache.get(mid)
            if spec is None:
                raise ModuleNotFoundError(f"Module {mid!r} non chargé")
            for dep in spec.depends_on:
                if dep in module_ids:
                    # dep doit venir avant mid : edge dep -> mid
                    graph[dep].add(mid)

        # Calculer indegree (combien de prérequis chaque module a)
        indegree: dict[str, int] = {mid: 0 for mid in module_ids}
        for _mid, deps in graph.items():
            for dep in deps:
                indegree[dep] += 1

        # File des nœuds sans prérequis (indegree == 0)
        from collections import deque

        queue = deque([mid for mid, deg in indegree.items() if deg == 0])
        result: list[str] = []

        while queue:
            mid = queue.popleft()
            result.append(mid)
            # Pour chaque nœud qui a mid comme prérequis
            for other_mid in graph[mid]:
                indegree[other_mid] -= 1
                if indegree[other_mid] == 0:
                    queue.append(other_mid)

        if len(result) != len(module_ids):
            remaining = set(module_ids) - set(result)
            raise CircularDependencyError(f"Dépendance circulaire détectée parmi : {remaining}")

        return result

    def filter_by_mode(self, modules: list[ModuleSpec], mode: str) -> list[ModuleSpec]:
        """Filtre les modules compatibles avec le mode d'engagement."""
        return [m for m in modules if mode in m.requires_mode or not m.requires_mode]

    def filter_enabled_for_engagement(
        self, modules: list[ModuleSpec], engagement_module_overrides: dict[str, bool]
    ) -> list[ModuleSpec]:
        """Applique les surcharges d'activation par engagement (table engagement_modules)."""
        result = []
        for m in modules:
            if m.id in engagement_module_overrides:
                if engagement_module_overrides[m.id]:
                    result.append(m)
            elif m.enabled_by_default:
                result.append(m)
        return result
