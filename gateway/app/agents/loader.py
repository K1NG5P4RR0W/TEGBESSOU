"""Chargeur et validateur de fichiers AgentSpec YAML (P1b.9).

Charge les définitions d'agents depuis des fichiers YAML, les valide
via les schémas Pydantic, et fournit une API pour lister/charger les agents.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

import yaml
from pydantic import ValidationError

from app.agents.schemas import AgentSpecFile, AgentSpecYAML


class AgentSpecLoadError(Exception):
    """Erreur lors du chargement d'un AgentSpec."""

    def __init__(
        self,
        message: str,
        path: Path | None = None,
        errors: list[dict[str, Any]] | None = None,
    ):
        self.path = path
        self.errors = errors
        super().__init__(message)


class AgentSpecLoader:
    """Chargeur d'AgentSpec depuis des fichiers YAML."""

    def __init__(self, agents_dir: Path | None = None):
        self._agents_dir = agents_dir or Path("gateway/agents")
        self._cache: dict[str, AgentSpecFile] = {}

    def _validate_file(self, path: Path) -> AgentSpecFile:
        """Valide un fichier YAML et retourne un AgentSpecFile."""
        if not path.exists():
            raise AgentSpecLoadError(f"Fichier introuvable: {path}", path=path)

        try:
            content = path.read_text(encoding="utf-8")
            data = yaml.safe_load(content)
        except yaml.YAMLError as e:
            raise AgentSpecLoadError(f"YAML invalide: {e}", path=path) from e
        except OSError as e:
            raise AgentSpecLoadError(f"Erreur lecture fichier: {e}", path=path) from e

        if data is None:
            raise AgentSpecLoadError("Fichier YAML vide", path=path)

        try:
            spec = AgentSpecYAML.model_validate(data)
        except ValidationError as e:
            errors = [
                {
                    "loc": ".".join(str(x) for x in err["loc"]),
                    "msg": err["msg"],
                    "type": err["type"],
                }
                for err in e.errors()
            ]
            raise AgentSpecLoadError(
                f"Validation échouée: {len(errors)} erreur(s)",
                path=path,
                errors=errors,
            ) from e

        return AgentSpecFile(spec=spec, source_path=str(path))

    def load(self, agent_id: str, *, force_reload: bool = False) -> AgentSpecFile:
        """Charge un AgentSpec par son ID (nom de fichier sans extension)."""
        cache_key = agent_id
        if not force_reload and cache_key in self._cache:
            return self._cache[cache_key]

        path = self._agents_dir / f"{agent_id}.yaml"
        spec_file = self._validate_file(path)
        self._cache[cache_key] = spec_file
        return spec_file

    def load_all(self, *, force_reload: bool = False) -> list[AgentSpecFile]:
        """Charge tous les AgentSpec du répertoire."""
        if not force_reload and self._cache:
            return list(self._cache.values())

        specs = []
        for path in sorted(self._agents_dir.glob("*.yaml")):
            try:
                spec_file = self._validate_file(path)
                specs.append(spec_file)
                self._cache[spec_file.spec.id] = spec_file
            except AgentSpecLoadError:
                # On continue pour charger les autres, l'erreur sera remontée si besoin
                raise

        return specs

    def get_spec(self, agent_id: str) -> AgentSpecYAML:
        """Récupère juste la spec (sans métadonnées fichier)."""
        return self.load(agent_id).spec

    def list_agent_ids(self) -> list[str]:
        """Liste les IDs d'agents disponibles (noms de fichiers)."""
        return sorted(p.stem for p in self._agents_dir.glob("*.yaml"))

    def clear_cache(self) -> None:
        """Vide le cache."""
        self._cache.clear()
