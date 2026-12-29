"""Source unique du watcher Egress (B5.2.1.9, réserve R-1 de B5.2.1.8).

Garde-fou statique : l'image egress doit être construite depuis
``gateway/app/security/`` (source unique) et aucune copie ``watcher_app/``
ne doit subsister — toute divergence exigerait de modifier ce test, donc
une décision explicite, plutôt qu'une resynchronisation manuelle silencieuse.
"""

from __future__ import annotations

import pathlib

REPO_ROOT = pathlib.Path(__file__).resolve().parents[2]


def test_egress_image_builds_watcher_from_gateway_source() -> None:
    dockerfile = (REPO_ROOT / "egress-gateway" / "Dockerfile").read_text(encoding="utf-8")
    assert "COPY gateway/app/security/egress_policy.py" in dockerfile
    assert "COPY gateway/app/security/egress_watcher.py" in dockerfile
    assert "COPY watcher_app" not in dockerfile


def test_no_duplicate_watcher_copy_in_repo() -> None:
    assert not (REPO_ROOT / "egress-gateway" / "watcher_app").exists()


def test_compose_build_context_is_repo_root_for_watcher() -> None:
    compose = (REPO_ROOT / "docker-compose.yml").read_text(encoding="utf-8")
    egress_section = compose.split("egress-gateway:", 1)[1].split("api_pentest:", 1)[0]
    assert "dockerfile: egress-gateway/Dockerfile" in egress_section
