# Raccourcis de développement.
.PHONY: up down logs ps lint test migrate revision health ready seed-kb seed-modules create-admin reset-admin egress-unit egress-runtime egress-doh-runtime

up:            ## Construit et démarre la stack (attend que la gateway soit "ready")
	docker compose up -d --build
down:          ## Arrête la stack
	docker compose down
logs:          ## Suit les logs
	docker compose logs -f
ps:            ## État des conteneurs
	docker compose ps

lint:          ## Lint + typage
	cd gateway && uv run ruff check . && uv run mypy app
	cd api_pentest && uv run ruff check . && uv run mypy .
test:          ## Tests
	cd gateway && uv run pytest
	cd api_pentest && uv run pytest

egress-unit:   ## B5.2.5.2 niveau unit+intégration (redis-server réel requis sur l'hôte)
	cd gateway && uv run pytest -q tests/test_egress_lock.py tests/test_egress_policy.py tests/test_egress_policy_generator.py tests/test_egress_policy_publisher.py tests/test_egress_watcher.py tests/test_egress_watcher_source.py tests/test_egress_dns_filtering.py tests/test_egress_dns_rebinding.py tests/test_egress_dns_cache_b5233.py tests/test_egress_dns_resilience_b5234.py tests/test_dns_resolver_contract.py tests/test_egress_doh_dot_b5254.py tests/test_worker_fencing_arq.py tests/test_worker_redis_loss_b5251.py tests/test_arq_adapter.py

egress-runtime: ## B5.2.5.2 runtime Docker : stack déjà démarrée (clés+profil egress-test) — harnais b5219 adapté B5.2.5.1
	python3 gateway/tests/runtime_egress_b5219.py --junit artifacts/runtime-junit.xml

egress-doh-runtime: ## B5.2.5.4 runtime Docker DoH/DoT : stack test (EGRESS_ENVIRONMENT=test) + setup b5219 déjà joué — harnais b5236
	python3 gateway/tests/runtime_dns_b5236.py

migrate:       ## Applique les migrations dans le conteneur gateway
	docker compose run --rm gateway alembic upgrade head
revision:      ## Crée une révision vide (usage : make revision m="message")
	docker compose run --rm gateway alembic revision -m "$(m)"

health:        ## /health des deux services
	@curl -fsS http://127.0.0.1:8001/health && echo "  <- gateway OK"
	@curl -fsS http://127.0.0.1:8000/health && echo "  <- api_pentest OK"
ready:         ## /health/ready de la gateway (DB + Redis)
	@curl -fsS http://127.0.0.1:8001/health/ready && echo

seed-kb:       ## (Phase 2) Ingère la base de connaissances
	@echo "TODO"
seed-modules:  ## (B0.2) Charge le registre des modules (§6)
	docker compose run --rm gateway python -m app.models.tables
create-admin:  ## Crée le premier compte admin (dans le conteneur gateway)
	docker compose run --rm gateway python -m app.admin
reset-admin:   ## Réinitialise le mot de passe admin
	docker compose run --rm gateway python -m app.reset_password
