# TEGBESSOU

> Human-in-the-loop Web2/Web3 penetration testing platform — multi-agent
> orchestration where the operator keeps strategy, authorization, and decision.
> Not an autonomous agent: a human validates every phase.

**Authorized use only.** For systems you are explicitly permitted to test
(contractual engagement, bug bounty program, CTF, lab). See `USAGE_POLICY.md`.

## Why this design (and not an autonomous agent)

Autonomous "AI hacker" agents complete only a fraction of real work
unsupervised, hallucinate, and can't be held accountable for scope or
authorization. TEGBESSOU is a **copilot**: it does the heavy lifting (recon,
scanning, correlation, reporting) while a human controls the strategy. This is
what makes it both more useful and legally defensible for authorized work.

By design it enforces: mandatory authorization before any action, scope
validation on every request, and an append-only, tamper-evident audit log.


## Quick start (development)

Each user runs their own local instance; code and methodology are shared via Git.

    cp .env.example .env
    # generate the master key (base64, exactly 44 chars, no comment on the line):
    KEY=$(python3 -c "import os,base64;print(base64.b64encode(os.urandom(32)).decode())")
    sed -i '/^TEGBESSOU_MASTER_KEY=/d' .env && echo "TEGBESSOU_MASTER_KEY=$KEY" >> .env

    pipx install pre-commit && pre-commit install
    make up
    make migrate
    make create-admin
    make test        # must be green

See `docs/ONBOARDING.md` for the full walkthrough and common pitfalls.

## Status

Under active, brick-by-brick implementation (see `docs/ROADMAP.md`).
Foundations (data model + auth + guards) and engagement mechanics are in place.

## Dashboard

The React dashboard lives in `dashboard/` and talks only to real API
contracts. Authentication uses the JWT access/refresh flow; the frontend
mirrors backend RBAC (`viewer`, `analyst`, `lead`, `admin`) while the API
remains the authority. The Engagements flow is functional end to end: list,
filter, create (lead and above), and detail.

The application shell provides a persistent sidebar with seven entries:

- Engagements
- Cockpit
- Findings
- Rapports
- Knowledge
- Administration
- Paramètres

Shell routes:

| Route | Status |
| --- | --- |
| `/engagements`, `/engagements/:id` | Functional (list, create, detail) |
| `/cockpit` | Stub |
| `/findings` | Stub |
| `/reports` | Stub |
| `/knowledge` | Stub |
| `/admin` | Stub |
| `/settings` | Stub |

Only the Engagements flow is functional at this stage. Stub screens display
"Cette section sera disponible dans une prochaine version." No functionality
is implied for these routes yet.

Where things live:

- `dashboard/src/pages/` — screens: Engagements, Login, and the stub pages.
- `dashboard/src/pages/_layout/AppLayout.tsx` — application shell and sidebar.
- `dashboard/src/lib/nav.ts` — navigation registry (route, icon, label).
- `dashboard/src/api/` and `dashboard/src/hooks/` — HTTP client and TanStack Query hooks.
- `dashboard/src/design-system/` — shared components and design tokens.

Verify the dashboard locally:

    cd dashboard && npm run typecheck && npm run lint && npm run test

The frontend test suite currently runs 38 tests.

## License

AGPL-3.0-or-later — see `LICENSE`. Authorized systems only: see `USAGE_POLICY.md`.
