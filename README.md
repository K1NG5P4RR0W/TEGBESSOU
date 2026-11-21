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
remains the authority. The mirror grants `activateEngagement` to `lead`.

The Engagements flow is functional end to end: list, filter, create (lead and
above), and detail. Creation is a four-step wizard:

1. **Identité** — creates the draft engagement through the API.
2. **Autorisation** — a SoW document (PDF/PNG/JPG, up to 10 MB), a program
   URL, or the rules text, uploaded as multipart.
3. **Scope** — domain/IP/CIDR/contract entries with an `in_scope`,
   `out_of_scope`, or `exclusion` disposition, staged as an editable local
   list before submission.
4. **Activation** — recap, activation call, and redirect to the detail page.
   The step surfaces API `400`, `403`, and `409` errors without navigating.

The detail screen reads and displays the authorization state and the scope
entries, and offers an **Activer** action for a draft when the current user
holds the lead permission. The gateway exposes authenticated read endpoints
for these resources: `GET /engagements/{id}/authorization` returns
`source_kind`, `content_hash`, and `has_file` (or `404` when no authorization
is recorded), and `GET /engagements/{id}/scope` returns the scope entries.
Existing write endpoints are unchanged.

The application shell provides a persistent sidebar with seven entries:

- Engagements
- Cockpit
- Findings
- Rapports
- Knowledge
- Administration
- Paramètres

Shell routes (all behind the authentication guard; an anonymous visitor is
redirected to `/login`):

| Route | Status |
| --- | --- |
| `/engagements` | Functional (list, filter, create wizard) |
| `/engagements/:id` | Functional (detail, authorization, scope, activation) |
| `/cockpit` | Functional (engagement selector) |
| `/cockpit/:id` | Functional skeleton (header, authorization/scope summary, phases, findings placeholder) |
| `/findings` | Stub |
| `/reports` | Stub |
| `/knowledge` | Stub |
| `/admin` | Stub |
| `/settings` | Stub |

The Engagements flow is functional end to end. `/cockpit` lists the engagements
available to the current user with links to their cockpit; it shows a loading
skeleton, a retryable error state (`403` reads "Accès refusé"), and an empty
state pointing back to Engagements.

`/cockpit/:id` is a read-only cockpit skeleton built on the same contracts. The
header shows the name, short identifier, mode, status, and current phase; the
summary card reuses the same phase stepper as the engagement detail; the
authorization card shows the source kind, content hash, and file flag (or
"Requise" when none is recorded); and the scope card counts entries by
disposition. A loading skeleton covers the initial fetch, `404` renders
"Engagement introuvable", and `403` renders "Accès refusé" with retry. Findings
are not exposed by the gateway yet, so the cockpit shows an explicit
"Non disponible" badge instead of invented data. The remaining stub screens
display "Cette section sera disponible dans une prochaine version." No
functionality is implied for those routes yet.

Where things live:

- `dashboard/src/pages/` — screens: Engagements, Login, and the stub pages.
- `dashboard/src/pages/_layout/AppLayout.tsx` — application shell and sidebar.
- `dashboard/src/lib/nav.ts` — navigation registry (route, icon, label).
- `dashboard/src/api/` and `dashboard/src/hooks/` — HTTP client and TanStack Query hooks.
- `dashboard/src/design-system/` — shared components and design tokens.

Run the dashboard in development:

    cd dashboard && npm run dev

Vite serves `http://127.0.0.1:5173` and proxies `/api/*` to the gateway
(`http://127.0.0.1:8001`, prefix stripped), so no CORS setup is needed and
front routes such as `/engagements` never collide with API paths. Builds still
target `http://127.0.0.1:8001` directly.

Verify the dashboard locally:

    cd dashboard && npm run typecheck && npm run lint && npm run test

The frontend test suite currently runs 71 tests across 12 files, all passing,
with `npm run typecheck` and `npm run lint` clean. The suite mocks the API and
covers the full creation journey (including `400`, `403`, and `409` error
paths) plus non-regression for the engagement list and detail views.

## License

AGPL-3.0-or-later — see `LICENSE`. Authorized systems only: see `USAGE_POLICY.md`.
