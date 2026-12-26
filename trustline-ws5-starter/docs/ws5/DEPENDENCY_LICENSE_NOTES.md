# WS5 Phase 5 dependency license notes

Please pass these additions to WS1, which owns the shared `/docs/THIRD_PARTY.md`.

| Package | Pinned version | Purpose | Published license | Package reference |
|---|---:|---|---|---|
| SQLAlchemy | 2.0.59 | Relational ORM and parameterized database access | MIT | https://pypi.org/project/SQLAlchemy/2.0.59/ |
| Alembic | 1.20.1 | Versioned database schema migrations | MIT | https://pypi.org/project/alembic/1.20.1/ |
| psycopg[binary] | 3.3.10 | PostgreSQL 16 Python driver | LGPL-3.0-only | https://pypi.org/project/psycopg/3.3.10/ |

These packages add no new language, service, network port or container in the TrustLine architecture. They are Python dependencies supporting the already specified PostgreSQL 16 database and the required migration capability. Confirm any project-level dependency/licensing approval process with WS1/team lead before merging to the shared repository.

| Package | Version | License / usage |
|---|---:|---|
| neo4j | 6.4.1 | Apache-2.0 AND Python-2.0; official Neo4j Python driver |
