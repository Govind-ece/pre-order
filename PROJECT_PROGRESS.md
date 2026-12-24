# Project Progress Checkpoint

Updated: 2026-12-25

## Current state

- Branch: `p4-security-hardening`
- HEAD/reference: `afd5dccf78a7ae87f7216dcdb69fd3ef70bfd0ca` (`afd5dcc`)
- P6/P7 and P8 changes remain uncommitted. Do not reset, discard, or overwrite.
- Exact Git status at this checkpoint:

```text
 M .env.example
 M DEPLOYMENT.md
 M README.md
 M app.py
 M email_delivery.py
 M requirements.txt
 M templates/admin.html
 M templates/index.html
 M tests/conftest.py
 M tests/test_app.py
 M tests/test_security.py
?? .dockerignore
?? Dockerfile
?? PROJECT_PROGRESS.md
?? alembic.ini
?? aws_secrets.py
?? database.py
?? deploy/
?? gunicorn.conf.py
?? lambda_edge_body_hash.py
?? migrations/
?? models.py
?? rate_limiting.py
?? scripts/
?? tests/test_database.py
?? tests/test_p8_deployment.py
?? tests/test_postgres_integration.py
```

## P6 and P7 status

- P6 SQLAlchemy/Alembic, SQLite/PostgreSQL support, concurrent order-capacity handling, idempotency, and SQLite transfer utility remain uncommitted.
- P7 MFA locking/replay/audit protections and regression coverage remain uncommitted.
- Previously verified P7 suite: **68 passed**, including **8 real PostgreSQL integration tests** on disposable local PostgreSQL 18.7. Do not repeat without need.

## P8 implementation completed so far

- Shared database-backed sliding-window limiter with HMAC-hashed identities, PostgreSQL row locking, SQLite transaction compatibility, and fail-closed generic 503 handling. Production now requires PostgreSQL and the shared limiter.
- Added a distinct `RATE_LIMIT_HMAC_KEY`; production SSM loading handles the 11 required/optional names in batches of at most 10. Production rejects `DATABASE_PATH` and requires a PostgreSQL URL.
- Added bounded SES retries, sanitized email-failure logging, JSON request/error summaries, request IDs, `/healthz`, and database/schema readiness at `/readyz`.
- Added `Dockerfile` using Python 3.12, Lambda Web Adapter 0.9.1, Gunicorn, and a non-root user; `.dockerignore` excludes local DB and environment files; Gunicorn access logging is disabled.
- Added Lambda@Edge body-hash handler and reviewable ECR/CloudFront/Lambda/S3/IAM/CloudWatch CloudFormation JSON. Dynamic caching is disabled; Lambda URL is IAM-only behind OAC; static S3 is private.
- Updated `.env.example`, README, and deployment documentation with secret loading, migration/backup strategy, origin/security decisions, costs, and AWS validation caveats.
- Earlier P8 suite: **77 passed, 9 skipped**, before final disposable-PostgreSQL and end-to-end checks were enabled.
- `git diff --check` passed.

## P8 validation status and risks

- Docker, Podman, nerdctl, Buildah, BuildKit, AWS CLI, SAM, and cfn-lint are unavailable. The host is Windows with no WSL; native Gunicorn cannot run here (`fcntl` is unavailable), so no container build or Lambda Web Adapter launch has been validated.
- No AWS CloudFormation service validation, AWS staging test, or Neon test has run. Templates receive local JSON and structural checks only; CloudFront OAC/body-hash ordering and forwarded-header behavior still require AWS staging.
- Existing P7 PostgreSQL results do not prove Neon/Lambda behavior.
- SES retries may deliver duplicate verification messages if a successful send response is lost; duplicates carry the same single-use token. Order email is not implemented.
- Alarms are created without notification actions; an approved SNS/email notification path remains operational setup.
- Shared limiting is no longer process-local, but it is database-dependent and intentionally fails closed with 503 during backend outages. `RATE_LIMIT_HMAC_KEY` rotation resets existing limiter buckets.

## Final P8 validation results

- A portable PostgreSQL 18.7 runtime was downloaded to session scratch space and verified against EDB's published SHA-256. It runs only on `127.0.0.1`, without installing a Windows service.
- Disposable database `bh2_p8_test` is isolated by per-test PostgreSQL schemas; the test fixture requires the explicit disposable opt-in.
- Current PostgreSQL integration result: **12 passed**, including migrations, MFA concurrency/rollback, independent limiter pools/concurrency/expiry/failure, order capacity/idempotency/rollback, SQLite transfer, and a synthetic student/admin workflow.
- P8 focused deployment/security tests: **20 passed**. The PostgreSQL workflow exposed PostgreSQL-only analytics grouping/alias issues; both were fixed and now the daily analytics output is asserted.
- Added a protected read-only latest-100 admin audit-history API/dashboard panel because the existing app persisted audit events but had no review surface. Browser smoke testing against a disposable SQLite database confirmed the UI displays audit data as text and does not interpret hostile markup; the temporary server was stopped.
- AWS cost and launch prerequisites are documented. `EMAIL_FROM_ADDRESS` is now required from SSM in production. CloudFront forwards all app methods; database-readiness/rate-limit failures feed a CloudWatch metric/alarm; edge log-group IAM is scoped to the edge function.
- All four AWS JSON templates parsed successfully; `git diff --check` passed.
- Final complete suite: **91 passed, 0 skipped**, including all 12 PostgreSQL integration tests against the disposable local PostgreSQL 18.7 server.
- The PostgreSQL server was gracefully stopped and its session-local runtime, cluster, archive, and test data were removed. The UI smoke server was also stopped.
- PostgreSQL driver uses its pure-Python implementation with the portable PostgreSQL `libpq`; no policy-restricted binary extension was loaded.

## P8 acceptance gate

Local implementation, documentation, PostgreSQL integration, and test work is complete. **P8 is not declared complete** because the container/Lambda image could not be built or launched here (Docker-compatible tooling and WSL are unavailable), CloudFormation could not be validated by AWS tooling/account, and CloudFront OAC/edge ordering, SES/SSM IAM, and Neon compatibility require staging work.

Remaining verification before P8 can be accepted: build and launch the selected Linux Lambda image; validate the CloudFormation stacks with AWS tooling; stage-test CloudFront-to-IAM Function URL signing, body hashing, forwarded headers, SES, SSM/KMS, and monitoring; and validate the chosen Neon endpoint/pooling mode. No AWS or Neon connection/resource was used in this phase.

## Protected database and operational boundaries

- Protected `food_orders.db` SHA-256: `5B20835CFB7B7BCDDD91B3BDD8A9916B2ECB8E4A5F47D5BDC46A03E07B013495`
- Modification timestamp (UTC): `2026-12-24T20:22:14.2019445Z`
- No production database, AWS resource, remote Git ref, or deployment has been changed. No commit or push occurred. Branch and HEAD remain unchanged.

## Final Git status

- Branch: `p4-security-hardening`
- HEAD: `afd5dccf78a7ae87f7216dcdb69fd3ef70bfd0ca`
- P6/P7/P8 changes remain uncommitted.

```text
 M .env.example
 M DEPLOYMENT.md
 M README.md
 M app.py
 M email_delivery.py
 M requirements.txt
 M templates/admin.html
 M templates/index.html
 M tests/conftest.py
 M tests/test_app.py
 M tests/test_security.py
?? .dockerignore
?? Dockerfile
?? PROJECT_PROGRESS.md
?? alembic.ini
?? aws_secrets.py
?? database.py
?? deploy/
?? gunicorn.conf.py
?? lambda_edge_body_hash.py
?? migrations/
?? models.py
?? rate_limiting.py
?? scripts/
?? tests/test_database.py
?? tests/test_p8_deployment.py
?? tests/test_postgres_integration.py
```

## Exact next action

**Await review.** Do not commit, push, deploy, create AWS resources, or connect to production. P8 acceptance still requires the container and AWS/Neon staging validations listed above.
