# Deployment

Campus Eats reads `SECRET_KEY`, `ADMIN_USERNAME`, `ADMIN_PASSWORD`, `TOTP_ENCRYPTION_KEY`, and `RECOVERY_CODE_HMAC_KEY` from the environment. Set unique values in your secret manager; never commit `.env` or print secret values in deployment logs. Generate `TOTP_ENCRYPTION_KEY` with `python -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())"` and generate `RECOVERY_CODE_HMAC_KEY` separately with `python -c "import base64,secrets; print(base64.urlsafe_b64encode(secrets.token_bytes(32)).decode())"`. The application rejects missing, malformed, or identical current key material.

## Student email verification

Configure `APP_ENV=production`, `EMAIL_BACKEND=ses`, `PUBLIC_BASE_URL=https://<your-verified-host>`, `AWS_REGION`, and `EMAIL_FROM_ADDRESS`. The sender identity must be verified in Amazon SES. Grant the application identity only the SES send permissions it needs; use an instance/task role or the standard AWS credential chain, not hardcoded credentials. SES sandbox restrictions and production access are managed separately in AWS; the application does not assume they have been removed.

The development-only `console` email backend is rejected in production. Verification tokens are random, single-use, expire after 30 minutes, and are stored only as hashes. The email link keeps the token in the URL fragment until the user submits the CSRF-protected verification form, so it is not sent in the HTTP request path. SES uses bounded SDK retries; if SES accepts a message but its response is lost, a retry can deliver a duplicate containing the same single-use token. Exactly-once email delivery is not guaranteed; order-related email is not currently implemented. Application logs record only a generic delivery-failure event, never the recipient, token, or provider response. Do not send real email in tests.

Existing student rows migrate with no email and `email_verified=0`; existing student IDs, order ownership, and history are retained. Students associate an actual address through **Add and verify your email**, authenticating with both their existing student ID and password. Student ID alone does not authenticate, existing addresses are never invented or automatically verified, and email login is enabled only after verification. Registration, verification, and resend routes are rate-limited and use generic responses where account existence could otherwise be disclosed.

Production must set `RATE_LIMIT_BACKEND=database`. The shared limiter stores HMAC-derived client/scope keys and sliding-window timestamps in PostgreSQL, using row locks and a transaction so concurrent Lambda instances share limits. Each rate-limited request performs a short PostgreSQL transaction; include this traffic when sizing Neon connections and monitoring database load. Its dedicated `RATE_LIMIT_HMAC_KEY` must be distinct from the Flask, TOTP, and recovery-code keys; keep it stable across instances. Rotating it invalidates existing rate-limit buckets and temporarily resets their counters. The limiter fails closed with a generic 503 if its database backend is unavailable; login and verification are therefore unavailable during a database outage.

Keep the existing `TOTP_ENCRYPTION_KEY` unchanged during this upgrade so stored encrypted TOTP seeds remain decryptable. Back up the database and that key in separate, access-controlled locations. Rotating the TOTP key requires a planned decrypt-and-re-encrypt migration while the old key is available; this release does not silently replace it.

Before the first admin login, run `py -m flask --app app create-admin-enrollment-secret --expires-minutes 30` from a trusted operator terminal. The command prints a random, one-time enrollment secret once; deliver it out of band and do not put it in chat, tickets, shell history, or logs. The database stores only its hash and expiry. The admin must submit it with the configured admin credentials, then verify TOTP enrollment. The token expires and cannot be reused. There is no public admin-registration route.

Older releases used `TOTP_ENCRYPTION_KEY` to HMAC recovery codes. The database migration tags those existing hashes as `legacy-v1` without changing encrypted TOTP seeds. For databases with existing recovery hashes, set `LEGACY_RECOVERY_CODE_HMAC_KEY` to the exact prior TOTP key and `LEGACY_RECOVERY_CODE_HMAC_KEY_ID=legacy-v1`; startup refuses to serve recovery codes if the required key is absent. New codes use `RECOVERY_CODE_HMAC_KEY` and `RECOVERY_CODE_HMAC_KEY_ID` (default `v2`). After an admin signs in, use **Regenerate recovery codes** to replace legacy hashes with current-key hashes. Keep the legacy key until all old hashes are replaced, then remove it. For future recovery-key rotation, assign a new key ID and retain the previous key/ID as the legacy pair until recovery codes are regenerated.

## Database configuration and migrations

The application supports local SQLite and SQLAlchemy PostgreSQL URLs (`postgresql://` and `postgresql+psycopg://`). Use a dedicated PostgreSQL database and require TLS for remote providers, for example with `DATABASE_SSLMODE=require`. Keep the URL in the host's secret configuration; never put credentials in source or logs. Configure `DATABASE_POOL_SIZE`, `DATABASE_MAX_OVERFLOW`, and `DATABASE_CONNECT_TIMEOUT` to match the provider's connection limit. The proposed Lambda defaults are a pool size of one, no overflow, a five-second connection timeout, and a reserved concurrency of five; adjust these together with Neon limits. The template does not attach Lambda to a VPC, avoiding a NAT gateway; Neon must allow secure public TLS connections.

Order submissions check capacity and idempotency within one transaction. SQLite uses `BEGIN IMMEDIATE`; PostgreSQL locks the seeded singleton `capacity_guard` row with `SELECT ... FOR UPDATE`, serializing concurrent submissions across workers. The unique idempotency key returns the original order for the same request and rejects reuse with different request data.

Schema changes are explicit. Back up the database, then run `py -m flask --app app db-upgrade` with the intended environment before starting or updating application workers. Importing `app` does not migrate the schema. The migration is designed to preserve existing student IDs, orders, order ownership, menu, ratings, settings, audit records, and MFA data; it refuses invalid email normalization and preserves encrypted MFA only when the existing key remains available. In AWS, run the migration as a separately approved one-off release task against the intended Neon database, using the exact release image and credentials; never migrate from a Lambda cold start. Validate the migration and restore procedure against a disposable Neon branch or database first.

For SQLite-to-PostgreSQL movement, first stop writes and create a verified, external copy of the SQLite database. Apply `db-upgrade` to that disposable copy with `DATABASE_URL` unset and `DATABASE_PATH` pointing to it. Then point `DATABASE_URL` at a new PostgreSQL database and run:

```powershell
py scripts\transfer_sqlite_to_postgres.py --source C:\path\to\migrated-copy.db
```

The utility opens the SQLite copy read-only, validates its schema and foreign keys, checks configured MFA keys against stored MFA data, and transfers all application tables in a single transaction. It refuses a target that contains application data; it accepts only the migration's untouched seed state. Table counts and content checksums must match before commit, and PostgreSQL sequences are advanced to the copied IDs. A repeat run verifies and recognizes a completed transfer without changing it. Keep both the SQLite backup and separate protected backups of all required keys until an independent restore and application smoke test succeeds. Never point the transfer utility at a production database without first validating the procedure against disposable copies.

Install dependencies with `pip install -r requirements.txt`, then start the WSGI app with:

```sh
gunicorn -w 2 -b 0.0.0.0:${PORT:-5000} app:app
```

Run the database migration command before starting Gunicorn. For local SQLite, set `DATABASE_PATH` to a persistent writable path for `food_orders.db`; SQLite is not a shared database for multiple application instances. Back up the database before upgrades; never delete or recreate it to apply an update.

Serve the app over HTTPS and set `FLASK_HTTPS=1` (or `SESSION_COOKIE_SECURE=1`) when TLS terminates at a proxy or gateway so session cookies always use the secure flag. `FLASK_DEBUG` defaults to off and should stay off in production. Save recovery codes securely; they can be regenerated from the admin dashboard, which invalidates the prior set.

## AWS Lambda and CloudFront preparation

The reviewable AWS templates are in `deploy/aws/`. `ecr-repository.json` bootstraps a private, scan-on-push ECR repository with immutable tags. `edge-artifact-bucket.json` and `edge-function.json` prepare the versioned, private Lambda@Edge artifact flow in `us-east-1`. `application.json` describes the Lambda container, IAM-only Function URL, CloudFront distribution, private S3 static origin, scoped IAM permissions, CloudWatch alarms/log retention, and HTTPS/security-header policies. ECR and S3 buckets have `Retain` policies; review and clean them up separately after any stack deletion. These files do not create resources until explicitly deployed.

The Lambda Function URL uses `AWS_IAM` authentication and CloudFront Origin Access Control (SigV4), with invoke permissions restricted to the distribution ARN. Do not replace this with a public Function URL or rely on a secret origin header. The dynamic behavior disables caching, accepts all application HTTP methods, and forwards session cookies, query strings, `Origin`, `Referer`, `Content-Type`, `X-CSRFToken`, and `X-Forwarded-For`; it deliberately does not forward viewer `Authorization`, which could conflict with OAC signing. `/static/*` uses a private, public-access-blocked S3 bucket and a separate S3 OAC.

The Function URL OAC POST-body signature requires `x-amz-content-sha256`. `lambda_edge_body_hash.py` is the standard-library-only origin-request handler associated with the dynamic behavior. Package and publish it as a numbered Lambda@Edge version in `us-east-1`, then supply that version ARN to the CloudFormation template. It hashes the buffered body, sets the forwarded protocol to HTTPS, and rejects CloudFront-truncated bodies. Lambda@Edge origin-request body access is limited to 1 MB; the Flask request limit is 64 KB. Validate OAC signing, forwarded headers, CSRF, cookies, and real browser flows in a non-production AWS staging environment before launch. This behavior has not been tested against AWS here.

`Dockerfile` uses Python 3.12 slim, pinned Lambda Web Adapter 0.9.1, Gunicorn, and a non-root runtime user. `gunicorn.conf.py` avoids access logs that include client IPs or request data and writes application logs to stdout. The adapter waits on `/readyz`, which checks database connectivity and the shared rate-limit schema; `/healthz` is a lightweight liveness endpoint. CloudWatch receives sanitized JSON request summaries when `LOG_FORMAT=json`, without query strings, IPs, request bodies, cookies, tokens, or exception messages. A metric filter and alarm cover database readiness failures, shared-rate-limit backend failures, and database operational errors. The template retains logs for 30 days and creates alarms for Lambda errors, throttles, high duration, reserved-concurrency saturation, and database availability. It intentionally has no alarm actions; attach an approved SNS/notification path before production.

For incident triage, check `/healthz` for process liveness and `/readyz` for database/schema readiness, then inspect the sanitized CloudWatch events and Lambda/database alarms. Alarm notification destinations are intentionally unset until an operator approves them.

The MFA-protected admin dashboard provides read-only access to the latest 100 audit events at `/admin/audit`; it excludes source IP addresses and renders event details as text. Use approved database access for a separately controlled full audit export.

### Production secret loading

Set `SECRETS_PROVIDER=ssm`, `APP_ENV=production`, and `SSM_PARAMETER_PREFIX` in Lambda configuration. The execution role reads only parameters under that prefix and decrypts them through the supplied customer-managed KMS key. Store these required `SecureString` parameters (parameter names are relative to the prefix):

- `SECRET_KEY`
- `ADMIN_USERNAME`
- `ADMIN_PASSWORD`
- `TOTP_ENCRYPTION_KEY`
- `RECOVERY_CODE_HMAC_KEY`
- `RATE_LIMIT_HMAC_KEY`
- `DATABASE_URL`
- `EMAIL_FROM_ADDRESS`

Optional parameters are `RECOVERY_CODE_HMAC_KEY_ID`, `LEGACY_RECOVERY_CODE_HMAC_KEY`, and `LEGACY_RECOVERY_CODE_HMAC_KEY_ID`. Verify the sender address/domain in SES and use that exact address for `EMAIL_FROM_ADDRESS`. Generate `RATE_LIMIT_HMAC_KEY` separately using `python -c "import base64,secrets; print(base64.urlsafe_b64encode(secrets.token_bytes(32)).decode())"`; the loader requests at most ten parameters per SSM API call. Keep backups encrypted and access-controlled separately from the database. Keep the existing TOTP key and any required legacy recovery-code key until the corresponding data has been deliberately rotated. The application fetches and decrypts values at cold start using the Lambda execution role; CloudFormation parameters and environment variables contain only the parameter path, never secret values. Scope SSM/KMS IAM to that path, key, and SSM encryption context. Rotation requires a planned rollout/restart and compatible key IDs; do not delete old keys until all encrypted MFA data or legacy recovery hashes have been migrated and verified.

For a first deployment, create the ECR repository, build/push an immutable image for the selected Lambda architecture, create the edge-artifact bucket in `us-east-1`, and upload a versioned ZIP containing `lambda_edge_body_hash.py` at its root. Deploy `edge-function.json` in `us-east-1` with the ZIP's bucket/key/version and Base64 SHA-256; use its published version ARN in `application.json`. Then deploy `application.json` with the image URI, SSM prefix/KMS key ARN, and verified SES identity ARN. `PublicBaseUrl` must be the HTTPS CloudFront or custom-domain URL used in verification links. If bootstrapping with the eventual CloudFront hostname, first deploy with a temporary HTTPS value and update the stack to the output hostname before allowing real traffic or sending mail. Upload versioned `static/` assets to the private bucket. Create/verify the SES sender and request production sending access before enabling real registration mail. The app does not send mail during tests.

The default CloudFront hostname uses the CloudFront-managed certificate. The included template does not configure a custom domain, DNS, WAF, or AWS account policies. Function URL OAC and edge body-hash ordering must be verified in AWS; direct origin invocation must remain denied. CloudFront viewer requests are redirected to HTTPS. `ProxyFix` trusts one forwarded client IP and protocol only when `TRUST_PROXY_HEADERS=1`; the template's CloudFront policy and edge handler provide those headers. Never expose the Function URL with `AuthType=NONE`.

### External launch prerequisites

- Use an authorized AWS account with billing alerts/budgets enabled. Deploy the application and its ECR image in the same chosen region; publish the Lambda@Edge function in `us-east-1`. The deployment identity needs reviewed CloudFormation, ECR, S3, IAM, Lambda, CloudFront, and CloudWatch permissions. Build the image for the Lambda architecture selected in the stack.
- Confirm account quotas for Lambda and Lambda@Edge concurrency, CloudFront distributions, and SES sending before launch. The template reserves five application Lambda executions; increase the regional quota and the stack setting together if needed. Request SES production sending access and verify the sending address/domain in the same SES region. Configure domain authentication (DKIM, SPF, and DMARC) and keep within the account's sending limits.
- Create the required SSM `SecureString` parameters under a dedicated prefix and a customer-managed KMS key. The KMS key policy must permit the Lambda execution role's narrowly scoped decrypt use through SSM. Use short-lived/role-based deployment credentials; runtime credentials come from the Lambda execution role.
- Create the Neon PostgreSQL project/database and choose a TLS endpoint/pooling mode compatible with SQLAlchemy transactions. Store its URL only in SSM, confirm capacity and restore points, and use the controlled migration/recovery procedure below.
- The CloudFront default hostname and managed certificate need no custom DNS. For a custom hostname, provision an ACM certificate in `us-east-1`, configure the CloudFront alternate domain, update Route 53 or external DNS, and set `PublicBaseUrl` to that HTTPS hostname; those steps are not in the included template.
- Configure an approved notification destination for CloudWatch alarms. It is intentionally not created or attached by these templates.

### Database recovery and release operations

Use Neon PostgreSQL as the only production database; never set Lambda's database path to SQLite. Prefer Neon's pooled TLS endpoint when its pooling mode is compatible with the app's short transactions, and validate concurrent order-capacity and rate-limit operations on a disposable Neon branch. Do not assume the local PostgreSQL integration results prove Neon behavior. Do not run schema changes automatically on Lambda startup.

Before migration, record the Neon branch/database identity and schema revision, take a provider-supported restore point/branch or verified logical backup, and test restore to a separate database. Run `db-upgrade` once from a controlled release task. Afterward verify Alembic revision, constraints/indexes, student/order/item/rating/settings/audit/MFA counts and checksums, login, order placement/idempotency, concurrent capacity, and admin MFA. For recovery, restore or branch to a new database, validate the same invariants and application smoke tests, then change the production secret only with explicit approval. Keep the previous database and key backups intact until recovery has been independently verified.

### Deployment rollback

Keep the previous immutable ECR image URI, CloudFormation template/parameters, and published Lambda@Edge version for each release. If a stack update fails, review the CloudFormation rollback events; for a runtime regression, update the stack to the prior image URI and, if changed, the prior edge-function version, then wait for CloudFront distribution deployment and repeat health and application smoke checks. Do not blindly downgrade the database schema with the application: restore a verified backup to a separate Neon database/branch, validate it, and switch the database secret only with explicit approval. Retain the previous image, database restore point, and required encryption keys until recovery is verified.

### Cost assumptions

The templates use CloudFront `PriceClass_100`, a 512 MB Lambda, reserved concurrency 5, one database connection per execution environment, private S3, ECR image scanning, Parameter Store standard parameters, and 30-day CloudWatch retention. Cost depends on region, traffic, transfer, image storage, log volume, Lambda duration, SES volume, and Neon compute/storage/backup plan. A rough low-volume planning case (100,000 dynamic requests/month, 0.5 s at 512 MB, 10 GB CloudFront egress, 1 GB S3, one small ECR image, 100,000 SES messages, and a 0.25-CU Neon compute active 100–730 hours) yields approximately:

| Service | Planning estimate/month | Main variable |
|---|---:|---|
| Lambda | about $0.50 before free-tier credits | execution duration, memory, requests |
| Lambda@Edge | about $0.10–$1 | origin request count and body-hash duration |
| CloudFront | about $1–$10 | egress region and request volume |
| ECR | about $0.10–$1 | image storage and scans |
| S3 | under $1 at this storage/request level | storage, versions, requests |
| SES | about $16 at the current $0.16/1,000-message Essentials rate | message volume and attachments |
| Parameter Store | $0 for standard parameters | advanced parameters/API throughput |
| KMS | about $1 per customer-managed key/month, plus API usage | key count and request volume |
| CloudWatch | about $1–$10 | ingestion, retention, alarms |
| Neon PostgreSQL | about $4–$22 for the stated 0.25-CU/5-GB range on Launch; higher for an SLA/Scale plan | compute hours, storage, restore history |

At these assumptions, budget roughly **$24–$65/month**, excluding taxes, custom domains, optional backup/restore storage, and traffic spikes. This is a conservative on-demand estimate, not a quote. No AWS free-tier or credits are subtracted; account-specific free allowances are conditional and not guaranteed. Rates were checked 2026-12-25 and may change: [Lambda](https://aws.amazon.com/lambda/pricing/), [CloudFront](https://aws.amazon.com/cloudfront/pricing/pay-as-you-go/), [ECR](https://aws.amazon.com/ecr/pricing/), [S3](https://aws.amazon.com/s3/pricing/), [SES](https://aws.amazon.com/ses/pricing/), [Systems Manager](https://aws.amazon.com/systems-manager/pricing/), [KMS](https://aws.amazon.com/kms/pricing/), [CloudWatch](https://aws.amazon.com/cloudwatch/pricing/), and [Neon](https://neon.com/pricing). Use the AWS Pricing Calculator and current Neon pricing for the chosen region, retention, availability, and traffic before approval. Set budgets and billing alerts; no paid resources have been created for this preparation.

For local development, copy `.env.example` to `.env`, set private values, then run `python app.py`. See [README.md](README.md) for installation and test instructions.
