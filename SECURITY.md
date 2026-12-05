# Security Policy

## Campus Eats — Security Policy

Campus Eats takes the security and privacy of its users seriously. This document explains how to report security vulnerabilities and the security practices expected when using or contributing to this project.

## Supported Versions

Security fixes are intended for the latest version available on the `main` branch.

| Version | Security Support |
|---|---|
| Latest (`main`) | Supported |
| Older versions | Not guaranteed |

## Reporting a Vulnerability

If you discover a potential security vulnerability in Campus Eats, please report it responsibly.

**How to report:**

1. Visit the Campus Eats GitHub repository.
2. Use GitHub's private vulnerability reporting feature under the repository's Security tab, if enabled.
3. If private reporting is unavailable, contact the repository maintainer privately through their GitHub profile.
4. Do not disclose the vulnerability publicly before the maintainer has had an opportunity to investigate it.

**Please include:**
- A clear description of the vulnerability.
- The affected component or file, if known.
- Steps to reproduce the issue.
- The potential security impact.
- Any suggested mitigation, if available.

Do not include real passwords, access tokens, personal information, or other sensitive data in your report.

## Security Best Practices

Campus Eats follows these security practices:

### 1. Authentication and Password Security
- User passwords should be stored using secure password hashing.
- Authentication should be required before accessing protected student features.
- Administrative access must use separate administrator credentials.
- Legacy plaintext passwords should be migrated securely.

### 2. Environment Variables and Secrets
- Store sensitive configuration in environment variables.
- Never commit `.env` files, passwords, API keys, or secret keys.
- Use a strong, unique `SECRET_KEY`.
- Keep `.env.example` free of actual credentials.

### 3. Application Security
- Protect state-changing requests against Cross-Site Request Forgery (CSRF).
- Escape user-provided content before rendering it in HTML.
- Validate user input on the server.
- Calculate order totals on the server rather than trusting client-side values.
- Keep Flask debug mode disabled in production.

### 4. Session Security
- Protect authenticated user sessions.
- Use secure session cookie settings when deploying over HTTPS.
- Prevent unauthorized access to student and administrator functionality.

### 5. Database Security
- Protect the application database from unauthorized access.
- Maintain backups before database migrations and deployment updates.
- Avoid committing databases containing real user information.
- Never expose sensitive database records publicly.

### 6. Dependency Security
- Keep Python dependencies reasonably up to date.
- Review dependency updates for known security vulnerabilities.
- Remove unused packages when appropriate.

## Responsible Disclosure

Security researchers and contributors are requested to:

- Avoid accessing or modifying other users' information.
- Avoid disrupting application availability.
- Avoid testing against real user accounts without authorization.
- Give the maintainer reasonable time to investigate and address reported vulnerabilities.

## Scope

This policy covers the Campus Eats source code, authentication functionality, administrative features, ordering system, database interactions, and related application components.

## Disclaimer

Campus Eats is an actively developed project. Although security measures are implemented, no application can be guaranteed completely secure.

Users should avoid submitting sensitive personal or financial information unless appropriate protections have been independently verified.

---

**Project:** Campus Eats  
**Repository:** Govind-ece/pre-order  
**Maintainer:** Govind Joshi  
**Last Updated:** December 2026
