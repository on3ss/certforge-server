# Production checklist: server

Status as of 2026-12-21. Tick an item (`[x]`) in the same commit that completes it, and mention its ID (for example
`SRV-6`) in the commit message or pull request.

Items marked **blocker** must be done before any release to real users.

---

## Foundation

- [x] **SRV-1** `./mvnw verify` passes locally and in CI on every push.
- [x] **SRV-2** Only the health endpoint is exposed by Actuator, and error responses never include messages or stack
  traces.
- [x] **SRV-3** (blocker) No keys, certificates with private keys, or credentials in git. `.gitignore` blocks `*.p12`,
  `*.pfx`, `*.jks`, `*.pem`, `*.key`, `.env` and local property files.
- [x] **SRV-4** Dependency vulnerability scanning in CI, with pinned versions and an SBOM.
- [x] **SRV-5** The DSS version equals the agent's.

## Crypto core

- [ ] **SRV-6** `PadesSigner.prepare()` and `complete()` work with a software key, and DSS reports the finished PDF as
  `TOTAL_PASSED`.
- [x] **SRV-7** The signing date, certificate and chain are stored at prepare and reused at complete.
- [ ] **SRV-8** (blocker) The signature is verified against the certificate's public key and the DTBS bytes before
  `signDocument` is called.
- [ ] **SRV-9** A tampered digest or a signature from another key is rejected, with tests.
- [x] **SRV-10** RSA is tested end to end with the real agent and a SoftHSM2 token.
- [x] **SRV-11** ECDSA is either proven with a real token (raw versus DER format) or rejected with a clear error.
- [ ] **SRV-12** Edge-case PDFs are handled: already signed, encrypted, malformed, very large, many pages.

## Sessions and API

- [x] **SRV-13** The session state machine has a test for every allowed and every refused transition.
- [x] **SRV-14** Sessions expire (about 10 minutes) and an expired session cannot be used.
- [x] **SRV-15** Each step runs once. A repeated `complete` returns the same result and never signs twice.
- [x] **SRV-16** Error codes match `PROTOCOL.md`, with a test that fails if they drift.
- [ ] **SRV-17** A scripted run through create, prepare, complete and download works with the real agent.

## Security

- [x] **SRV-18** (blocker) Per-client API keys, stored hashed, with rotation.
- [x] **SRV-19** (blocker) HTTPS only. Session tokens are short-lived, single-session and bound to the allowed origin.
  The origin allowlist drives CORS.
- [x] **SRV-20** Rate limits and request timeouts.
- [x] **SRV-21** Upload limits: size, PDF type check, page count, and memory limits for PDF processing.
- [x] **SRV-22** Logs never contain document contents, digests, or personal data from certificates.

## Trust and validation

- [x] **SRV-23** (blocker) The certificate chain is built and verified against configured trust anchors.
- [x] **SRV-24** Key-usage and certificate-policy checks (for example digital signature or non-repudiation).
- [x] **SRV-25** Revocation (OCSP or CRL) is checked at prepare time, with a defined behaviour when the responder is
  unreachable (untested against a live responder.).
- [x] **SRV-26** The finished PDF is validated before it is delivered.
- [x] **SRV-27** Time handling is defined: the server's clock source, and tolerance for clock drift.

## Persistence and audit

- [ ] **SRV-28** PostgreSQL with Flyway migrations.
- [ ] **SRV-29** Document storage with a retention and deletion policy.
- [ ] **SRV-30** Audit trail: who, which session, when, which certificate, outcome. No document content.
- [ ] **SRV-31** A job expires and cleans up old sessions and documents.
- [ ] **SRV-32** A restart in the middle of a session loses nothing or fails cleanly.

## Higher signature levels

- [ ] **SRV-33** Timestamp authority configured; PAdES-B-T supported.
- [ ] **SRV-34** PAdES-B-LT and B-LTA, with a plan for long-term validation data.
- [ ] **SRV-35** Visible signatures (page, position, appearance).

## Operations

- [ ] **SRV-36** TLS termination and certificates managed.
- [ ] **SRV-37** Per-environment configuration with no secrets in the repository.
- [ ] **SRV-38** Metrics and alerts: failure rates, latency, expired sessions.
- [ ] **SRV-39** Backups and a tested restore.
- [ ] **SRV-40** Graceful shutdown and a repeatable deployment.

## Decisions and legal

- [ ] **SRV-41** (blocker) A qualified person confirms the signatures meet the legal requirements for the intended use.
- [ ] **SRV-42** Decide who uploads documents (customer backend or browser) and record it in `PLAN.md`.
- [ ] **SRV-43** Decide who may use the extension (enterprise policy, fetched list, or any HTTPS site with user
  confirmation). This also changes the agent.
- [ ] **SRV-44** Confirm the trust anchor list (CCA India roots and licensed CAs).

## Shared with the agent

- [ ] **SRV-45** `PROTOCOL.md` is identical in intent to the agent's behaviour, with tests on both sides for every error
  code.
