# CertForge Server: implementation plan

Status as of 2026-12-21. This plan covers the server only. The agent and extension are in `on3ss/certforge-agent`.

## 1. What the server does

The server holds the document and builds the signature container. The user's private key stays on their hardware token and is used only by the agent on the user's machine.

```
customer backend ──PDF──▶ server ◀── prepare / complete ── page ──▶ extension ──▶ agent ──▶ token
```

The core is the two-step API of the EU DSS library:

```java
PAdESSignatureParameters p = new PAdESSignatureParameters();
p.setSignatureLevel(SignatureLevel.PAdES_BASELINE_B);
p.setDigestAlgorithm(DigestAlgorithm.SHA256);
p.setSigningCertificate(new CertificateToken(cert));
p.setCertificateChain(chain);
p.bLevel().setSigningDate(signingDate);      // fixed, and stored with the session

// Step 1: prepare
ToBeSigned dtbs = service.getDataToSign(pdf, p);
byte[] digest = DSSUtils.digest(DigestAlgorithm.SHA256, dtbs.getBytes());   // sent to the agent

// Step 2: complete
SignatureValue sv = new SignatureValue(SignatureAlgorithm.RSA_SHA256, signatureBytes);
DSSDocument signed = service.signDocument(pdf, p, sv);
```

Three things in this flow cause most of the real bugs:

1. **Both calls need identical parameters.** The signing date, certificate and chain are stored with the session at step 1 and reused at step 2, or the signature will not match.
2. **Verify before assembling.** The returned signature is checked against the certificate's public key and the DTBS bytes before `signDocument` is called. Otherwise a bad signature becomes a broken PDF.
3. **The agent does not send the chain.** `getSigningCertificate` returns only the end certificate, so the server builds the chain from configured intermediates and AIA fetching.

## 2. Decisions

| Decision | Choice | Status |
|---|---|---|
| Framework | Spring Boot 4.2.x, Java 25, Maven wrapper | Decided |
| Signing library | EU DSS, the same version as the agent | Decided |
| Repository | `certforge-server`, separate from the agent | Decided |
| First format | PAdES-B-B, invisible signature | Decided |
| First key type | RSA. ECDSA needs a signature-format check (raw versus DER) before it is allowed | Decided |
| Storage | In-memory plus a folder at first, PostgreSQL in Phase 5 | Decided |
| Who uploads documents | The customer's backend uploads and the browser gets a session token | **Open** (see section 8) |
| Who may use the extension | Not yet decided | **Open** (see section 8) |
| Trust anchors | CCA India roots and licensed CA intermediates, list to be confirmed | **Open** (see section 8) |

## 3. API (draft until Phase 2)

| Endpoint | Caller | Purpose |
|---|---|---|
| `POST /api/v1/sessions` | customer backend, API key | Upload a PDF. Returns a session ID and a short-lived browser token |
| `POST /api/v1/sessions/{id}/prepare` | page, session token | Send the certificate. Returns the digest to sign |
| `POST /api/v1/sessions/{id}/complete` | page, session token | Send the signature. The server builds the PDF |
| `GET /api/v1/sessions/{id}/document` | backend or page | Download the signed PDF |
| `POST /api/v1/verify` | backend | Validate any signed PDF |

Request and response shapes are in [`PROTOCOL.md`](PROTOCOL.md).

## 4. Session state machine

```
CREATED ──prepare──▶ PREPARED ──complete──▶ SIGNED
   │                    │
   └──────── FAILED / EXPIRED (from any non-final state)
```

- Each step is allowed only from the right state and runs once.
- A session expires about 10 minutes after creation.
- The browser token is single-session, bound to the allowed origin, and useless once the session ends.
- A repeated `complete` returns the same result and never signs twice.

## 5. Package layout

```
dev.certforge.server
  api/        controllers, request and response records, error mapping
  session/    state machine and its store (in-memory, later JPA)
  signing/    PadesSigner: prepare() and complete(), nothing else
  trust/      trust anchors, chain building, revocation, key-usage rules
  security/   API keys, origin allowlist, rate limits
  storage/    document store
```

`signing/` has no Spring dependencies, so it can be built and tested on its own. It is the layer to build first.

## 6. Phases

| Phase | Work | Done when |
|---|---|---|
| **0. Skeleton** | Spring Initializr project, `./mvnw verify` green, CI on every push, docs and checklist in place, no secrets in git | A fresh clone builds and tests in two commands |
| **1. Crypto core** | `PadesSigner` with a software test key standing in for the agent, output validated by DSS | A test produces a PDF that DSS reports as `TOTAL_PASSED` |
| **2. Sessions and REST** | State machine, the endpoints above, error codes from `PROTOCOL.md` | A scripted run goes create, prepare, complete, download |
| **3. Security** | Hashed API keys, origin allowlist for CORS and session tokens, rate limits, upload limits, request timeouts | SRV-18 to SRV-22 |
| **4. Trust** | Trust anchors from configuration, chain building, key-usage checks, revocation at prepare time, validation of the finished PDF | SRV-23 to SRV-27 |
| **5. Persistence** | PostgreSQL with Flyway migrations, document store, audit trail, expiry job | Restart-safe, SRV-28 to SRV-32 |
| **6. Higher levels** | Timestamp authority, then PAdES-B-T and LT, then visible signatures | SRV-33 to SRV-35 |
| **7. Web library** | A small JavaScript wrapper around the extension protocol | An end-to-end demo page |
| **8. Operations** | TLS, deployment, metrics, backups | SRV-36 to SRV-40 |

### Phase 1 in detail

Phase 1 is the one to protect. If the DSS two-step works with a software key, every later problem is about plumbing and not about cryptography.

The test simulates the agent: it signs the digest with a Java `Signature` using `NONEwithRSA` and a SHA-256 DigestInfo, which is what the agent's `signDigest` does. Then it checks:

1. The finished PDF validates with DSS.
2. Changing one byte of the digest makes validation fail.
3. A signature from a different key is rejected before the PDF is assembled.
4. A different signing date at `complete` is impossible, because the date comes from the session.

## 7. Keeping the repositories in step

[`PROTOCOL.md`](PROTOCOL.md) is the single description of the messages, error codes and digest rules. Both repositories test against it. The agent's host tests already check the error names. The server needs matching tests, or one side can rename `PIN_LOCKED` and nothing fails until a user hits it.

## 8. Open questions

1. **Who uploads documents?** Assumed: the customer's backend uploads, so the server controls the document name and the digest. Browser upload is simpler for customers but easier to abuse.
2. **Who may use the extension?** The extension's allowlist is static today, which does not scale to many customer domains. The options are enterprise policy, a list the extension fetches from the server, or allowing any HTTPS site and relying on the user's confirmation dialog. Each has different security properties, and the decision also changes the agent side.
3. **Which trust anchors?** For Indian DSCs this means the CCA India roots and the licensed CAs' intermediates. The exact list must be confirmed.
4. **Legal.** Someone qualified must confirm that these signatures meet the requirements for the intended use. Nothing in this plan settles that.

## 9. Risks

| Risk | Mitigation |
|---|---|
| Parameters differ between prepare and complete | Store the parameters in the session and reuse them. Test that the PDF validates |
| ECDSA signature format differs from what DSS expects | Reject ECDSA until a test with a real token proves the format |
| Chain cannot be built for some certificates | Configure intermediates explicitly and fetch from AIA. Fail with a clear error |
| Hostile PDFs attack the parser | Size and page limits, timeouts, keep PDFBox updated, run with limited memory |
| The agent cannot check that a digest matches the document name | The server issues the digest and name together. Residual risk: a page can mislabel what the user signs. The user's confirmation dialog shows the approved site |
| Session token stolen | Short life, single session, bound to the origin, HTTPS only |

## 10. Working rules

- Tick a checklist item in the same commit that completes it, and name its ID in the commit message.
- Every change to signing needs a test that validates the resulting PDF.
- Do not change an error code without updating `PROTOCOL.md` and the agent.

## Time

- The server's own clock (`Clock.systemUTC()`) is the only time source. The browser, the extension and the
  agent never supply a time.
- The signing time written into the PDF is fixed when `prepare` runs, and reused by `complete`. This is what
  makes the digest stable between the two steps.
- Certificate validity (and, once enabled, revocation) is checked once, at `prepare`, against that same clock,
  with no tolerance. A certificate that expires in the up-to-ten minutes before `complete` still signs
  correctly, because the signing time is the earlier one.
- Sessions live 10 minutes and are kept an hour more so late callers get `SESSION_EXPIRED`.
- Deployments must run NTP. A drifting server clock would mis-date signatures and misjudge certificate
  validity. Add an alert on clock skew with SRV-38.
- Signatures here are PAdES-B-B and carry an untrusted claimed signing time. Trusted time needs a timestamp
  authority (SRV-33).