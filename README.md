# CertForge Server

Prepares and assembles PAdES signatures for documents signed with a user's hardware token.

**The server never sees a private key.** It builds a digest, the CertForge agent signs that digest on the user's token, and the server assembles the final PDF.

```
customer backend ──PDF──▶ CertForge Server ◀── prepare / complete ── web page
                                                                       │
                                                       browser extension ──▶ agent ──▶ USB token
```

The agent and browser extension live in a separate repository: [`on3ss/certforge-agent`](https://github.com/on3ss/certforge-agent).

## Status

Phase 0 (project skeleton) in progress. See [`docs/PLAN.md`](docs/PLAN.md) for the phases and [`docs/CHECKLIST.md`](docs/CHECKLIST.md) for what is done.

## Requirements

- Java 25
- Nothing else for now. The Maven wrapper downloads Maven, and a database arrives in Phase 5.

## Quick start

```bash
./mvnw verify                 # build and run the tests
./mvnw spring-boot:run        # start the server on port 8080
```

On Windows, use `.\mvnw.cmd` instead of `./mvnw`.

Check that it is running:

```
http://localhost:8080/actuator/health
```

## Documentation

| Document | What it covers |
|---|---|
| [`docs/PLAN.md`](docs/PLAN.md) | How signing works, the API, the phases of work |
| [`docs/CHECKLIST.md`](docs/CHECKLIST.md) | What must be done before release. Tick items in the same commit that completes them |
| [`docs/PROTOCOL.md`](docs/PROTOCOL.md) | The contract shared with the agent and extension: messages, error codes, digest rules |

## Rules for contributors

- **Never commit keys, certificates with private keys, or credentials.** `.gitignore` blocks the common file types, but check before you push.
- Keep the DSS version equal to the agent's (`dss.version` in `pom.xml`).
- Error codes are part of the protocol. Do not rename one without updating `docs/PROTOCOL.md` and the agent.
- A change that touches signing needs a test that validates the resulting PDF with DSS, not only a test that checks the code ran.
