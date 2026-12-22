# Protocol

The contract shared by the server, the web page, the browser extension, and the agent. Both repositories test against
this document.

Status as of 2026-12-21. Sections 2 to 4 describe behaviour that exists today in the agent and extension. Section 5 is a
**draft** until Phase 2 of the server.

## 1. Layers

```
server ◀──HTTPS──▶ page ◀──postMessage──▶ content script ◀─▶ service worker ◀──native messaging──▶ agent ──▶ token
```

| Layer                     | Trusted for                                                | Not trusted for                                   |
|---------------------------|------------------------------------------------------------|---------------------------------------------------|
| Browser (`sender.origin`) | Which site sent the request                                |                                                   |
| Extension service worker  | Building the message to the agent, enforcing the allowlist |                                                   |
| Page                      |                                                            | Anything it claims, including its own origin      |
| Agent                     | Enforcing the user's consent, PIN rules, and token checks  | The digest's meaning (it cannot see the document) |
| Server                    | Choosing the digest and the document                       |                                                   |

The agent shows the **origin set by the browser** in its confirmation dialog, never a value from the page.

## 2. Agent messages (native messaging)

Each message is a 4-byte length in the machine's native byte order, then that many bytes of UTF-8 JSON. The agent
rejects messages over 64 KB and any field it does not know.

Every request has an `id` (string) that the reply returns unchanged. Every reply has `ok`. Failures are
`{ "id": "...", "ok": false, "error": "CODE" }`.

### `status`

```json
{
  "id": "1",
  "command": "status"
}
{
  "id": "1",
  "ok": true,
  "agentVersion": "1.0",
  "protocolVersion": 1
}
```

### `getSigningCertificate`

Shows a certificate picker. Needs no PIN.

```json
{
  "id": "2",
  "command": "getSigningCertificate",
  "origin": "https://app.example.com"
}
{
  "id": "2",
  "ok": true,
  "certificate": "<base64 DER>",
  "hashFunctions": [
    "SHA-256"
  ]
}
```

Only the end-entity certificate is returned. The agent does not send the chain.

### `sign`

```json
{
  "id": "3",
  "command": "sign",
  "origin": "https://app.example.com",
  "certificate": "<base64 DER, as returned by getSigningCertificate>",
  "hashFunction": "SHA-256",
  "hash": "<base64, exactly 32 bytes>",
  "documentName": "contract.pdf"
}
{
  "id": "3",
  "ok": true,
  "signature": "<base64>"
}
```

The agent finds the requested certificate on the connected tokens by comparing the full encoded bytes. It then shows a
confirmation dialog (site, document name, short digest), and only after the user agrees asks for the PIN.

### Agent error codes

| Code                    | Meaning                                                 | What a page should do                                           |
|-------------------------|---------------------------------------------------------|-----------------------------------------------------------------|
| `BAD_REQUEST`           | Malformed JSON, unknown field, missing or invalid value | A bug in the caller. Do not retry                               |
| `UNKNOWN_COMMAND`       | The command is not one of the three above               | A bug in the caller                                             |
| `NO_CERTIFICATE`        | No certificates found on any token                      | Ask the user to connect their token                             |
| `USER_CANCELLED`        | The user closed a dialog, or a dialog timed out         | Let the user try again                                          |
| `CERTIFICATE_NOT_FOUND` | The certificate is not on any connected token           | Ask the user to reconnect the same token, then start again      |
| `TOKEN_CHANGED`         | The token in the slot is different from the one chosen  | Start again from certificate selection                          |
| `TOKEN_UNAVAILABLE`     | The token could not be read or verified                 | Ask the user to reconnect it                                    |
| `PIN_LOCKED`            | The token's PIN is locked                               | Direct the user to their token issuer                           |
| `WRONG_PIN`             | The PIN was rejected                                    | Let the user try again, with a warning about remaining attempts |
| `BUSY`                  | Another signing is in progress on this machine          | Wait a moment and try again                                     |
| `INTERNAL_ERROR`        | An unexpected failure in the agent                      | Show a generic error. Details are in the agent's log            |
| `HTTPS_REQUIRED`        | 400                                                     | The request did not use HTTPS                                   |
| `INTERNAL_ERROR`       | 500  | Unexpected server fault                                            |

Codes are fixed text. They never contain input from the caller.

## 3. Page to extension (postMessage)

The page posts to its own window. The content script relays and answers on the same window.

```js
window.postMessage({type: "certforge-request", id: "n", request: {id: "n", command: "...", ...}}, location.origin);
// reply:
{
    type: "certforge-response", id
:
    "n", response
:
    {
        id: "...", ok
    :
        true | false,
    ...
    }
}
```

The page may send `origin`, but the extension **ignores it** and uses the browser's `sender.origin`. Only `id`,
`command`, and the fields each command needs are forwarded.

### Extension error codes

| Code                    | Meaning                                                                        |
|-------------------------|--------------------------------------------------------------------------------|
| `FORBIDDEN`             | The message did not come from this extension's content script in the top frame |
| `ORIGIN_NOT_ALLOWED`    | The site is not on the extension's allowlist                                   |
| `UNKNOWN_COMMAND`       | Not one of `status`, `getSigningCertificate`, `sign`                           |
| `AGENT_UNAVAILABLE`     | The agent could not be started or did not answer                               |
| `EXTENSION_UNAVAILABLE` | The content script could not reach the extension                               |

## 4. Signature semantics

- `hash` is the base64 of **SHA-256 over the DTBS**, the bytes DSS returns from `getDataToSign` (the signed attributes).
- `signature` is the base64 of the raw signature bytes produced by the token. For RSA this is PKCS#1 v1.5 over a SHA-256
  DigestInfo, which equals an ordinary `SHA256withRSA` signature over the DTBS. The server uses
  `SignatureAlgorithm.RSA_SHA256`.
- **ECDSA is not specified.** The raw-versus-DER format has not been tested with a real token. The server must reject
  ECDSA certificates until that is done (SRV-11).
- Only SHA-256 is accepted. Allowing another algorithm is a deliberate protocol change.

## 5. Server API (draft)

All requests are JSON over HTTPS. Errors use `{ "error": "CODE", "message": "..." }` with an appropriate HTTP status.
Codes below are proposals.

### Create a session (backend, API key)

```
POST /api/v1/sessions          multipart: file (PDF), documentName
→ 201 { "sessionId": "...", "browserToken": "...", "expiresAt": "..." }
```

### Prepare (page, browser token)

```
POST /api/v1/sessions/{id}/prepare     { "certificate": "<base64 DER>" }
→ 200 { "hashFunction": "SHA-256", "hash": "<base64>", "documentName": "..." }
```

The page passes `hash` and `documentName` to the agent's `sign` command, together with the same `certificate`.

### Complete (page, browser token)

```
POST /api/v1/sessions/{id}/complete    { "signature": "<base64>" }
→ 200 { "status": "SIGNED" }
```

### Download (backend or page)

```
GET /api/v1/sessions/{id}/document
→ 200 application/pdf
```

### Server error codes (proposed)

| Code                   | HTTP | Meaning                                                            |
|------------------------|------|--------------------------------------------------------------------|
| `SESSION_NOT_FOUND`    | 404  | Unknown session                                                    |
| `SESSION_EXPIRED`      | 410  | The session ended                                                  |
| `INVALID_STATE`        | 409  | The step is not allowed in the session's current state             |
| `CERTIFICATE_REJECTED` | 422  | Chain, validity, key usage, or revocation check failed             |
| `UNSUPPORTED_KEY`      | 422  | The key type is not supported (for example ECDSA, until SRV-11)    |
| `SIGNATURE_INVALID`    | 422  | The signature does not verify for this certificate and digest      |
| `UNAUTHORIZED`         | 401  | Missing or invalid API key or browser token                        |
| `ORIGIN_NOT_ALLOWED`   | 403  | The calling site is not allowed for this client                    |
| `RATE_LIMITED`         | 429  | Too many requests                                                  |
| `BAD_REQUEST`          | 400  | The server could not parse your request due to a client-side error |

## 6. Timing

| Limit                                                               | Value             | Where                                     |
|---------------------------------------------------------------------|-------------------|-------------------------------------------|
| Decision dialogs (picker, confirmation, final-attempt warning, PIN) | 90 s each         | Agent                                     |
| Error dialogs                                                       | 15 s              | Agent                                     |
| Waiting for another signing on the same machine                     | 10 s, then `BUSY` | Agent                                     |
| One request through the extension                                   | under 5 minutes   | Chrome limit on extension service workers |
| Page timeout for one agent request                                  | at least 330 s    | Page                                      |
| Session lifetime                                                    | about 10 minutes  | Server                                    |

The longest `sign` path is confirmation, then the final-attempt warning, then the PIN, then an error dialog: 90 + 90 +
90 + 15 = 285 seconds, just under Chrome's limit. Do not raise the dialog timeouts without checking this sum.

## 7. Changing this document

- `protocolVersion` in the agent's `status` reply is `1`. Adding an optional field or a new command is compatible.
  Renaming, removing, or changing the meaning of anything is a new version.
- A change to an error code needs a matching change and test in both repositories, in the same release.
