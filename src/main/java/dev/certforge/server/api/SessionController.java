package dev.certforge.server.api;

import java.io.IOException;
import java.time.Duration;
import java.util.Arrays;
import java.util.List;

import dev.certforge.server.cert.ChainValidator;
import dev.certforge.server.signing.PdfInspector;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.multipart.MultipartFile;
import dev.certforge.server.auth.ClientRegistry;
import dev.certforge.server.session.Session;
import dev.certforge.server.session.SessionStore;
import dev.certforge.server.signing.ErrorCode;
import dev.certforge.server.signing.SigningException;
import eu.europa.esig.dss.model.x509.CertificateToken;
import eu.europa.esig.dss.spi.DSSUtils;

@RestController
@RequestMapping("/api/v1/sessions")
class SessionController {

    record PrepareRequest(byte[] certificate) {
    }

    record PrepareResponse(String hashFunction, byte[] hash, String documentName) {
    }

    record CompleteRequest(byte[] signature) {
    }

    record CompleteResponse(String status) {
    }

    private final SessionStore store;
    private final ClientRegistry clients;
    private final PdfInspector inspector;
    private final RateLimiter limiter;
    private final ChainValidator chainValidator;
    private final int clientSessionsPerMinute;
    private final int sessionAttempts;

    SessionController(
            SessionStore store,
            ClientRegistry clients,
            PdfInspector inspector,
            RateLimiter limiter,
            ChainValidator chainValidator,
            @Value("${certforge.rate-limit.client-sessions-per-minute:60}") int clientSessionsPerMinute,
            @Value("${certforge.rate-limit.session-attempts:30}") int sessionAttempts
    ) {
        this.store = store;
        this.clients = clients;
        this.inspector = inspector;
        this.limiter = limiter;
        this.chainValidator = chainValidator;
        this.clientSessionsPerMinute = clientSessionsPerMinute;
        this.sessionAttempts = sessionAttempts;
    }

    @PostMapping(consumes = MediaType.MULTIPART_FORM_DATA_VALUE)
    @ResponseStatus(HttpStatus.CREATED)
    SessionStore.Created create(@RequestHeader(name = "Authorization", required = false) String authorization,
                                @RequestParam MultipartFile file, @RequestParam String documentName) throws IOException {
        var client = clients.authenticate(authorization);
        limiter.check("client:" + client.id(), clientSessionsPerMinute, Duration.ofMinutes(1));
        return store.create(client.id(), client.allowedOrigins(), documentName, inspector.read(file));
    }

    @PostMapping("/{id}/prepare")
    PrepareResponse prepare(
            @PathVariable String id,
            @RequestHeader(name = "Authorization", required = false) String authorization,
            @RequestHeader(name = "Origin", required = false) String origin,
            @RequestBody PrepareRequest request
    ) {
        limiter.check("session:" + id, sessionAttempts, Duration.ofMinutes(15));
        Session session = store.get(id, bearer(authorization), origin, true);
        var certificate = certificate(request.certificate());
        var chain = chainValidator.validate(certificate);
        byte[] hash = session.prepare(certificate, chain);
        return new PrepareResponse("SHA-256", hash, session.documentName());
    }

    @PostMapping("/{id}/complete")
    CompleteResponse complete(
            @PathVariable String id,
            @RequestHeader(name = "Authorization", required = false) String authorization,
            @RequestHeader(name = "Origin", required = false) String origin,
            @RequestBody CompleteRequest request
    ) {
        limiter.check("session:" + id, sessionAttempts, Duration.ofMinutes(15));
        Session session = store.get(id, bearer(authorization), origin, true);
        if (request.signature() == null) {
            throw new SigningException(ErrorCode.BAD_REQUEST);
        }
        session.complete(request.signature());
        return new CompleteResponse("SIGNED");
    }

    @GetMapping(path = "/{id}/document", produces = MediaType.APPLICATION_PDF_VALUE)
    byte[] document(@PathVariable String id,
                    @RequestHeader(name = "Authorization", required = false) String authorization,
                    @RequestHeader(name = "Origin", required = false) String origin) {
        String credential = bearer(authorization);
        if (credential != null && credential.contains(".")) {      // API keys contain a dot, browser tokens never do
            var client = clients.authenticate(authorization);
            return store.getForClient(id, client.id()).signedDocument();
        }
        return store.get(id, credential, origin, false).signedDocument();
    }

    private static String bearer(String authorization) {
        return authorization != null && authorization.startsWith("Bearer ")
                ? authorization.substring(7).trim() : null;
    }

    private static CertificateToken certificate(byte[] der) {
        try {
            return DSSUtils.loadCertificate(der);
        } catch (RuntimeException e) {
            throw new SigningException(ErrorCode.BAD_REQUEST);
        }
    }
}