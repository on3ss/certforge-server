package dev.certforge.server.api;

import java.io.IOException;
import java.util.Arrays;
import java.util.List;

import dev.certforge.server.auth.ClientRegistry;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.multipart.MultipartFile;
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

    SessionController(SessionStore store, ClientRegistry clients) {
        this.store = store;
        this.clients = clients;
    }

    @PostMapping(consumes = MediaType.MULTIPART_FORM_DATA_VALUE)
    @ResponseStatus(HttpStatus.CREATED)
    SessionStore.Created create(@RequestHeader(name = "Authorization", required = false) String authorization,
                                @RequestParam MultipartFile file, @RequestParam String documentName) throws IOException {
        var client = clients.authenticate(authorization);
        return store.create(client.id(), documentName, readPdf(file));
    }

    static byte[] readPdf(MultipartFile file) throws IOException {
        byte[] pdf = file.getBytes();
        if (pdf.length < 5 || !Arrays.equals(pdf, 0, 5, "%PDF-".getBytes(), 0, 5)) {
            throw new SigningException(ErrorCode.BAD_REQUEST);
        }
        return pdf;
    }

    @PostMapping("/{id}/prepare")
    PrepareResponse prepare(@PathVariable String id,
                            @RequestHeader(name = "Authorization", required = false) String authorization,
                            @RequestBody PrepareRequest request) {
        Session session = session(id, authorization);
        byte[] hash = session.prepare(certificate(request.certificate()), List.of());
        return new PrepareResponse("SHA-256", hash, session.documentName());
    }

    @PostMapping("/{id}/complete")
    CompleteResponse complete(@PathVariable String id,
                              @RequestHeader(name = "Authorization", required = false) String authorization,
                              @RequestBody CompleteRequest request) {
        Session session = session(id, authorization);
        if (request.signature() == null) {
            throw new SigningException(ErrorCode.BAD_REQUEST);
        }
        session.complete(request.signature());
        return new CompleteResponse("SIGNED");
    }

    @GetMapping(path = "/{id}/document", produces = MediaType.APPLICATION_PDF_VALUE)
    byte[] document(@PathVariable String id,
                    @RequestHeader(name = "Authorization", required = false) String authorization) {
        return session(id, authorization).signedDocument();
    }

    private Session session(String id, String authorization) {
        String token = authorization != null && authorization.startsWith("Bearer ")
                ? authorization.substring(7) : null;
        return store.get(id, token);
    }

    private static CertificateToken certificate(byte[] der) {
        try {
            return DSSUtils.loadCertificate(der);
        } catch (RuntimeException e) {
            throw new SigningException(ErrorCode.BAD_REQUEST);
        }
    }
}