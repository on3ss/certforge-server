package dev.certforge.server.session;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.security.MessageDigest;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.Date;
import java.util.List;

import dev.certforge.server.signing.ErrorCode;
import dev.certforge.server.signing.PadesSigner;
import dev.certforge.server.signing.SigningException;
import eu.europa.esig.dss.model.x509.CertificateToken;

public class Session {

    public enum State {CREATED, PREPARED, SIGNED}

    private final PadesSigner signer;
    private final Clock clock;
    private final Instant expiresAt;
    private final String documentName;
    private final byte[] pdf;

    private State state = State.CREATED;
    private PadesSigner.Prepared prepared;
    private byte[] signature;
    private byte[] signedPdf;

    public Session(PadesSigner signer, Clock clock, String documentName, byte[] pdf) {
        if (documentName == null || documentName.isBlank() || documentName.length() > 255) {
            throw new SigningException(ErrorCode.BAD_REQUEST);
        }
        this.signer = signer;
        this.clock = clock;
        this.expiresAt = clock.instant().plus(Duration.ofMinutes(10));
        this.documentName = documentName;
        this.pdf = pdf.clone();
    }

    public synchronized byte[] prepare(CertificateToken certificate, List<CertificateToken> chain) {
        requireNotExpired();
        if (state == State.SIGNED) {
            throw new SigningException(ErrorCode.INVALID_STATE);
        }
        prepared = signer.prepare(pdf, certificate, chain, Date.from(clock.instant()));
        state = State.PREPARED;
        return prepared.digest().clone();
    }

    public synchronized void complete(byte[] candidate) {
        if (state == State.SIGNED) {
            if (MessageDigest.isEqual(signature, candidate)) return;   // safe repeat
            throw new SigningException(ErrorCode.INVALID_STATE);
        }
        requireNotExpired();
        if (state != State.PREPARED) {
            throw new SigningException(ErrorCode.INVALID_STATE);
        }
        try {
            signedPdf = signer.complete(pdf, prepared, candidate);
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
        signature = candidate.clone();
        state = State.SIGNED;
    }

    public synchronized byte[] signedDocument() {
        if (state != State.SIGNED) {
            requireNotExpired();
            throw new SigningException(ErrorCode.INVALID_STATE);
        }
        return signedPdf.clone();
    }

    public String documentName() {
        return documentName;
    }

    private void requireNotExpired() {
        if (!clock.instant().isBefore(expiresAt)) {
            throw new SigningException(ErrorCode.SESSION_EXPIRED);
        }
    }
}