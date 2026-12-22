package dev.certforge.server.session;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.Base64;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;

import dev.certforge.server.signing.ErrorCode;
import dev.certforge.server.signing.PadesSigner;
import dev.certforge.server.signing.SigningException;

public class SessionStore {

    public record Created(String sessionId, String browserToken, Instant expiresAt) {
    }

    private record Entry(String clientId, Session session, byte[] tokenHash, Instant removeAt) {
    }

    private final Map<String, Entry> entries = new ConcurrentHashMap<>();
    private final SecureRandom random = new SecureRandom();
    private final PadesSigner signer;
    private final Clock clock;

    public SessionStore(PadesSigner signer, Clock clock) {
        this.signer = signer;
        this.clock = clock;
    }

    public Created create(String clientId, String documentName, byte[] pdf) {
        purge();
        var session = new Session(signer, clock, documentName, pdf);
        byte[] secret = new byte[32];
        random.nextBytes(secret);
        String token = Base64.getUrlEncoder().withoutPadding().encodeToString(secret);
        String id = UUID.randomUUID().toString();
        Instant expiresAt = clock.instant().plus(Duration.ofMinutes(10));
        entries.put(id, new Entry(clientId, session, hash(token), expiresAt.plus(Duration.ofHours(1))));
        return new Created(id, token, expiresAt);
    }

    public Session get(String sessionId, String browserToken) {
        purge();
        Entry entry = entries.get(sessionId);
        if (entry == null) {
            throw new SigningException(ErrorCode.SESSION_NOT_FOUND);
        }
        if (browserToken == null || !MessageDigest.isEqual(entry.tokenHash(), hash(browserToken))) {
            throw new SigningException(ErrorCode.UNAUTHORIZED);
        }
        return entry.session();
    }

    private void purge() {
        Instant now = clock.instant();
        entries.values().removeIf(e -> !now.isBefore(e.removeAt()));
    }

    private static byte[] hash(String token) {
        try {
            return MessageDigest.getInstance("SHA-256").digest(token.getBytes(StandardCharsets.UTF_8));
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }
}