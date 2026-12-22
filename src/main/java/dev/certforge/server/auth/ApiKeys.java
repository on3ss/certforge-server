package dev.certforge.server.auth;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.util.Base64;
import java.util.HexFormat;

public final class ApiKeys {

    public record Generated(String key, String hash) {
    }

    private ApiKeys() {
    }

    public static Generated generate(String clientId) {
        if (!clientId.matches("[a-z0-9-]+")) {
            throw new IllegalArgumentException("Client id: lowercase letters, digits and '-' only");
        }
        byte[] secret = new byte[32];
        new SecureRandom().nextBytes(secret);
        String key = clientId + "." + Base64.getUrlEncoder().withoutPadding().encodeToString(secret);
        return new Generated(key, hash(key));
    }

    public static String hash(String key) {
        return HexFormat.of().formatHex(hashBytes(key));
    }

    static byte[] hashBytes(String key) {
        try {
            return MessageDigest.getInstance("SHA-256").digest(key.getBytes(StandardCharsets.UTF_8));
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }

    public static void main(String[] args) {
        var generated = generate(args[0]);
        System.out.println("API key (give to the client, shown once): " + generated.key());
        System.out.println("Hash (put in configuration):              " + generated.hash());
    }
}