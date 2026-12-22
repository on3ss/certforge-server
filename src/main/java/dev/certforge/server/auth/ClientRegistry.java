package dev.certforge.server.auth;

import java.security.MessageDigest;
import java.util.HashMap;
import java.util.HexFormat;
import java.util.Map;

import dev.certforge.server.signing.ErrorCode;
import dev.certforge.server.signing.SigningException;

public class ClientRegistry {

    private final Map<String, ClientProperties.Client> clients = new HashMap<>();

    public ClientRegistry(ClientProperties properties) {
        for (var client : properties.clients()) {
            if (client.id() == null || !client.id().matches("[a-z0-9-]+")) {
                throw new IllegalStateException("Invalid client id: " + client.id());
            }
            for (String hash : client.keyHashes()) {
                if (!hash.matches("[0-9a-f]{64}")) {
                    throw new IllegalStateException("Client " + client.id() + ": key hash must be 64 hex characters");
                }
            }
            if (clients.put(client.id(), client) != null) {
                throw new IllegalStateException("Duplicate client id: " + client.id());
            }
        }
    }

    /**
     * Accepts the Authorization header; returns the client or throws UNAUTHORIZED.
     */
    public ClientProperties.Client authenticate(String authorization) {
        if (authorization == null || !authorization.startsWith("Bearer ")) {
            throw new SigningException(ErrorCode.UNAUTHORIZED);
        }
        String key = authorization.substring(7).trim();
        int dot = key.indexOf('.');
        var client = dot > 0 ? clients.get(key.substring(0, dot)) : null;
        if (client == null) {
            throw new SigningException(ErrorCode.UNAUTHORIZED);
        }
        byte[] presented = ApiKeys.hashBytes(key);
        boolean match = false;
        for (String hash : client.keyHashes()) {
            match |= MessageDigest.isEqual(presented, HexFormat.of().parseHex(hash));
        }
        if (!match) {
            throw new SigningException(ErrorCode.UNAUTHORIZED);
        }
        return client;
    }
}