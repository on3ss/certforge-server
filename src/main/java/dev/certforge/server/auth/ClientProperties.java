package dev.certforge.server.auth;

import java.util.List;

import org.springframework.boot.context.properties.ConfigurationProperties;

@ConfigurationProperties(prefix = "certforge")
public record ClientProperties(List<Client> clients) {

    public record Client(String id, List<String> keyHashes, List<String> allowedOrigins) {
        public Client {
            keyHashes = keyHashes == null ? List.of() : List.copyOf(keyHashes);
            allowedOrigins = allowedOrigins == null ? List.of() : List.copyOf(allowedOrigins);
        }
    }

    public ClientProperties {
        clients = clients == null ? List.of() : List.copyOf(clients);
    }
}