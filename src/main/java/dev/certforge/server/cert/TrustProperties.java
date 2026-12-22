package dev.certforge.server.cert;

import java.util.List;

import org.springframework.boot.context.properties.ConfigurationProperties;

@ConfigurationProperties(prefix = "certforge.trust")
public record TrustProperties(List<String> anchors, List<String> intermediates, Boolean checkRevocation) {

    public TrustProperties {
        anchors = anchors == null ? List.of() : List.copyOf(anchors);
        intermediates = intermediates == null ? List.of() : List.copyOf(intermediates);
    }

    public boolean revocationChecked() {
        return checkRevocation == null || checkRevocation;
    }
}