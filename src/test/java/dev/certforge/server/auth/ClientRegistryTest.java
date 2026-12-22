package dev.certforge.server.auth;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.util.List;

import org.junit.jupiter.api.Test;
import dev.certforge.server.signing.ErrorCode;
import dev.certforge.server.signing.SigningException;

class ClientRegistryTest {

    final String oldKey = ApiKeys.generate("acme").key();
    final String newKey = ApiKeys.generate("acme").key();

    ClientRegistry registry(String... keys) {
        var hashes = List.of(keys).stream().map(ApiKeys::hash).toList();
        var client = new ClientProperties.Client("acme", hashes, List.of("https://app.acme.test"));
        return new ClientRegistry(new ClientProperties(List.of(client)));
    }

    static void assertUnauthorized(Runnable action) {
        assertEquals(ErrorCode.UNAUTHORIZED, assertThrows(SigningException.class, action::run).code());
    }

    @Test
    void validKeyIsAccepted() {
        assertEquals("acme", registry(oldKey).authenticate("Bearer " + oldKey).id());
    }

    @Test
    void rotationAcceptsOldAndNewUntilOldIsRemoved() {
        var rotating = registry(oldKey, newKey);
        rotating.authenticate("Bearer " + oldKey);
        rotating.authenticate("Bearer " + newKey);

        assertUnauthorized(() -> registry(newKey).authenticate("Bearer " + oldKey));
    }

    @Test
    void badKeysAreRejected() {
        var registry = registry(oldKey);
        assertUnauthorized(() -> registry.authenticate(null));
        assertUnauthorized(() -> registry.authenticate(oldKey));
        assertUnauthorized(() -> registry.authenticate("Bearer acme.wrong"));
        assertUnauthorized(() -> registry.authenticate("Bearer other." + oldKey.substring(5)));
    }

    @Test
    void malformedConfigurationFailsAtStartup() {
        var client = new ClientProperties.Client("acme", List.of("not-a-hash"), List.of());
        assertThrows(IllegalStateException.class,
                () -> new ClientRegistry(new ClientProperties(List.of(client))));
    }
}