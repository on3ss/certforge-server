package dev.certforge.server.session;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.time.Clock;
import java.util.List;

import org.junit.jupiter.api.Test;
import dev.certforge.server.TestSigner;
import dev.certforge.server.signing.ErrorCode;
import dev.certforge.server.signing.PadesSigner;
import dev.certforge.server.signing.SigningException;

class SessionStoreTest {

    final SessionStore store = new SessionStore(new PadesSigner(), Clock.systemUTC());

    static void assertCode(ErrorCode expected, Runnable action) {
        assertEquals(expected, assertThrows(SigningException.class, action::run).code());
    }

    @Test
    void tokenAndOriginAreChecked() throws Exception {
        var created = store.create("acme", List.of("https://app.acme.test"), "a.pdf", TestSigner.blankPdf());
        String id = created.sessionId(), token = created.browserToken();

        store.get(id, token, "https://app.acme.test", true);
        store.get(id, token, null, false);
        assertCode(ErrorCode.ORIGIN_NOT_ALLOWED, () -> store.get(id, token, "https://evil.test", false));
        assertCode(ErrorCode.ORIGIN_NOT_ALLOWED, () -> store.get(id, token, null, true));
        assertCode(ErrorCode.UNAUTHORIZED, () -> store.get(id, "wrong", "https://app.acme.test", true));
        assertCode(ErrorCode.UNAUTHORIZED, () -> store.get(id, null, "https://app.acme.test", true));
    }

    @Test
    void tokenOfOneSessionDoesNotOpenAnother() throws Exception {
        var first = store.create("acme", List.of("https://app.acme.test"), "a.pdf", TestSigner.blankPdf());
        var second = store.create("acme", List.of("https://app.acme.test"), "b.pdf", TestSigner.blankPdf());

        assertCode(ErrorCode.UNAUTHORIZED,
                () -> store.get(second.sessionId(), first.browserToken(), "https://app.acme.test", true));
    }

    @Test
    void clientsCannotSeeEachOthersSessions() throws Exception {
        var created = store.create("acme", List.of(), "a.pdf", TestSigner.blankPdf());

        store.getForClient(created.sessionId(), "acme");
        assertCode(ErrorCode.SESSION_NOT_FOUND, () -> store.getForClient(created.sessionId(), "other"));
    }
}