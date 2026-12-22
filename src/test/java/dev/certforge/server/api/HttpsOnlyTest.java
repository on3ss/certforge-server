package dev.certforge.server.api;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse.BodyHandlers;

import org.junit.jupiter.api.Test;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.web.server.LocalServerPort;
import org.springframework.mock.web.MockFilterChain;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;

@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT)
class HttpsOnlyTest {

    @LocalServerPort
    int port;

    @Test
    void plainHttpIsRefusedAndForwardedHeaderIsNotTrusted() throws Exception {
        try (var client = HttpClient.newHttpClient()) {
            for (String proto : new String[]{null, "https"}) {
                var builder = HttpRequest.newBuilder(URI.create("http://localhost:" + port + "/api/v1/sessions/x/document"));
                if (proto != null) {
                    builder.header("X-Forwarded-Proto", proto);
                }
                var response = client.send(builder.build(), BodyHandlers.ofString());
                assertEquals(400, response.statusCode());
                assertTrue(response.body().contains("HTTPS_REQUIRED"), response.body());
            }
        }
    }

    @Test
    void secureRequestsPassWithHstsAndNoCache() throws Exception {
        var request = new MockHttpServletRequest("GET", "/api/v1/sessions/x/document");
        request.setSecure(true);
        var response = new MockHttpServletResponse();
        var chain = new MockFilterChain();

        new HttpsOnlyFilter(true).doFilter(request, response, chain);

        assertEquals(200, response.getStatus());
        assertEquals("no-store", response.getHeader("Cache-Control"));
        assertTrue(response.getHeader("Strict-Transport-Security").startsWith("max-age="));
        assertEquals(request, chain.getRequest());
    }

    @Test
    void optingOutAllowsPlainHttp() throws Exception {
        var request = new MockHttpServletRequest("GET", "/api/v1/sessions/x/document");
        var response = new MockHttpServletResponse();
        var chain = new MockFilterChain();

        new HttpsOnlyFilter(false).doFilter(request, response, chain);

        assertEquals(request, chain.getRequest());
        assertNull(response.getHeader("Strict-Transport-Security"));
    }
}