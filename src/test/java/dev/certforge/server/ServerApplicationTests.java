package dev.certforge.server;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;

import org.junit.jupiter.api.Test;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.context.TestConfiguration;
import org.springframework.boot.test.web.server.LocalServerPort;
import org.springframework.context.annotation.Import;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;

import static org.junit.jupiter.api.Assertions.*;

@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT)
@Import(ServerApplicationTests.FailingController.class)
class ServerApplicationTests {

    @TestConfiguration
    @RestController
    static class FailingController {
        @GetMapping("/test/fail")
        String fail() {
            throw new IllegalStateException("secret-detail");
        }
    }

    @Test
    void errorsDoNotLeakDetails() throws Exception {
        try (var logs = new LogCapture()) {
            var response = get("/test/fail?message=true&trace=true");
            assertEquals(500, response.statusCode());
            assertTrue(response.body().contains("INTERNAL_ERROR"), response.body());
            assertFalse(response.body().contains("secret-detail"));
            assertFalse(response.body().contains("IllegalStateException"));
            assertFalse(logs.text().contains("secret-detail"), "The log contains the exception message");
        }
    }

    @LocalServerPort
    int port;

    private HttpResponse<String> get(String path) throws Exception {
        var request = HttpRequest.newBuilder(URI.create("http://localhost:" + port + path)).build();
        try (var client = HttpClient.newHttpClient()) {
            return client.send(request, HttpResponse.BodyHandlers.ofString());
        }
    }

    @Test
    void healthIsUp() throws Exception {
        var response = get("/actuator/health");
        assertEquals(200, response.statusCode());
        assertTrue(response.body().contains("\"UP\""));
    }

    @Test
    void envIsNotExposed() throws Exception {
        assertEquals(404, get("/actuator/env").statusCode());
    }
}