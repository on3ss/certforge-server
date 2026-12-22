package dev.certforge.server.api;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpRequest.BodyPublishers;
import java.net.http.HttpResponse.BodyHandlers;

import org.junit.jupiter.api.Test;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.web.server.LocalServerPort;

@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT, properties = {
        "certforge.require-https=false",
        "certforge.rate-limit.ip-per-minute=1000",
        "certforge.rate-limit.session-attempts=2"})
class RateLimitFilterTest {

    @LocalServerPort
    int port;

    @Test
    void sessionAttemptsAreLimited() throws Exception {
        try (var client = HttpClient.newHttpClient()) {
            int[] expected = {404, 404, 429};
            for (int status : expected) {
                var request = HttpRequest.newBuilder(URI.create("http://localhost:" + port + "/api/v1/sessions/x/prepare"))
                        .header("Content-Type", "application/json")
                        .POST(BodyPublishers.ofString("{}")).build();
                var response = client.send(request, BodyHandlers.ofString());
                assertEquals(status, response.statusCode(), response.body());
            }
        }
    }
}

@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT, properties = {
        "certforge.require-https=false",
        "certforge.rate-limit.ip-per-minute=3"})
class IpRateLimitTest {

    @LocalServerPort
    int port;

    @Test
    void ipIsLimitedAcrossRequests() throws Exception {
        try (var client = HttpClient.newHttpClient()) {
            for (int i = 1; i <= 5; i++) {
                var request = HttpRequest.newBuilder(URI.create("http://localhost:" + port + "/api/v1/sessions/x/document")).build();
                var response = client.send(request, BodyHandlers.ofString());
                assertEquals(i <= 3 ? 404 : 429, response.statusCode(), "request " + i + ": " + response.body());
                if (i > 3) {
                    assertEquals("60", response.headers().firstValue("Retry-After").orElse(""));
                    assertTrue(response.body().contains("RATE_LIMITED"));
                }
            }
        }
    }
}