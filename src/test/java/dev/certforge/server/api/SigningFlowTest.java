package dev.certforge.server.api;

import static org.junit.jupiter.api.Assertions.assertEquals;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpRequest.BodyPublisher;
import java.net.http.HttpRequest.BodyPublishers;
import java.net.http.HttpResponse;
import java.net.http.HttpResponse.BodyHandlers;
import java.util.Base64;
import java.util.List;

import org.junit.jupiter.api.Test;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.web.server.LocalServerPort;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;

import dev.certforge.server.TestSigner;
import dev.certforge.server.auth.ApiKeys;
import tools.jackson.databind.json.JsonMapper;

@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT)
class SigningFlowTest {

    static final String KEY = "test.secret-value";

    @DynamicPropertySource
    static void clients(DynamicPropertyRegistry registry) {
        registry.add("certforge.clients[0].id", () -> "test");
        registry.add("certforge.clients[0].key-hashes[0]", () -> ApiKeys.hash(KEY));
        registry.add("certforge.clients[0].allowed-origins[0]", () -> "http://localhost:8080");
    }

    @LocalServerPort
    int port;

    final HttpClient client = HttpClient.newHttpClient();
    final JsonMapper json = JsonMapper.builder().build();

    @Test
    void createPrepareCompleteDownload() throws Exception {
        var signer = new TestSigner();
        var base64 = Base64.getEncoder();

        var created = createSession("Bearer " + KEY);
        assertEquals(201, created.statusCode(), created.body());

        var session = json.readTree(created.body());
        String path = "/" + session.get("sessionId").asString();
        String auth = "Bearer " + session.get("browserToken").asString();

        var prepared = post(path + "/prepare", auth,
                "{\"certificate\":\"" + base64.encodeToString(signer.certificate) + "\"}");
        assertEquals(200, prepared.statusCode(), prepared.body());
        byte[] hash = Base64.getDecoder().decode(json.readTree(prepared.body()).get("hash").asString());

        var completed = post(path + "/complete", auth,
                "{\"signature\":\"" + base64.encodeToString(signer.sign(hash)) + "\"}");
        assertEquals(200, completed.statusCode(), completed.body());

        var document = client.send(request(path + "/document").header("Authorization", auth).build(),
                BodyHandlers.ofByteArray());
        assertEquals(200, document.statusCode());
        assertEquals("%PDF-", new String(document.body(), 0, 5));

        for (String wrong : List.of("Bearer nope", "")) {
            var denied = client.send(request(path + "/document").header("Authorization", wrong).build(),
                    BodyHandlers.ofString());
            assertEquals(401, denied.statusCode(), denied.body());
        }
    }

    @Test
    void creatingSessionsNeedsAValidApiKey() throws Exception {
        for (String header : new String[] { null, "Bearer test.wrong", "Bearer " + KEY + "x" }) {
            var denied = createSession(header);
            assertEquals(401, denied.statusCode(), denied.body());
        }
    }

    private HttpResponse<String> createSession(String authorization) throws Exception {
        var builder = request("").header("Content-Type", "multipart/form-data; boundary=XX");
        if (authorization != null) {
            builder.header("Authorization", authorization);
        }
        return client.send(builder.POST(multipartBody()).build(), BodyHandlers.ofString());
    }

    private BodyPublisher multipartBody() throws Exception {
        return BodyPublishers.concat(
                BodyPublishers.ofString("--XX\r\nContent-Disposition: form-data; name=\"documentName\"\r\n\r\ntest.pdf\r\n"
                        + "--XX\r\nContent-Disposition: form-data; name=\"file\"; filename=\"test.pdf\"\r\n"
                        + "Content-Type: application/pdf\r\n\r\n"),
                BodyPublishers.ofByteArray(TestSigner.blankPdf()),
                BodyPublishers.ofString("\r\n--XX--\r\n"));
    }

    private HttpRequest.Builder request(String path) {
        return HttpRequest.newBuilder(URI.create("http://localhost:" + port + "/api/v1/sessions" + path));
    }

    private HttpResponse<String> post(String path, String auth, String body) throws Exception {
        return client.send(request(path)
                .header("Authorization", auth)
                .header("Content-Type", "application/json")
                .POST(BodyPublishers.ofString(body)).build(), BodyHandlers.ofString());
    }
}