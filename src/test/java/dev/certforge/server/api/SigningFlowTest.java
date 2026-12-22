package dev.certforge.server.api;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpRequest.BodyPublisher;
import java.net.http.HttpRequest.BodyPublishers;
import java.net.http.HttpResponse;
import java.net.http.HttpResponse.BodyHandlers;
import java.util.Base64;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.web.server.LocalServerPort;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;

import dev.certforge.server.LogCapture;
import dev.certforge.server.TestSigner;
import dev.certforge.server.auth.ApiKeys;
import tools.jackson.databind.json.JsonMapper;

@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT, properties = "certforge.require-https=false")
class SigningFlowTest {

    static final String KEY = "test.secret-value";
    static final String ORIGIN = "http://localhost:8080";
    static final String DOCUMENT_NAME = "confidential-contract.pdf";
    static final TestSigner SIGNER;
    static final java.nio.file.Path ANCHOR;

    static {
        try {
            SIGNER = new TestSigner();
            ANCHOR = java.nio.file.Files.createTempFile("anchor", ".cer");
            java.nio.file.Files.write(ANCHOR, SIGNER.certificate);
            ANCHOR.toFile().deleteOnExit();
        } catch (Exception e) {
            throw new ExceptionInInitializerError(e);
        }
    }

    @DynamicPropertySource
    static void clients(DynamicPropertyRegistry registry) {
        registry.add("certforge.clients[0].id", () -> "test");
        registry.add("certforge.clients[0].key-hashes[0]", () -> ApiKeys.hash(KEY));
        registry.add("certforge.clients[0].allowed-origins[0]", () -> ORIGIN);
        registry.add("certforge.trust.anchors[0]", ANCHOR::toString);
    }

    @LocalServerPort
    int port;

    final HttpClient client = HttpClient.newHttpClient();
    final JsonMapper json = JsonMapper.builder().build();
    LogCapture logs;

    @BeforeEach
    void captureLogs() {
        logs = new LogCapture();
    }

    @AfterEach
    void releaseLogs() {
        logs.close();
    }

    @Test
    void createPrepareCompleteDownload() throws Exception {
        var signer = SIGNER;
        var base64 = Base64.getEncoder();

        var created = createSession("Bearer " + KEY);
        assertEquals(201, created.statusCode(), created.body());

        var session = json.readTree(created.body());
        String path = "/" + session.get("sessionId").asString();
        String auth = "Bearer " + session.get("browserToken").asString();
        String certificateJson = "{\"certificate\":\"" + base64.encodeToString(signer.certificate) + "\"}";

        // a wrong or missing Origin is refused before anything happens
        for (String origin : new String[]{"https://evil.example", null}) {
            var builder = request(path + "/prepare").header("Authorization", auth)
                    .header("Content-Type", "application/json");
            if (origin != null) {
                builder.header("Origin", origin);
            }
            var refused = client.send(builder.POST(BodyPublishers.ofString(certificateJson)).build(),
                    BodyHandlers.ofString());
            assertEquals(403, refused.statusCode(), refused.body());
        }

        var untrusted = post(path + "/prepare", auth,
                "{\"certificate\":\"" + base64.encodeToString(new TestSigner().certificate) + "\"}");
        assertEquals(422, untrusted.statusCode(), untrusted.body());
        assertTrue(untrusted.body().contains("CERTIFICATE_REJECTED"), untrusted.body());

        var prepared = post(path + "/prepare", auth, certificateJson);
        assertEquals(200, prepared.statusCode(), prepared.body());
        byte[] hash = Base64.getDecoder().decode(json.readTree(prepared.body()).get("hash").asString());

        byte[] signature = signer.sign(hash);
        var completed = post(path + "/complete", auth,
                "{\"signature\":\"" + base64.encodeToString(signature) + "\"}");
        assertEquals(200, completed.statusCode(), completed.body());

        // the page downloads with its browser token
        var document = client.send(request(path + "/document").header("Authorization", auth).build(),
                BodyHandlers.ofByteArray());
        assertEquals(200, document.statusCode());
        assertEquals("%PDF-", new String(document.body(), 0, 5));

        // the customer's backend downloads with its API key
        var viaKey = client.send(request(path + "/document").header("Authorization", "Bearer " + KEY).build(),
                BodyHandlers.ofByteArray());
        assertEquals(200, viaKey.statusCode());

        for (String wrong : List.of("Bearer nope", "")) {
            var denied = client.send(request(path + "/document").header("Authorization", wrong).build(),
                    BodyHandlers.ofString());
            assertEquals(401, denied.statusCode(), denied.body());
        }

        // nothing sensitive may have reached the logs
        String log = logs.text();
        Map.of("document name", DOCUMENT_NAME,
                        "certificate subject", "Test Signer",
                        "hash (base64)", base64.encodeToString(hash),
                        "hash (hex)", HexFormat.of().formatHex(hash),
                        "signature", base64.encodeToString(signature),
                        "certificate", base64.encodeToString(signer.certificate),
                        "API key", KEY,
                        "browser token", session.get("browserToken").asString())
                .forEach((label, value) -> assertFalse(log.contains(value), "The log contains the " + label));
    }

    @Test
    void creatingSessionsNeedsAValidApiKey() throws Exception {
        for (String header : new String[]{null, "Bearer test.wrong", "Bearer " + KEY + "x"}) {
            var denied = createSession(header);
            assertEquals(401, denied.statusCode(), denied.body());
        }
    }

    @Test
    void corsFollowsTheAllowlist() throws Exception {
        for (var origin : new String[][]{{ORIGIN, "200"}, {"https://evil.example", "403"}}) {
            var preflight = client.send(request("/x/prepare")
                    .header("Origin", origin[0])
                    .header("Access-Control-Request-Method", "POST")
                    .header("Access-Control-Request-Headers", "authorization,content-type")
                    .method("OPTIONS", BodyPublishers.noBody()).build(), BodyHandlers.ofString());
            assertEquals(Integer.parseInt(origin[1]), preflight.statusCode());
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
                BodyPublishers.ofString("--XX\r\nContent-Disposition: form-data; name=\"documentName\"\r\n\r\n"
                        + DOCUMENT_NAME + "\r\n"
                        + "--XX\r\nContent-Disposition: form-data; name=\"file\"; filename=\"" + DOCUMENT_NAME + "\"\r\n"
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
                .header("Origin", ORIGIN)
                .header("Content-Type", "application/json")
                .POST(BodyPublishers.ofString(body)).build(), BodyHandlers.ofString());
    }
}