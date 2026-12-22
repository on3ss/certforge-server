package dev.certforge.server.api;

import java.io.IOException;
import java.util.List;

import dev.certforge.server.signing.PdfInspector;
import org.springframework.context.annotation.Profile;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.multipart.MultipartFile;
import dev.certforge.server.session.SessionStore;

@Profile("demo")
@RestController
class DemoController {

    private final SessionStore store;
    private final PdfInspector inspector;

    DemoController(SessionStore store, PdfInspector inspector) {
        this.store = store;
        this.inspector = inspector;
    }

    @PostMapping(path = "/demo/sessions", consumes = MediaType.MULTIPART_FORM_DATA_VALUE)
    @ResponseStatus(HttpStatus.CREATED)
    SessionStore.Created create(@RequestParam MultipartFile file, @RequestParam String documentName)
            throws IOException {
        return store.create("demo", List.of("http://localhost:8080"), documentName, inspector.read(file));
    }
}