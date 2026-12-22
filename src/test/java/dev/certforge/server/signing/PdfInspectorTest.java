package dev.certforge.server.signing;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;

import org.apache.pdfbox.pdmodel.PDDocument;
import org.apache.pdfbox.pdmodel.PDPage;
import org.apache.pdfbox.pdmodel.encryption.AccessPermission;
import org.apache.pdfbox.pdmodel.encryption.StandardProtectionPolicy;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.function.Executable;
import dev.certforge.server.TestSigner;

class PdfInspectorTest {

    final PdfInspector inspector = new PdfInspector(3);

    static void assertRejected(Executable action) {
        assertEquals(ErrorCode.BAD_REQUEST, assertThrows(SigningException.class, action).code());
    }

    static byte[] pdfWithPages(int pages, boolean encrypted) throws Exception {
        try (var document = new PDDocument(); var out = new ByteArrayOutputStream()) {
            for (int i = 0; i < pages; i++) {
                document.addPage(new PDPage());
            }
            if (encrypted) {
                var policy = new StandardProtectionPolicy("owner", "user", new AccessPermission());
                policy.setEncryptionKeyLength(256);
                document.protect(policy);
            }
            document.save(out);
            return out.toByteArray();
        }
    }

    @Test
    void normalPdfIsAccepted() throws Exception {
        assertDoesNotThrow(() -> inspector.check(TestSigner.blankPdf()));
        assertDoesNotThrow(() -> inspector.check(pdfWithPages(3, false)));
    }

    @Test
    void tooManyPagesAreRejected() throws Exception {
        byte[] pdf = pdfWithPages(4, false);
        assertRejected(() -> inspector.check(pdf));
    }

    @Test
    void notAPdfIsRejected() {
        assertRejected(() -> inspector.check("hello".getBytes(StandardCharsets.UTF_8)));
        assertRejected(() -> inspector.check(new byte[0]));
    }

    @Test
    void damagedPdfIsRejected() {
        assertRejected(() -> inspector.check("%PDF-1.7\nthis is not a real file".getBytes(StandardCharsets.UTF_8)));
    }

    @Test
    void passwordProtectedPdfIsRejected() throws Exception {
        byte[] pdf = pdfWithPages(1, true);
        assertRejected(() -> inspector.check(pdf));
    }
}