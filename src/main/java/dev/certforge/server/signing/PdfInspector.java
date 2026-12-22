package dev.certforge.server.signing;

import java.io.IOException;

import org.apache.pdfbox.Loader;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;
import org.springframework.web.multipart.MultipartFile;

@Component
public class PdfInspector {

    private final int maxPages;

    PdfInspector(@Value("${certforge.max-pages:300}") int maxPages) {
        this.maxPages = maxPages;
    }

    public byte[] read(MultipartFile file) throws IOException {
        byte[] pdf = file.getBytes();
        check(pdf);
        return pdf;
    }

    public void check(byte[] pdf) {
        if (pdf.length < 5 || pdf[0] != '%' || pdf[1] != 'P' || pdf[2] != 'D' || pdf[3] != 'F' || pdf[4] != '-') {
            throw new SigningException(ErrorCode.BAD_REQUEST);
        }
        // Encrypted and damaged files both fail to load; the caller learns nothing more specific.
        try (var document = Loader.loadPDF(pdf)) {
            if (document.getNumberOfPages() == 0 || document.getNumberOfPages() > maxPages) {
                throw new SigningException(ErrorCode.BAD_REQUEST);
            }
        } catch (IOException | RuntimeException e) {
            if (e instanceof SigningException signing) {
                throw signing;
            }
            throw new SigningException(ErrorCode.BAD_REQUEST);
        }
    }
}