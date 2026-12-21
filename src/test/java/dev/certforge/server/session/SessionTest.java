package dev.certforge.server.session;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.io.ByteArrayOutputStream;
import java.math.BigInteger;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.Signature;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneId;
import java.time.ZoneOffset;
import java.util.Date;
import java.util.HexFormat;
import java.util.List;

import org.apache.pdfbox.pdmodel.PDDocument;
import org.apache.pdfbox.pdmodel.PDPage;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter;
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.function.Executable;

import dev.certforge.server.signing.ErrorCode;
import dev.certforge.server.signing.PadesSigner;
import dev.certforge.server.signing.SigningException;
import eu.europa.esig.dss.model.x509.CertificateToken;

class SessionTest {

    static KeyPair keys;
    static CertificateToken certificate;
    static byte[] pdf;
    final TestClock clock = new TestClock();
    final Session session = new Session(new PadesSigner(), clock, "test.pdf", pdf);

    static class TestClock extends Clock {
        Instant now = Instant.now();

        void advance(Duration d) {
            now = now.plus(d);
        }

        @Override
        public Instant instant() {
            return now;
        }

        @Override
        public ZoneId getZone() {
            return ZoneOffset.UTC;
        }

        @Override
        public Clock withZone(ZoneId zone) {
            return this;
        }
    }

    @BeforeAll
    static void setUp() throws Exception {
        var generator = KeyPairGenerator.getInstance("RSA");
        generator.initialize(2048);
        keys = generator.generateKeyPair();
        var name = new X500Name("CN=Test Signer");
        var now = Instant.now();
        var builder = new JcaX509v3CertificateBuilder(name, BigInteger.ONE,
                Date.from(now.minus(Duration.ofDays(1))), Date.from(now.plus(Duration.ofDays(30))),
                name, keys.getPublic());
        var holder = builder.build(new JcaContentSignerBuilder("SHA256withRSA").build(keys.getPrivate()));
        certificate = new CertificateToken(new JcaX509CertificateConverter().getCertificate(holder));
        try (var document = new PDDocument(); var out = new ByteArrayOutputStream()) {
            document.addPage(new PDPage());
            document.save(out);
            pdf = out.toByteArray();
        }
    }

    byte[] prepareAndSign() throws Exception {
        byte[] digest = session.prepare(certificate, List.of());
        var signature = Signature.getInstance("NONEwithRSA");
        signature.initSign(keys.getPrivate());
        signature.update(HexFormat.of().parseHex("3031300d060960864801650304020105000420"));
        signature.update(digest);
        return signature.sign();
    }

    static void assertCode(ErrorCode expected, Executable action) {
        assertEquals(expected, assertThrows(SigningException.class, action).code());
    }

    @Test
    void completeBeforePrepareIsRejected() {
        assertCode(ErrorCode.INVALID_STATE, () -> session.complete(new byte[256]));
    }

    @Test
    void repeatedCompleteIsSafeEvenAfterExpiry() throws Exception {
        byte[] signature = prepareAndSign();
        session.complete(signature);
        byte[] first = session.signedDocument();
        clock.advance(Duration.ofMinutes(11));

        assertDoesNotThrow(() -> session.complete(signature));
        assertArrayEquals(first, session.signedDocument());
    }

    @Test
    void signedSessionCannotChange() throws Exception {
        session.complete(prepareAndSign());

        assertCode(ErrorCode.INVALID_STATE, () -> session.complete(new byte[256]));
        assertCode(ErrorCode.INVALID_STATE, () -> session.prepare(certificate, List.of()));
    }

    @Test
    void badSignatureCanBeRetried() throws Exception {
        byte[] signature = prepareAndSign();

        assertCode(ErrorCode.SIGNATURE_INVALID, () -> session.complete(new byte[256]));
        assertDoesNotThrow(() -> session.complete(signature));
    }

    @Test
    void expiredSessionIsRejected() throws Exception {
        byte[] signature = prepareAndSign();
        clock.advance(Duration.ofMinutes(10));

        assertCode(ErrorCode.SESSION_EXPIRED, () -> session.complete(signature));
        assertCode(ErrorCode.SESSION_EXPIRED, () -> session.prepare(certificate, List.of()));
    }

    @Test
    void prepareCanBeRepeatedBeforeSigning() {
        session.prepare(certificate, List.of());
        assertDoesNotThrow(() -> session.prepare(certificate, List.of()));
    }

    @Test
    void downloadBeforeSigningIsRejected() {
        assertCode(ErrorCode.INVALID_STATE, session::signedDocument);
        session.prepare(certificate, List.of());
        assertCode(ErrorCode.INVALID_STATE, session::signedDocument);
    }
}