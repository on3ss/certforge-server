package dev.certforge.server.signing;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.io.ByteArrayOutputStream;
import java.math.BigInteger;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PrivateKey;
import java.security.Signature;
import java.time.Duration;
import java.time.Instant;
import java.util.Date;
import java.util.HexFormat;
import java.util.List;

import org.apache.pdfbox.pdmodel.PDDocument;
import org.apache.pdfbox.pdmodel.PDPage;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x509.Extension;
import org.bouncycastle.asn1.x509.KeyUsage;
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter;
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import eu.europa.esig.dss.enumerations.Indication;
import eu.europa.esig.dss.model.InMemoryDocument;
import eu.europa.esig.dss.model.x509.CertificateToken;
import eu.europa.esig.dss.spi.validation.CommonCertificateVerifier;
import eu.europa.esig.dss.spi.x509.CommonTrustedCertificateSource;
import eu.europa.esig.dss.validation.SignedDocumentValidator;

class PadesSignerTest {

    static KeyPair keys;
    static CertificateToken certificate;
    static byte[] pdf;
    final PadesSigner signer = new PadesSigner();

    @BeforeAll
    static void setUp() throws Exception {
        keys = newKeys();
        var name = new X500Name("CN=Test Signer");
        var now = Instant.now();
        var builder = new JcaX509v3CertificateBuilder(name, BigInteger.ONE,
                Date.from(now.minus(Duration.ofDays(1))), Date.from(now.plus(Duration.ofDays(30))),
                name, keys.getPublic());
        builder.addExtension(Extension.keyUsage, true,
                new KeyUsage(KeyUsage.digitalSignature | KeyUsage.nonRepudiation));
        var holder = builder.build(new JcaContentSignerBuilder("SHA256withRSA").build(keys.getPrivate()));
        certificate = new CertificateToken(new JcaX509CertificateConverter().getCertificate(holder));

        try (var document = new PDDocument(); var out = new ByteArrayOutputStream()) {
            document.addPage(new PDPage());
            document.save(out);
            pdf = out.toByteArray();
        }
    }

    static KeyPair newKeys() throws Exception {
        var generator = KeyPairGenerator.getInstance("RSA");
        generator.initialize(2048);
        return generator.generateKeyPair();
    }

    /**
     * Stands in for the agent: NONEwithRSA over a SHA-256 DigestInfo.
     */
    static byte[] agentSign(byte[] digest, PrivateKey key) throws Exception {
        var signature = Signature.getInstance("NONEwithRSA");
        signature.initSign(key);
        signature.update(HexFormat.of().parseHex("3031300d060960864801650304020105000420"));
        signature.update(digest);
        return signature.sign();
    }

    PadesSigner.Prepared prepare() {
        return signer.prepare(pdf, certificate, List.of(), new Date());
    }

    @Test
    void signedPdfPassesValidation() throws Exception {
        var prepared = prepare();
        byte[] signed = signer.complete(pdf, prepared, agentSign(prepared.digest(), keys.getPrivate()));

        var trusted = new CommonTrustedCertificateSource();
        trusted.addCertificate(certificate);
        var verifier = new CommonCertificateVerifier();
        verifier.setTrustedCertSources(trusted);

        var validator = SignedDocumentValidator.fromDocument(new InMemoryDocument(signed));
        validator.setCertificateVerifier(verifier);
        var report = validator.validateDocument().getSimpleReport();

        assertEquals(Indication.TOTAL_PASSED, report.getIndication(report.getFirstSignatureId()));
    }

    @Test
    void tamperedDigestIsRejected() throws Exception {
        var prepared = prepare();
        byte[] digest = prepared.digest().clone();
        digest[0] ^= 1;
        byte[] signature = agentSign(digest, keys.getPrivate());

        var error = assertThrows(SigningException.class, () -> signer.complete(pdf, prepared, signature));
        assertEquals(ErrorCode.SIGNATURE_INVALID, error.code());
    }

    @Test
    void otherKeyIsRejected() throws Exception {
        var prepared = prepare();
        byte[] signature = agentSign(prepared.digest(), newKeys().getPrivate());

        var error = assertThrows(SigningException.class, () -> signer.complete(pdf, prepared, signature));
        assertEquals(ErrorCode.SIGNATURE_INVALID, error.code());
    }

    @Test
    void tamperedFinishedPdfFailsVerification() throws Exception {
        var prepared = prepare();
        byte[] signed = signer.complete(pdf, prepared, agentSign(prepared.digest(), keys.getPrivate()));
        signer.verifyFinished(signed);          // the genuine one passes

        byte[] tampered = signed.clone();
        tampered[20] ^= 1;                      // inside the signed byte range
        assertThrows(IllegalStateException.class, () -> signer.verifyFinished(tampered));
    }

    @Test
    void ecKeysAreRejectedWithAClearCode() throws Exception {
        var generator = java.security.KeyPairGenerator.getInstance("EC");
        generator.initialize(256);
        var ecKeys = generator.generateKeyPair();
        var name = new X500Name("CN=EC Signer");
        var now = Instant.now();
        var holder = new JcaX509v3CertificateBuilder(name, BigInteger.TWO,
                Date.from(now.minus(Duration.ofDays(1))), Date.from(now.plus(Duration.ofDays(30))),
                name, ecKeys.getPublic())
                .build(new JcaContentSignerBuilder("SHA256withECDSA").build(ecKeys.getPrivate()));
        var ecCertificate = new CertificateToken(new JcaX509CertificateConverter().getCertificate(holder));

        var error = assertThrows(SigningException.class,
                () -> signer.prepare(pdf, ecCertificate, List.of(), new Date()));
        assertEquals(ErrorCode.UNSUPPORTED_KEY, error.code());
    }
}