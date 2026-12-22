package dev.certforge.server.cert;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.math.BigInteger;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.cert.X509Certificate;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.Date;
import java.util.List;

import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x509.BasicConstraints;
import org.bouncycastle.asn1.x509.Extension;
import org.bouncycastle.asn1.x509.KeyUsage;
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter;
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.function.Executable;
import dev.certforge.server.signing.ErrorCode;
import dev.certforge.server.signing.SigningException;
import eu.europa.esig.dss.model.x509.CertificateToken;

class ChainValidatorTest {

    record Issued(KeyPair keys, X509Certificate cert, String name) {
    }

    static final int SIGNING = KeyUsage.digitalSignature | KeyUsage.nonRepudiation;
    static final int NO_KEY_USAGE = -1;

    static final Instant NOW = Instant.now();
    static final Instant PAST = NOW.minus(Duration.ofDays(10));
    static final Instant FUTURE = NOW.plus(Duration.ofDays(10));

    static Issued issue(String cn, Issued issuer, boolean ca, int usage, Instant from, Instant to) throws Exception {
        var generator = KeyPairGenerator.getInstance("RSA");
        generator.initialize(2048);
        KeyPair keys = generator.generateKeyPair();
        var subject = new X500Name("CN=" + cn);
        var issuerName = issuer == null ? subject : new X500Name("CN=" + issuer.name());
        var issuerKeys = issuer == null ? keys : issuer.keys();
        var builder = new JcaX509v3CertificateBuilder(issuerName, new BigInteger(64, new java.security.SecureRandom()),
                Date.from(from), Date.from(to), subject, keys.getPublic());
        if (ca) {
            builder.addExtension(Extension.basicConstraints, true, new BasicConstraints(true));
        }
        if (usage != NO_KEY_USAGE) {
            builder.addExtension(Extension.keyUsage, true, new KeyUsage(usage));
        }
        var holder = builder.build(new JcaContentSignerBuilder("SHA256withRSA").build(issuerKeys.getPrivate()));
        return new Issued(keys, new JcaX509CertificateConverter().getCertificate(holder), cn);
    }

    static ChainValidator validator(List<Issued> anchors, List<Issued> intermediates) {
        return validator(anchors, intermediates, false);
    }

    static ChainValidator validator(List<Issued> anchors, List<Issued> intermediates, boolean checkRevocation) {
        return new ChainValidator(anchors.stream().map(Issued::cert).toList(),
                intermediates.stream().map(Issued::cert).toList(), Clock.systemUTC(), checkRevocation);
    }

    static List<CertificateToken> validate(ChainValidator validator, Issued signer) {
        return validator.validate(new CertificateToken(signer.cert()));
    }

    static void assertRejected(Executable action) {
        assertEquals(ErrorCode.CERTIFICATE_REJECTED, assertThrows(SigningException.class, action).code());
    }

    @Test
    void selfSignedAnchorIsAccepted() throws Exception {
        var self = issue("Self", null, false, SIGNING, PAST, FUTURE);
        assertEquals(1, validate(validator(List.of(self), List.of()), self).size());
    }

    @Test
    void leafUnderRootIsAcceptedAndChainIncludesRoot() throws Exception {
        var root = issue("Root", null, true, KeyUsage.keyCertSign, PAST, FUTURE);
        var leaf = issue("Leaf", root, false, SIGNING, PAST, FUTURE);

        var chain = validate(validator(List.of(root), List.of()), leaf);

        assertEquals(2, chain.size());
        assertEquals(leaf.cert(), chain.get(0).getCertificate());
        assertEquals(root.cert(), chain.get(1).getCertificate());
    }

    @Test
    void intermediateMustBeConfigured() throws Exception {
        var root = issue("Root", null, true, KeyUsage.keyCertSign, PAST, FUTURE);
        var inter = issue("Inter", root, true, KeyUsage.keyCertSign, PAST, FUTURE);
        var leaf = issue("Leaf", inter, false, SIGNING, PAST, FUTURE);

        assertEquals(3, validate(validator(List.of(root), List.of(inter)), leaf).size());
        assertRejected(() -> validate(validator(List.of(root), List.of()), leaf));
    }

    @Test
    void untrustedCertificateIsRejected() throws Exception {
        var root = issue("Root", null, true, KeyUsage.keyCertSign, PAST, FUTURE);
        var stranger = issue("Stranger", null, false, SIGNING, PAST, FUTURE);
        assertRejected(() -> validate(validator(List.of(root), List.of()), stranger));
    }

    @Test
    void noAnchorsRejectsEverything() throws Exception {
        var self = issue("Self", null, false, SIGNING, PAST, FUTURE);
        assertRejected(() -> validate(validator(List.of(), List.of()), self));
    }

    @Test
    void expiredAndNotYetValidAreRejected() throws Exception {
        var expired = issue("Old", null, false, SIGNING, PAST, NOW.minus(Duration.ofDays(1)));
        var early = issue("Early", null, false, SIGNING, NOW.plus(Duration.ofDays(1)), FUTURE);
        assertRejected(() -> validate(validator(List.of(expired), List.of()), expired));
        assertRejected(() -> validate(validator(List.of(early), List.of()), early));
    }

    @Test
    void keyUsageIsChecked() throws Exception {
        var encryptionOnly = issue("Enc", null, false, KeyUsage.keyEncipherment, PAST, FUTURE);
        var signatureOnly = issue("Sig", null, false, KeyUsage.digitalSignature, PAST, FUTURE);
        var nonRepudiationOnly = issue("NR", null, false, KeyUsage.nonRepudiation, PAST, FUTURE);
        var unrestricted = issue("Any", null, false, NO_KEY_USAGE, PAST, FUTURE);

        assertRejected(() -> validate(validator(List.of(encryptionOnly), List.of()), encryptionOnly));
        assertDoesNotThrow(() -> validate(validator(List.of(signatureOnly), List.of()), signatureOnly));
        assertDoesNotThrow(() -> validate(validator(List.of(nonRepudiationOnly), List.of()), nonRepudiationOnly));
        assertDoesNotThrow(() -> validate(validator(List.of(unrestricted), List.of()), unrestricted));
    }

    @Test
    void caCertificateCannotSign() throws Exception {
        var root = issue("Root", null, true, KeyUsage.keyCertSign | KeyUsage.digitalSignature, PAST, FUTURE);
        assertRejected(() -> validate(validator(List.of(root), List.of()), root));
    }

    @Test
    void revocationIsFailClosed() throws Exception {
        var root = issue("Root", null, true, KeyUsage.keyCertSign, PAST, FUTURE);
        var leaf = issue("Leaf", root, false, SIGNING, PAST, FUTURE);   // no OCSP or CRL location
        var self = issue("Self", null, false, SIGNING, PAST, FUTURE);   // its own anchor: nothing to check

        assertRejected(() -> validate(validator(List.of(root), List.of(), true), leaf));
        assertDoesNotThrow(() -> validate(validator(List.of(root), List.of(), false), leaf));
        assertDoesNotThrow(() -> validate(validator(List.of(self), List.of(), true), self));
    }
}