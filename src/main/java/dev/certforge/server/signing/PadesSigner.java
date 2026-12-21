package dev.certforge.server.signing;

import java.io.IOException;
import java.util.Date;
import java.util.List;

import eu.europa.esig.dss.enumerations.DigestAlgorithm;
import eu.europa.esig.dss.enumerations.SignatureAlgorithm;
import eu.europa.esig.dss.enumerations.SignatureLevel;
import eu.europa.esig.dss.model.DSSDocument;
import eu.europa.esig.dss.model.InMemoryDocument;
import eu.europa.esig.dss.model.SignatureValue;
import eu.europa.esig.dss.model.ToBeSigned;
import eu.europa.esig.dss.model.x509.CertificateToken;
import eu.europa.esig.dss.pades.PAdESSignatureParameters;
import eu.europa.esig.dss.pades.signature.PAdESService;
import eu.europa.esig.dss.spi.DSSUtils;
import eu.europa.esig.dss.spi.validation.CommonCertificateVerifier;

public class PadesSigner {

    /**
     * Everything complete() must reuse from prepare().
     */
    public record Prepared(CertificateToken certificate, List<CertificateToken> chain,
                           Date signingDate, byte[] digest) {
    }

    private final PAdESService service = new PAdESService(new CommonCertificateVerifier());

    public Prepared prepare(byte[] pdf, CertificateToken certificate,
                            List<CertificateToken> chain, Date signingDate) {
        if (!"RSA".equals(certificate.getPublicKey().getAlgorithm())) {
            throw new IllegalArgumentException("UNSUPPORTED_KEY");
        }
        Date date = new Date(signingDate.getTime());
        var parameters = parameters(certificate, chain, date);
        ToBeSigned dtbs = service.getDataToSign(new InMemoryDocument(pdf), parameters);
        byte[] digest = DSSUtils.digest(DigestAlgorithm.SHA256, dtbs.getBytes());
        return new Prepared(certificate, List.copyOf(chain), date, digest);
    }

    public byte[] complete(byte[] pdf, Prepared prepared, byte[] signature) throws IOException {
        var parameters = parameters(prepared.certificate(), prepared.chain(), prepared.signingDate());
        var document = new InMemoryDocument(pdf);
        ToBeSigned dtbs = service.getDataToSign(document, parameters);
        var value = new SignatureValue(SignatureAlgorithm.RSA_SHA256, signature);

        if (!service.isValidSignatureValue(dtbs, value, prepared.certificate())) {
            throw new IllegalArgumentException("SIGNATURE_INVALID");
        }

        DSSDocument signed = service.signDocument(document, parameters, value);
        try (var in = signed.openStream()) {
            return in.readAllBytes();
        }
    }

    private PAdESSignatureParameters parameters(CertificateToken certificate,
                                                List<CertificateToken> chain, Date signingDate) {
        var p = new PAdESSignatureParameters();
        p.setSignatureLevel(SignatureLevel.PAdES_BASELINE_B);
        p.setDigestAlgorithm(DigestAlgorithm.SHA256);
        p.setSigningCertificate(certificate);
        p.setCertificateChain(chain);
        p.bLevel().setSigningDate(signingDate);
        return p;
    }
}