package dev.certforge.server.cert;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.cert.CertPathBuilder;
import java.security.cert.Certificate;
import java.security.cert.CertificateException;
import java.security.cert.CertificateFactory;
import java.security.cert.CertStore;
import java.security.cert.CollectionCertStoreParameters;
import java.security.cert.PKIXBuilderParameters;
import java.security.cert.PKIXCertPathBuilderResult;
import java.security.cert.TrustAnchor;
import java.security.cert.X509CertSelector;
import java.security.cert.X509Certificate;
import java.time.Clock;
import java.util.ArrayList;
import java.util.Collection;
import java.util.Date;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;
import java.util.stream.Collectors;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import dev.certforge.server.signing.ErrorCode;
import dev.certforge.server.signing.SigningException;
import eu.europa.esig.dss.model.x509.CertificateToken;

public class ChainValidator {

    private static final Logger log = LoggerFactory.getLogger(ChainValidator.class);

    private final Set<TrustAnchor> anchors;
    private final List<X509Certificate> intermediates;
    private final Clock clock;

    public ChainValidator(Collection<X509Certificate> anchors, Collection<X509Certificate> intermediates,
                          Clock clock) {
        this.anchors = anchors.stream().map(c -> new TrustAnchor(c, null)).collect(Collectors.toUnmodifiableSet());
        this.intermediates = List.copyOf(intermediates);
        this.clock = clock;
    }

    public static ChainValidator fromFiles(TrustProperties properties, Clock clock) {
        var anchors = load(properties.anchors(), "certforge.trust.anchors");
        var intermediates = load(properties.intermediates(), "certforge.trust.intermediates");
        if (anchors.isEmpty()) {
            log.warn("No trust anchors configured (certforge.trust.anchors): every certificate will be rejected");
        }
        return new ChainValidator(anchors, intermediates, clock);
    }

    /**
     * Returns the signing certificate, any intermediates and the trust anchor, or throws CERTIFICATE_REJECTED.
     */
    public List<CertificateToken> validate(CertificateToken token) {
        X509Certificate cert = token.getCertificate();
        Date now = Date.from(clock.instant());

        if (anchors.isEmpty() || cert.getBasicConstraints() != -1) {
            throw rejected();
        }
        try {
            cert.checkValidity(now);
        } catch (CertificateException e) {
            throw rejected();
        }
        boolean[] usage = cert.getKeyUsage();
        if (usage != null && !(usage[0] || usage[1])) {   // digitalSignature or nonRepudiation
            throw rejected();
        }

        try {
            var selector = new X509CertSelector();
            selector.setCertificate(cert);
            var parameters = new PKIXBuilderParameters(anchors, selector);
            parameters.setRevocationEnabled(false);       // SRV-25
            parameters.setDate(now);
            var pool = new ArrayList<Certificate>(intermediates);
            pool.add(cert);
            parameters.addCertStore(CertStore.getInstance("Collection", new CollectionCertStoreParameters(pool)));

            var result = (PKIXCertPathBuilderResult) CertPathBuilder.getInstance("PKIX").build(parameters);

            var chain = new LinkedHashSet<X509Certificate>();
            chain.add(cert);
            for (Certificate c : result.getCertPath().getCertificates()) {
                chain.add((X509Certificate) c);
            }
            chain.add(result.getTrustAnchor().getTrustedCert());
            return chain.stream().map(CertificateToken::new).toList();
        } catch (GeneralSecurityException e) {
            throw rejected();
        }
    }

    private static SigningException rejected() {
        return new SigningException(ErrorCode.CERTIFICATE_REJECTED);
    }

    private static List<X509Certificate> load(List<String> paths, String property) {
        var result = new ArrayList<X509Certificate>();
        try {
            var factory = CertificateFactory.getInstance("X.509");
            for (String path : paths) {
                int before = result.size();
                try (var in = Files.newInputStream(Path.of(path))) {
                    for (Certificate c : factory.generateCertificates(in)) {
                        result.add((X509Certificate) c);
                    }
                } catch (IOException | CertificateException e) {
                    throw new IllegalStateException(property + ": cannot read " + path, e);
                }
                if (result.size() == before) {
                    throw new IllegalStateException(property + ": no certificate found in " + path);
                }
            }
        } catch (CertificateException e) {
            throw new IllegalStateException(e);
        }
        return result;
    }
}