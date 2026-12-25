package com.varwof.aic;

import com.varwof.aic.cert.AicCertificateBuilder;
import com.varwof.aic.cert.AicCertificates;
import org.bouncycastle.cert.X509CertificateHolder;
import org.junit.jupiter.api.Test;

import java.math.BigInteger;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.cert.CertPath;
import java.security.cert.CertPathValidator;
import java.security.cert.CertificateFactory;
import java.security.cert.PKIXParameters;
import java.security.cert.TrustAnchor;
import java.security.cert.X509Certificate;
import java.time.Instant;
import java.util.List;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Certificate construction and extension extraction round trips.
 */
class CertTest {

    private static KeyPair ec() throws Exception {
        KeyPairGenerator g = KeyPairGenerator.getInstance("EC");
        g.initialize(256, new java.security.SecureRandom());
        return g.generateKeyPair();
    }

    @Test
    void principalCertRoundTrip() throws Exception {
        KeyPair keys = ec();
        PrincipalAuthorization pa = new PrincipalAuthorization(1,
                List.of(new Capability("database", "query:SELECT")),
                List.of(), new DelegationPolicy(1, 8, 1, null), List.of());
        Instant now = Instant.parse("2026-08-18T00:00:00Z");
        X509CertificateHolder holder = AicCertificateBuilder.buildPrincipalCert(
                keys, pa, new org.bouncycastle.asn1.x500.X500Name("CN=principal-zhangsan"),
                BigInteger.ONE, now, now.plusSeconds(3600));
        PrincipalAuthorization parsed = AicCertificates.parsePrincipalAuthorization(holder);
        assertEquals(pa.grantIds(), parsed.grantIds());
        assertEquals(pa.delegationPolicy(), parsed.delegationPolicy());
    }

    /**
     * An agent certificate must survive stock path validation. A private OID
     * marked critical is refused by every conforming validator — the JDK and
     * openssl both report it as an unrecognized critical extension — so the AIC
     * extension is issued non-critical. This is the regression guard for that
     * decision, and it runs the JDK's own validator with no
     * {@code PKIXCertPathChecker} registered.
     */
    @Test
    void agentCertVerifiesWithStockPathValidation() throws Exception {
        KeyPair ca = ec();
        KeyPair agent = ec();
        byte[] hash = HashAlgorithms.keyHashFromSpki(Oids.SHA256,
                org.bouncycastle.asn1.x509.SubjectPublicKeyInfo.getInstance(ca.getPublic().getEncoded()).getEncoded());
        PrincipalUid pu = new PrincipalUid(1, "corp.com", "zhangsan", hash, null);
        DelegationAuthTbs tbs = new DelegationAuthTbs(1, "agent-109", pu,
                new Reason("http", "Need to query users"),
                List.of(new Capability("http", "GET:/api/v1/users", new byte[]{0x01})),
                DelegationMode.AUTHORIZED, List.of(), 3600,
                Instant.parse("2026-08-18T00:00:00Z"), new byte[32]);
        Aic aic = new Aic(1, "agent-109", pu, tbs.capabilities, DelegationMode.AUTHORIZED, List.of(),
                DelegationAuthCrypto.sign(tbs, ca.getPrivate()), List.of());
        Instant now = Instant.parse("2026-08-18T00:00:00Z");

        X509CertificateHolder agentHolder = AicCertificateBuilder.buildAgentCert(
                ca, new org.bouncycastle.asn1.x500.X500Name("CN=varwof-ca"), agent, aic,
                new org.bouncycastle.asn1.x500.X500Name("CN=agent-109"),
                BigInteger.valueOf(42), now, now.plusSeconds(3600), null);
        X509CertificateHolder caHolder = selfSignedCa(ca, now);

        X509Certificate agentCert = AicCertificateBuilder.toJca(agentHolder);
        // The extension must be present, and present as non-critical.
        assertNotNull(agentCert.getExtensionValue(Oids.AIC.getId()),
                "agent certificate carries no AIC extension");
        // The JDK's own view: a critical OID the validator does not know makes
        // the certificate unusable. This is the assertion that matters, so it
        // asks the platform rather than re-decoding the DER by hand.
        assertFalse(agentCert.hasUnsupportedCriticalExtension(),
                "agent certificate has an unsupported critical extension: "
                        + agentCert.getCriticalExtensionOIDs()
                        + " -- stock path validators will reject the chain");

        CertificateFactory cf = CertificateFactory.getInstance("X.509");
        CertPath path = cf.generateCertPath(List.of(agentCert));
        X509Certificate caCert;
        try (java.io.InputStream in = new java.io.ByteArrayInputStream(caHolder.getEncoded())) {
            caCert = (X509Certificate) cf.generateCertificate(in);
        }
        Set<TrustAnchor> anchors = Set.of(new TrustAnchor(caCert, null));
        PKIXParameters params = new PKIXParameters(anchors);
        params.setRevocationEnabled(false);
        params.setDate(java.util.Date.from(now.plusSeconds(60)));
        // No PKIXCertPathChecker is registered: whatever the JDK's own
        // validator accepts, stock tooling accepts too.
        CertPathValidator.getInstance("PKIX").validate(path, params);
    }

    private static X509CertificateHolder selfSignedCa(KeyPair keys, Instant notBefore) throws Exception {
        org.bouncycastle.cert.X509v3CertificateBuilder b = new org.bouncycastle.cert.X509v3CertificateBuilder(
                new org.bouncycastle.asn1.x500.X500Name("CN=varwof-ca"),
                BigInteger.valueOf(1), java.util.Date.from(notBefore),
                java.util.Date.from(notBefore.plusSeconds(86400)),
                new org.bouncycastle.asn1.x500.X500Name("CN=varwof-ca"),
                org.bouncycastle.asn1.x509.SubjectPublicKeyInfo.getInstance(keys.getPublic().getEncoded()));
        b.addExtension(org.bouncycastle.asn1.x509.Extension.basicConstraints, true,
                new org.bouncycastle.asn1.x509.BasicConstraints(true));
        org.bouncycastle.operator.ContentSigner signer = new org.bouncycastle.operator.jcajce.JcaContentSignerBuilder(
                "SHA256withECDSA").build(keys.getPrivate());
        return b.build(signer);
    }

    @Test
    void agentCertRoundTrip() throws Exception {
        KeyPair ca = ec();
        KeyPair agent = ec();
        byte[] hash = HashAlgorithms.keyHashFromSpki(Oids.SHA256,
                org.bouncycastle.asn1.x509.SubjectPublicKeyInfo.getInstance(ca.getPublic().getEncoded()).getEncoded());
        PrincipalUid pu = new PrincipalUid(1, "corp.com", "zhangsan", hash, null);
        DelegationAuthTbs tbs = new DelegationAuthTbs(1, "agent-109", pu,
                new Reason("http", "Need to query users"),
                List.of(new Capability("http", "GET:/api/v1/users", new byte[]{0x01})),
                DelegationMode.AUTHORIZED, List.of(), 3600,
                Instant.parse("2026-08-18T00:00:00Z"), new byte[32]);
        Aic aic = new Aic(1, "agent-109", pu, tbs.capabilities, DelegationMode.AUTHORIZED, List.of(),
                DelegationAuthCrypto.sign(tbs, ca.getPrivate()), List.of());
        Instant now = Instant.parse("2026-08-18T00:00:00Z");
        X509CertificateHolder holder = AicCertificateBuilder.buildAgentCert(
                ca, new org.bouncycastle.asn1.x500.X500Name("CN=varwof-ca"), agent, aic,
                new org.bouncycastle.asn1.x500.X500Name("CN=agent-109"),
                BigInteger.valueOf(42), now, now.plusSeconds(3600),
                "spiffe://varwof.com/agent/agent-109");
        Aic parsed = AicCertificates.parseAic(holder);
        assertEquals(aic.agentId(), parsed.agentId());
        assertEquals(aic.principal(), parsed.principal());
        assertEquals(aic.capabilities(), parsed.capabilities());
        assertTrue(parsed.delegationAuthorization().isPresent());
        assertNull(AicCertificates.parsePrincipalAuthorization(holder));
    }
}