package com.varwof.aic;

import com.varwof.aic.cert.AicCertificateBuilder;
import com.varwof.aic.cert.AicCertificates;
import com.varwof.aic.cert.CertificateRequests;
import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.cert.X509CertificateHolder;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.pkcs.PKCS10CertificationRequest;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;

import java.io.InputStream;
import java.math.BigInteger;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.Security;
import java.time.Instant;
import java.util.Base64;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** Shared PQC-aware certificate chain and CSR APIs (ML-DSA + Composite ML-DSA). */
class CertificateChainAndCsrTest {

    @BeforeAll
    static void provider() {
        if (Security.getProvider("BC") == null) {
            Security.addProvider(new BouncyCastleProvider());
        }
    }

    private static KeyPair keyPair(String alg) throws Exception {
        return KeyPairGenerator.getInstance(alg, "BC").generateKeyPair();
    }

    private static PrincipalAuthorization pa() {
        return new PrincipalAuthorization(1,
                List.of(new Capability("http", "GET")), List.of(),
                new DelegationPolicy(1, 8, 1, null), List.of());
    }

    private static Aic agentAic(KeyPair ca, ASN1ObjectIdentifier os, Instant now) {
        byte[] keyHash = new byte[32];
        PrincipalUid pu = new PrincipalUid(1, "corp.com", "zhangsan", keyHash, null);
        DelegationAuthTbs tbs = new DelegationAuthTbs(1, "agent-pqc", pu,
                new Reason("MAINT", "scheduled maintenance"),
                List.of(new Capability("http", "GET:/api/v1/users", new byte[]{0x01})),
                DelegationMode.AUTHORIZED, List.of(), 3600, now, new byte[32]);
        return new Aic(1, "agent-pqc", pu, tbs.capabilities, DelegationMode.AUTHORIZED,
                List.of(), DelegationAuthCrypto.sign(tbs, ca.getPrivate(), os), List.of());
    }

    @Test
    void mlDsaAndCompositeChainsAndCsrsVerify() throws Exception {
        record Case(String alg, ASN1ObjectIdentifier oid) {}
        Case[] cases = {
                new Case("ML-DSA-65", Oids.MLDSA65),
                new Case("MLDSA65-ECDSA-P256-SHA512", Oids.COMPOSITE_MLDSA65_ECDSA_P256_SHA512),
        };
        Instant now = Instant.parse("2026-08-18T00:00:00Z");
        for (Case c : cases) {
            KeyPair ca = keyPair(c.alg());
            KeyPair leafKeys = keyPair(c.alg());
            X500Name caName = new X500Name("CN=varwof-ca-" + c.alg());
            X509CertificateHolder caCert = AicCertificateBuilder.buildPrincipalCert(
                    ca, pa(), caName, BigInteger.ONE, now, now.plusSeconds(3600));
            Aic aic = agentAic(ca, c.oid(), now);
            X509CertificateHolder leaf = AicCertificateBuilder.buildAgentCert(
                    ca, caName, leafKeys, aic,
                    new X500Name("CN=agent-pqc-" + c.alg()), BigInteger.TWO,
                    now, now.plusSeconds(3600), null);

            assertEquals(c.oid(), AicCertificates.certificateSignatureOid(leaf), c.alg());
            assertTrue(AicCertificates.isPqcCertificate(leaf), c.alg());
            assertFalse(AicCertificates.isPqcCertificate(
                    AicCertificateBuilder.buildPrincipalCert(
                            keyPair("EC"), pa(), new X500Name("CN=ec-ca"), BigInteger.TEN,
                            now, now.plusSeconds(3600))), "EC CA must not be classified as PQC");
            assertArrayEquals(leafKeys.getPublic().getEncoded(), AicCertificates.spkiDer(leaf), c.alg());
            assertArrayEquals(leafKeys.getPublic().getEncoded(),
                    AicCertificates.certificatePublicKey(leaf).getEncoded(), c.alg());

            assertDoesNotThrow(() -> AicCertificates.checkSignatureFrom(leaf, caCert), c.alg());
            assertDoesNotThrow(() -> AicCertificates.checkSignature(
                    leaf, caCert.getSubjectPublicKeyInfo()), c.alg());

            // A principal cert's AIC extension has no CA key usage problem, but a
            // different CA key must fail signature verification.
            KeyPair otherCa = keyPair(c.alg());
            X509CertificateHolder otherCaCert = AicCertificateBuilder.buildPrincipalCert(
                    otherCa, pa(), new X500Name("CN=other-" + c.alg()), BigInteger.valueOf(3),
                    now, now.plusSeconds(3600));
            assertThrows(AicException.class,
                    () -> AicCertificates.checkSignatureFrom(leaf, otherCaCert), c.alg());

            List<List<X509CertificateHolder>> chains = AicCertificates.verifyCertificateChain(
                    leaf, List.of(), List.of(caCert), now.plusSeconds(60));
            assertEquals(1, chains.size(), c.alg());
            assertEquals(2, chains.get(0).size(), c.alg());
            assertEquals(caCert, chains.get(0).get(1), c.alg());
            assertThrows(AicException.class, () -> AicCertificates.verifyCertificateChain(
                    leaf, List.of(), List.of(caCert), now.plusSeconds(7200)), c.alg());

            String pem = CertificateRequests.buildPem(
                    ca.getPrivate(), ca.getPublic(), new X500Name("CN=csr-" + c.alg()));
            PKCS10CertificationRequest csr = CertificateRequests.parsePem(pem);
            assertDoesNotThrow(() -> CertificateRequests.checkSignature(csr), c.alg());
            assertArrayEquals(ca.getPublic().getEncoded(),
                    csr.getSubjectPublicKeyInfo().getEncoded(), c.alg());
            assertDoesNotThrow(() -> CertificateRequests.parseAndVerify(csr.getEncoded()), c.alg());
        }
    }

    @Test
    void verifiesGoPqcCertificateChainAndCsrVector() throws Exception {
        InputStream in = getClass().getResourceAsStream("/cross-language/pqc/pqc-interop.json");
        assertTrue(in != null, "missing Go PQC interop fixture");
        JsonNode doc = new ObjectMapper().readTree(in);
        assertEquals("go", doc.get("producer").asText());
        assertEquals("ML-DSA-65", doc.get("alg").asText());
        byte[] caDer = Base64.getDecoder().decode(doc.get("ca_cert_b64").asText());
        byte[] leafDer = Base64.getDecoder().decode(doc.get("leaf_cert_b64").asText());
        byte[] csrDer = Base64.getDecoder().decode(doc.get("csr_b64").asText());
        byte[] caSpki = Base64.getDecoder().decode(doc.get("ca_spki_b64").asText());
        byte[] leafSpki = Base64.getDecoder().decode(doc.get("leaf_spki_b64").asText());

        X509CertificateHolder ca = new X509CertificateHolder(caDer);
        X509CertificateHolder leaf = new X509CertificateHolder(leafDer);
        assertEquals(Oids.MLDSA65, AicCertificates.certificateSignatureOid(ca));
        assertEquals(Oids.MLDSA65, AicCertificates.certificateSignatureOid(leaf));
        assertTrue(AicCertificates.isPqcCertificate(ca));
        assertTrue(AicCertificates.isPqcCertificate(leaf));
        assertArrayEquals(caSpki, AicCertificates.spkiDer(ca));
        assertArrayEquals(leafSpki, AicCertificates.spkiDer(leaf));
        assertDoesNotThrow(() -> AicCertificates.checkSignatureFrom(leaf, ca));
        List<List<X509CertificateHolder>> chains = AicCertificates.verifyCertificateChain(
                leaf, List.of(), List.of(ca), Instant.parse(doc.get("now").asText()));
        assertEquals(1, chains.size());
        assertEquals(2, chains.get(0).size());

        PKCS10CertificationRequest csr = CertificateRequests.parseAndVerify(csrDer);
        assertArrayEquals(leafSpki, csr.getSubjectPublicKeyInfo().getEncoded());
    }
}
