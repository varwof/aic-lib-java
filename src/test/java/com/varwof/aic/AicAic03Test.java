package com.varwof.aic;

import com.varwof.aic.cert.AicCertificateBuilder;
import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.cert.X509CertificateHolder;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

import java.math.BigInteger;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.Security;
import java.time.Instant;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** AIC -03 alignment: DDC validation and AlgorithmPolicy.RequirePQC. */
class AicAic03Test {

    @BeforeAll
    static void provider() {
        if (Security.getProvider("BC") == null) {
            Security.addProvider(new BouncyCastleProvider());
        }
    }

    private static byte[] bytes(int n, int v) {
        byte[] b = new byte[n];
        java.util.Arrays.fill(b, (byte) v);
        return b;
    }

    private static Aic aic(ASN1ObjectIdentifier sigAlg, List<ExtField> exts) {
        PrincipalUid pu = new PrincipalUid(1, "corp.com", "zhangsan", bytes(32, 1), null);
        DelegationAuthorization da = new DelegationAuthorization(
                new Reason("http", "Need to query users"), 3600,
                Instant.parse("2026-08-18T00:00:00Z"), bytes(32, 2),
                new AlgorithmIdentifier(sigAlg), new byte[70]);
        return new Aic(1, "agent-109", pu,
                List.of(new Capability("http", "GET:/api/v1/users")),
                DelegationMode.AUTHORIZED, List.of(), da, exts);
    }

    @Test
    void delegationDepthControlEnforcesSingleLevel() {
        ExtField ok = new ExtField(Oids.DELEGATION_DEPTH_CONTROL, true,
                new DelegationDepthControl(0, 1).encode());
        assertDoesNotThrow(() -> AicValidator.validate(aic(Oids.ECDSA_WITH_SHA256, List.of(ok))));

        ExtField nested = new ExtField(Oids.DELEGATION_DEPTH_CONTROL, false,
                new DelegationDepthControl(1, 2).encode());
        AicException ex = assertThrows(AicException.class,
                () -> AicValidator.validate(aic(Oids.ECDSA_WITH_SHA256, List.of(nested))));
        assertTrue(ex.getMessage().contains("chainDepth 1 not supported"), ex.getMessage());

        ExtField badRange = new ExtField(Oids.DELEGATION_DEPTH_CONTROL, false,
                new DelegationDepthControl(0, 256).encode());
        assertThrows(AicException.class,
                () -> AicValidator.validate(aic(Oids.ECDSA_WITH_SHA256, List.of(badRange))));
    }

    @Test
    void requirePqcPolicyRejectsClassicalAndAcceptsMlDsa() throws Exception {
        AlgorithmPolicy policy = AlgorithmPolicy.pqcRequired();
        Aic classical = aic(Oids.ECDSA_WITH_SHA256, List.of());
        AicException ex = assertThrows(AicException.class,
                () -> AicValidator.validateAICPolicy(classical, policy));
        assertTrue(ex.getMessage().contains("deployment policy requires ML-DSA"), ex.getMessage());
        assertDoesNotThrow(() -> AicValidator.validateAICPolicy(classical, AlgorithmPolicy.none()));

        Aic pqc = aic(Oids.MLDSA65, List.of());
        assertDoesNotThrow(() -> AicValidator.validateAICPolicy(pqc, policy));

        KeyPair ml = KeyPairGenerator.getInstance("ML-DSA-65", "BC").generateKeyPair();
        KeyPair ec = KeyPairGenerator.getInstance("EC").generateKeyPair();
        assertTrue(AicValidator.isPQCPublicKey(ml.getPublic()));
        assertFalse(AicValidator.isPQCPublicKey(ec.getPublic()));
    }

    @Test
    void certificatePolicyChecksOuterSignatureAndSubjectKey() throws Exception {
        AlgorithmPolicy policy = AlgorithmPolicy.pqcRequired();
        KeyPair mlCa = KeyPairGenerator.getInstance("ML-DSA-65", "BC").generateKeyPair();
        KeyPair mlAgent = KeyPairGenerator.getInstance("ML-DSA-65", "BC").generateKeyPair();
        X509CertificateHolder pqcCert = AicCertificateBuilder.buildAgentCert(
                mlCa, new X500Name("CN=varwof-ca"), mlAgent,
                aic(Oids.MLDSA65, List.of()),
                new X500Name("CN=agent-pqc"), BigInteger.valueOf(42),
                Instant.parse("2026-08-18T00:00:00Z"),
                Instant.parse("2026-08-18T01:00:00Z"), null);
        assertDoesNotThrow(() -> AicValidator.validateCertificatePolicy(pqcCert, policy));

        KeyPair ecCa = KeyPairGenerator.getInstance("EC").generateKeyPair();
        KeyPair ecAgent = KeyPairGenerator.getInstance("EC").generateKeyPair();
        X509CertificateHolder ecCert = AicCertificateBuilder.buildAgentCert(
                ecCa, new X500Name("CN=varwof-ca"), ecAgent,
                aic(Oids.ECDSA_WITH_SHA256, List.of()),
                new X500Name("CN=agent-ec"), BigInteger.valueOf(43),
                Instant.parse("2026-08-18T00:00:00Z"),
                Instant.parse("2026-08-18T01:00:00Z"), null);
        AicException ex = assertThrows(AicException.class,
                () -> AicValidator.validateCertificatePolicy(ecCert, policy));
        assertTrue(ex.getMessage().contains("not ML-DSA or Composite ML-DSA"), ex.getMessage());
    }
}
