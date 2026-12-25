package com.varwof.aic;

import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.Security;
import java.security.SecureRandom;
import java.time.Instant;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** ML-DSA and Composite ML-DSA DelegationAuthorization sign/verify via BouncyCastle. */
class PqcDelegationAuthTest {

    @BeforeAll
    static void registerProvider() {
        if (Security.getProvider("BC") == null) {
            Security.addProvider(new BouncyCastleProvider());
        }
    }

    private static KeyPair generate(String alg) throws Exception {
        KeyPairGenerator g = KeyPairGenerator.getInstance(alg, "BC");
        return g.generateKeyPair();
    }

    private static DelegationAuthTbs tbs() {
        PrincipalUid pu = new PrincipalUid(1, "corp.com", "zhangsan", new byte[32], null);
        byte[] nonce = new byte[32];
        new SecureRandom().nextBytes(nonce);
        return new DelegationAuthTbs(1, "agent-pqc", pu,
                new Reason("MAINT", "scheduled maintenance"),
                List.of(new Capability("http", "GET:/api/v1/users", new byte[]{0x01})),
                DelegationMode.AUTHORIZED, List.of(), 3600,
                Instant.parse("2026-08-18T00:00:00Z"), nonce);
    }

    @Test
    void mlDsaSignVerifyAllParameterSets() throws Exception {
        for (String alg : new String[]{"ML-DSA-44", "ML-DSA-65", "ML-DSA-87"}) {
            KeyPair keys = generate(alg);
            DelegationAuthTbs tbs = tbs();
            DelegationAuthorization da = DelegationAuthCrypto.sign(tbs, keys.getPrivate());
            ASN1ObjectIdentifier expected = switch (alg) {
                case "ML-DSA-44" -> Oids.MLDSA44;
                case "ML-DSA-65" -> Oids.MLDSA65;
                default -> Oids.MLDSA87;
            };
            assertTrue(expected.equals(da.signatureAlgorithm().oid), alg + " auto OID");
            assertTrue(SigAlgorithms.isSupported(da.signatureAlgorithm().oid));
            assertTrue(DelegationAuthCrypto.verify(tbs, da, keys.getPublic()), alg + " verify");
            DelegationAuthTbs changed = new DelegationAuthTbs(1, "agent-OTHER", tbs.principalUid,
                    tbs.reason, tbs.capabilities, tbs.delegationMode, tbs.authorizationConstraints,
                    tbs.requestedLifetime, tbs.timestamp, tbs.nonce);
            assertFalse(DelegationAuthCrypto.verify(changed, da, keys.getPublic()), alg + " tampered");
            DelegationAuthorization withParams = new DelegationAuthorization(
                    da.reason(), da.requestedLifetime(), da.timestamp(), da.nonce(),
                    new AlgorithmIdentifier(da.signatureAlgorithm().oid, new byte[]{0x05, 0x00}),
                    da.signatureValue());
            assertFalse(DelegationAuthCrypto.verify(tbs, withParams, keys.getPublic()), alg + " params");
        }
    }

    @Test
    void compositeMlDsaSignVerify() throws Exception {
        record Case(String jca, ASN1ObjectIdentifier oid) {}
        Case[] cases = {
                new Case("MLDSA44-Ed25519-SHA512", Oids.COMPOSITE_MLDSA44_ED25519_SHA512),
                new Case("MLDSA65-ECDSA-P256-SHA512", Oids.COMPOSITE_MLDSA65_ECDSA_P256_SHA512),
                new Case("MLDSA87-RSA3072-PSS-SHA512", Oids.COMPOSITE_MLDSA87_RSA3072_PSS_SHA512),
                new Case("MLDSA87-Ed448-SHAKE256", Oids.COMPOSITE_MLDSA87_ED448_SHAKE256),
        };
        for (Case c : cases) {
            KeyPair keys = generate(c.jca());
            DelegationAuthTbs tbs = tbs();
            DelegationAuthorization da = DelegationAuthCrypto.sign(tbs, keys.getPrivate(), c.oid());
            assertTrue(c.oid().equals(da.signatureAlgorithm().oid));
            assertTrue(SigAlgorithms.isSupported(c.oid()));
            assertTrue(DelegationAuthCrypto.verify(tbs, da, keys.getPublic()), c.jca() + " verify");
            DelegationAuthTbs changed = new DelegationAuthTbs(1, "agent-OTHER", tbs.principalUid,
                    tbs.reason, tbs.capabilities, tbs.delegationMode, tbs.authorizationConstraints,
                    tbs.requestedLifetime, tbs.timestamp, tbs.nonce);
            assertFalse(DelegationAuthCrypto.verify(changed, da, keys.getPublic()), c.jca() + " tampered");
        }
    }
}
