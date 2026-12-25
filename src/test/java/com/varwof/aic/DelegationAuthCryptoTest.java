package com.varwof.aic;

import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo;
import org.junit.jupiter.api.Test;

import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.SecureRandom;
import java.time.Instant;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * DelegationAuthorization signing/verification and cross-field checks.
 */
class DelegationAuthCryptoTest {

    private static KeyPair ecKeyPair() throws Exception {
        KeyPairGenerator g = KeyPairGenerator.getInstance("EC");
        g.initialize(256, new SecureRandom());
        return g.generateKeyPair();
    }

    private static DelegationAuthTbs tbs() {
        PrincipalUid pu = new PrincipalUid(1, "corp.com", "zhangsan", new byte[32], null);
        byte[] nonce = new byte[32];
        new SecureRandom().nextBytes(nonce);
        return new DelegationAuthTbs(1, "agent-109", pu,
                new Reason("http", "Need to query users"),
                List.of(new Capability("http", "GET:/api/v1/users", new byte[]{0x01})),
                DelegationMode.AUTHORIZED, List.of(), 3600,
                Instant.parse("2026-08-18T00:00:00Z"), nonce);
    }

    private static DelegationAuthTbs tbsWithNonce(byte[] nonce) {
        PrincipalUid pu = new PrincipalUid(1, "corp.com", "zhangsan", new byte[32], null);
        return new DelegationAuthTbs(1, "agent-109", pu,
                new Reason("http", "Need to query users"),
                List.of(new Capability("http", "GET:/api/v1/users", new byte[]{0x01})),
                DelegationMode.AUTHORIZED, List.of(), 3600,
                Instant.parse("2026-08-18T00:00:00Z"), nonce);
    }

    @Test
    void signAndVerifyEcRoundTrip() throws Exception {
        KeyPair keys = ecKeyPair();
        DelegationAuthTbs tbs = tbs();
        DelegationAuthorization da = DelegationAuthCrypto.sign(tbs, keys.getPrivate());
        assertTrue(da.isPresent());
        assertTrue(SigAlgorithms.isSupported(da.signatureAlgorithm().oid));
        assertTrue(DelegationAuthCrypto.verify(tbs, da, keys.getPublic()),
                "fresh signature must verify");
    }

    @Test
    void verifyRejectsTamperedTbs() throws Exception {
        KeyPair keys = ecKeyPair();
        DelegationAuthTbs tbs = tbs();
        DelegationAuthorization da = DelegationAuthCrypto.sign(tbs, keys.getPrivate());

        DelegationAuthTbs tampered = tbsWithNonce(tbs.nonce); // same content; agentId differs? no -
        // force an actual change in agentId:
        DelegationAuthTbs changed = new DelegationAuthTbs(1, "agent-OTHER", tbs.principalUid,
                tbs.reason, tbs.capabilities, tbs.delegationMode, tbs.authorizationConstraints,
                tbs.requestedLifetime, tbs.timestamp, tbs.nonce);
        assertFalse(DelegationAuthCrypto.verify(changed, da, keys.getPublic()));
        assertFalse(DelegationAuthCrypto.verify(tbs, new DelegationAuthorization(
                da.reason(), da.requestedLifetime(), da.timestamp(), da.nonce(),
                da.signatureAlgorithm(), new byte[64]), keys.getPublic()));
    }

    @Test
    void signingRequiresNonce() throws Exception {
        DelegationAuthTbs noNonce = tbsWithNonce(null);
        assertThrows(AicException.class, () -> DelegationAuthCrypto.sign(noNonce, ecKeyPair().getPrivate()));
    }

    @Test
    void verifyAicPipeline() throws Exception {
        KeyPair keys = ecKeyPair();
        byte[] spki = SubjectPublicKeyInfo.getInstance(keys.getPublic().getEncoded()).getEncoded();
        byte[] hash = HashAlgorithms.keyHashFromSpki(Oids.SHA256, spki);
        PrincipalUid pu = new PrincipalUid(1, "corp.com", "zhangsan", hash, null);
        byte[] nonce = new byte[32];
        new SecureRandom().nextBytes(nonce);
        DelegationAuthTbs tbs = new DelegationAuthTbs(1, "agent-109", pu,
                new Reason("http", "Need to query users"),
                List.of(new Capability("http", "GET:/api/v1/users", new byte[]{0x01})),
                DelegationMode.AUTHORIZED, List.of(), 3600,
                Instant.parse("2026-08-18T00:00:00Z"), nonce);

        Aic aic = new Aic(1, "agent-109", pu, tbs.capabilities, DelegationMode.AUTHORIZED, List.of(),
                DelegationAuthCrypto.sign(tbs, keys.getPrivate()), List.of());
        assertTrue(DelegationAuthCrypto.verifyAic(aic, keys.getPublic()));

        Aic evil = new Aic(1, "agent-OTHER", aic.principalUid(), aic.capabilities(),
                aic.delegationMode(), aic.authorizationConstraints(), aic.delegationAuthorization(), aic.extensions());
        assertFalse(DelegationAuthCrypto.verifyAic(evil, keys.getPublic()));
    }

    @Test
    void verifyAicVersion2BindsToTheAgentSpki() throws Exception {
        // Mirrors Go VerifyDelegationAuthWithAgent: a DA version 2 is bound to
        // the agent's SPKI, so it verifies only with the binding recomputed
        // from the certificate that actually carries the AIC.
        KeyPair principal = ecKeyPair();
        KeyPair agent = ecKeyPair();
        byte[] agentSpki = SubjectPublicKeyInfo.getInstance(agent.getPublic().getEncoded()).getEncoded();
        byte[] wrongSpki = SubjectPublicKeyInfo.getInstance(ecKeyPair().getPublic().getEncoded()).getEncoded();

        PrincipalUid pu = new PrincipalUid(1, "corp.com", "zhangsan",
                HashAlgorithms.keyHashFromSpki(Oids.SHA256,
                        SubjectPublicKeyInfo.getInstance(principal.getPublic().getEncoded()).getEncoded()), null);
        byte[] nonce = new byte[32];
        new SecureRandom().nextBytes(nonce);

        DelegationAuthTbs tbs = new DelegationAuthTbs(
                DelegationAuthCrypto.DA_VERSION2, "gateway-agent", pu,
                new Reason("ops", "bind to the agent key"),
                List.of(new Capability("db", "query:SELECT")),
                DelegationMode.AUTHORIZED, List.of(), 3600,
                Instant.parse("2026-08-18T00:00:00Z"), nonce,
                DelegationAuthCrypto.makeAgentKeyBinding(agentSpki));
        Aic aic = new Aic(DelegationAuthCrypto.DA_VERSION2, "gateway-agent", pu,
                tbs.capabilities, DelegationMode.AUTHORIZED, List.of(),
                DelegationAuthCrypto.sign(tbs, principal.getPrivate()), List.of());

        assertTrue(DelegationAuthCrypto.verifyAic(aic, principal.getPublic(), agentSpki),
                "v2 DA must verify with the binding over the presenting certificate's SPKI");
        assertFalse(DelegationAuthCrypto.verifyAic(aic, principal.getPublic(), wrongSpki),
                "a different agent key under the same DA must not verify (key-swap closed)");
        assertFalse(DelegationAuthCrypto.verifyAic(aic, principal.getPublic()),
                "v2 without the agent certificate must be refused");
        assertFalse(DelegationAuthCrypto.verifyAic(aic, agent.getPublic(), agentSpki),
                "the DA must not verify under a different principal key");
    }

    @Test
    void verifyAicVersion1IgnoresAnAgentSpki() throws Exception {
        // A version-1 DA has no binding: it verifies with the principal key
        // whether or not an agent SPKI is supplied, and any agent SPKI matches.
        KeyPair principal = ecKeyPair();
        byte[] spki = SubjectPublicKeyInfo.getInstance(principal.getPublic().getEncoded()).getEncoded();
        PrincipalUid pu = new PrincipalUid(1, "corp.com", "zhangsan",
                HashAlgorithms.keyHashFromSpki(Oids.SHA256, spki), null);
        byte[] nonce = new byte[32];
        new SecureRandom().nextBytes(nonce);
        DelegationAuthTbs tbs = new DelegationAuthTbs(1, "agent-109", pu,
                new Reason("http", "Need to query users"),
                List.of(new Capability("http", "GET:/api/v1/users", new byte[]{0x01})),
                DelegationMode.AUTHORIZED, List.of(), 3600,
                Instant.parse("2026-08-18T00:00:00Z"), nonce);
        Aic aic = new Aic(1, "agent-109", pu, tbs.capabilities, DelegationMode.AUTHORIZED, List.of(),
                DelegationAuthCrypto.sign(tbs, principal.getPrivate()), List.of());

        assertTrue(DelegationAuthCrypto.verifyAic(aic, principal.getPublic()),
                "v1 must keep verifying without an agent SPKI");
        assertTrue(DelegationAuthCrypto.verifyAic(aic, principal.getPublic(), spki),
                "v1 must still verify when an agent SPKI is supplied");
    }

    @Test
    void agentKeyBindingRequiresExplicitSha256And32Bytes() throws Exception {
        KeyPair keys = ecKeyPair();
        byte[] spki = SubjectPublicKeyInfo.getInstance(keys.getPublic().getEncoded()).getEncoded();
        AgentKeyBinding ok = DelegationAuthCrypto.makeAgentKeyBinding(spki);
        DelegationAuthCrypto.validateAgentKeyBinding(ok);
        assertTrue(ok.keyHash.length == 32);
        assertThrows(AicException.class,
                () -> DelegationAuthCrypto.validateAgentKeyBinding(new AgentKeyBinding(ok.keyHash, null)));
        assertThrows(AicException.class,
                () -> DelegationAuthCrypto.validateAgentKeyBinding(
                        new AgentKeyBinding(new byte[48], new AlgorithmIdentifier(Oids.SHA384))));
        assertThrows(AicException.class,
                () -> DelegationAuthCrypto.validateAgentKeyBinding(
                        new AgentKeyBinding(new byte[31], new AlgorithmIdentifier(Oids.SHA256))));
    }

    @Test
    void ecdsaDerRsConversion() throws Exception {
        KeyPair keys = ecKeyPair();
        DelegationAuthTbs tbs = tbs();
        DelegationAuthorization da = DelegationAuthCrypto.sign(tbs, keys.getPrivate());

        int size = Ecdsa.coordBytes(256);
        byte[] rs = Ecdsa.derToRs(da.signatureValue(), 256);
        assertTrue(rs.length == size * 2);
        byte[] back = Ecdsa.rsToDer(rs, 256);
        assertArrayEquals(da.signatureValue(), back, "DER<->rs must round trip");
    }
}