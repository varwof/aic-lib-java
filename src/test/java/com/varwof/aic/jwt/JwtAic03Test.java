package com.varwof.aic.jwt;

import com.varwof.aic.AicException;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

import java.net.InetAddress;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PublicKey;
import java.security.Security;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** AIC -03 alignment: explicit PoP, RequirePQC, single-level depth, DA ver=3 binding. */
class JwtAic03Test {

    private static final long IAT = 1755500000L;
    private static final String AGENT_ID = "agent:db-analyst-01";
    private static final String REALM = "corp.com";
    private static final String PRINCIPAL_ID = "zhangsan";
    private static final String ISSUER = "https://ca.example.com/aic";
    private static final String AUDIENCE = "https://gw.example.com";

    @BeforeAll
    static void provider() {
        if (Security.getProvider("BC") == null) {
            Security.addProvider(new BouncyCastleProvider());
        }
    }

    private static KeyPair keyPair(String alg) throws Exception {
        if ("ES256".equals(alg)) {
            KeyPairGenerator g = KeyPairGenerator.getInstance("EC");
            g.initialize(256);
            return g.generateKeyPair();
        }
        return KeyPairGenerator.getInstance(alg, "BC").generateKeyPair();
    }

    private static byte[] serialize(Object o) {
        try {
            return JwtJson.MAPPER.writeValueAsBytes(o);
        } catch (Exception ex) {
            throw new RuntimeException(ex);
        }
    }

    private static final class Built {
        String token;
        Validator.VerifyOptions opts;
    }

    private static Built build(String alg, boolean chainDepthOne, boolean daVer3, boolean badBinding)
            throws Exception {
        return build(alg, chainDepthOne, daVer3, badBinding, "sha-256");
    }

    private static Built build(String alg, boolean chainDepthOne, boolean daVer3, boolean badBinding,
                               String principalHashAlg) throws Exception {
        KeyPair principal = keyPair(alg);
        KeyPair issuer = keyPair(alg);
        String keyHash = KeyHash.spkiHashPub(principal.getPublic(), principalHashAlg);
        String sha256KeyHash = KeyHash.spkiHashPub(principal.getPublic(), "sha-256");
        String jkt = KeyHash.keyHashOf(principal.getPublic(), "jkt");
        byte[] n = new byte[32];
        new java.security.SecureRandom().nextBytes(n);
        String nonce = Jws.b64uEncode(n);

        Claims.DaClaims da = new Claims.DaClaims();
        da.ver = daVer3 ? 3 : 2;
        da.iss = REALM + ":" + PRINCIPAL_ID;
        da.sub = AGENT_ID;
        da.aud = new Claims.Audience(List.of(ISSUER));
        da.exp = IAT + 3600;
        da.iat = IAT;
        da.jti = nonce;
        da.agentId = AGENT_ID;
        da.principal = new Claims.Principal(REALM, PRINCIPAL_ID, keyHash, principalHashAlg);
        da.reason = new Claims.Reason("DATA_ANALYSIS", "window");
        da.capabilities = new ArrayList<>(List.of(
                new Claims.Capability("database", "query:SELECT", JwtJson.parse("{\"max_rows\":100}"))));
        da.delegationMode = Validator.MODE_AUTHORIZED;
        da.requestedLifetime = 3600;
        da.ts = IAT;
        da.nonce = nonce;
        if (daVer3) {
            String binding = badBinding
                    ? Jws.b64uEncode(new byte[32])
                    : sha256KeyHash;
            da.agentKeyBinding = new Claims.AgentKeyBinding("sha-256", binding);
        }
        String daToken = Jws.signCompact(
                serialize(new Claims.Header(alg, Validator.TYP_DA, "principal-1")),
                serialize(da), alg, principal.getPrivate());

        Claims.OuterClaims outer = new Claims.OuterClaims();
        outer.iss = ISSUER;
        outer.sub = AGENT_ID;
        outer.aud = new Claims.Audience(List.of(AUDIENCE));
        outer.iat = IAT;
        outer.exp = IAT + 3600;
        outer.jti = nonce;
        outer.cnf = new Claims.Cnf(jkt);
        outer.aic = new Claims.AicClaims(1,
                new Claims.Principal(REALM, PRINCIPAL_ID, keyHash, principalHashAlg),
                Validator.MODE_AUTHORIZED, new ArrayList<>(da.capabilities));
        outer.aic.chainDepth = chainDepthOne ? 1 : 0;
        outer.aic.maxDepth = 1;
        outer.da = daToken;
        String token = Jws.signCompact(
                serialize(new Claims.Header(alg, Validator.TYP_OUTER, "ca-2026-01")),
                serialize(outer), alg, issuer.getPrivate());

        Validator.VerifyOptions opts = new Validator.VerifyOptions();
        opts.now = Instant.ofEpochSecond(IAT + 60);
        opts.expectedIssuer = ISSUER;
        opts.expectedAudience = List.of(AUDIENCE);
        opts.issuerKeys = Map.of("ca-2026-01", issuer.getPublic());
        opts.principalJwks = Map.of("principal-1", principal.getPublic());
        opts.presenterKey = principal.getPublic();
        opts.nonceStore = NonceStore.newMemNonceStore();
        Constraints.RequestContext ctx = new Constraints.RequestContext();
        ctx.now = Instant.ofEpochSecond(IAT + 60);
        ctx.sourceIp = InetAddress.getByName("10.1.2.3");
        ctx.concurrentCount = 1;
        opts.requestContext = ctx;

        Built b = new Built();
        b.token = token;
        b.opts = opts;
        return b;
    }

    @Test
    void principalHashAlgSupportsSha3() throws Exception {
        for (String h : new String[]{"sha3-256", "sha3-384", "sha3-512"}) {
            Built b = build("ES256", false, false, false, h);
            assertDoesNotThrow(() -> Validator.validate(b.token, b.opts));
        }
        assertTrue(KeyHash.SUPPORTED_HASH_ALGS.containsKey("sha3-256"));
        assertTrue(KeyHash.SUPPORTED_HASH_ALGS.containsKey("sha3-384"));
        assertTrue(KeyHash.SUPPORTED_HASH_ALGS.containsKey("sha3-512"));
    }

    @Test
    void missingPresenterRejectedUnlessExplicitlyUnconstrainedBearer() throws Exception {
        Built b = build("ES256", false, false, false);
        b.opts.presenterKey = null;
        AicException ex = assertThrows(AicException.class, () -> Validator.validate(b.token, b.opts));
        assertTrue(ex.getMessage().contains("cnf proof-of-possession required"), ex.getMessage());
        b.opts.allowUnconstrainedBearer = true;
        b.opts.nonceStore = NonceStore.newMemNonceStore();
        assertDoesNotThrow(() -> Validator.validate(b.token, b.opts));
    }

    @Test
    void requirePqcRejectsClassicalOuterAndAcceptsMlDsa() throws Exception {
        Built classical = build("ES256", false, false, false);
        classical.opts.requirePQC = true;
        AicException ex = assertThrows(AicException.class,
                () -> Validator.validate(classical.token, classical.opts));
        assertTrue(ex.getMessage().contains("deployment policy requires ML-DSA"), ex.getMessage());

        Built pqc = build("ML-DSA-65", false, false, false);
        pqc.opts.requirePQC = true;
        assertDoesNotThrow(() -> Validator.validate(pqc.token, pqc.opts));
    }

    @Test
    void chainDepthAboveZeroRejected() throws Exception {
        Built b = build("ES256", true, false, false);
        AicException ex = assertThrows(AicException.class, () -> Validator.validate(b.token, b.opts));
        assertTrue(ex.getMessage().contains("chain_depth 1 not supported"), ex.getMessage());
    }

    @Test
    void daVer3BindingIsRequiredAndBoundToPresenter() throws Exception {
        Built ok = build("ES256", false, true, false);
        assertDoesNotThrow(() -> Validator.validate(ok.token, ok.opts));

        Built wrong = build("ES256", false, true, true);
        AicException ex = assertThrows(AicException.class, () -> Validator.validate(wrong.token, wrong.opts));
        assertTrue(ex.getMessage().contains("agent_key_binding does not match the presenter key"),
                ex.getMessage());

        // A ver=3 DA cannot be checked without the presenter key.
        Built missing = build("ES256", false, true, false);
        missing.opts.presenterKey = null;
        missing.opts.allowUnconstrainedBearer = true;
        AicException missingEx = assertThrows(AicException.class,
                () -> Validator.validate(missing.token, missing.opts));
        assertTrue(missingEx.getMessage().contains("cannot be checked against cnf"), missingEx.getMessage());
    }

    @Test
    void legacyDaVer2MustNotCarryBinding() throws Exception {
        Claims.DaClaims da = new Claims.DaClaims();
        da.ver = 2;
        da.agentKeyBinding = new Claims.AgentKeyBinding("sha-256", Base64.getUrlEncoder().withoutPadding()
                .encodeToString(new byte[32]));
        String forged = Jws.signCompact(
                serialize(new Claims.Header("ES256", Validator.TYP_DA, "principal-1")),
                serialize(da), "ES256", keyPair("ES256").getPrivate());
        AicException ex = assertThrows(AicException.class,
                () -> Validator.validateDa(forged, new Validator.VerifyOptions()));
        assertTrue(ex.getMessage().contains("ver must be 3 to carry agent_key_binding"), ex.getMessage());
    }
}
