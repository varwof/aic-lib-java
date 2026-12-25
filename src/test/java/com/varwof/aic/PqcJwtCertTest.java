package com.varwof.aic;

import com.varwof.aic.cert.AicCertificateBuilder;
import com.varwof.aic.cert.AicCertificates;
import com.varwof.aic.jwt.CertJwk;
import com.varwof.aic.jwt.Claims;
import com.varwof.aic.jwt.Jws;
import com.varwof.aic.jwt.KeyHash;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.cert.X509CertificateHolder;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.io.ByteArrayInputStream;
import java.io.InputStream;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.security.KeyFactory;
import java.security.PublicKey;
import java.security.Signature;
import java.security.cert.CertificateFactory;
import java.security.spec.X509EncodedKeySpec;
import java.util.Base64;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.Security;
import java.security.cert.X509Certificate;
import java.time.Instant;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** PQC JOSE/JWK and X.509 certificate round trips via BouncyCastle. */
class PqcJwtCertTest {

    @BeforeAll
    static void provider() {
        if (Security.getProvider("BC") == null) {
            Security.addProvider(new BouncyCastleProvider());
        }
    }

    private static KeyPair keyPair(String alg) throws Exception {
        return KeyPairGenerator.getInstance(alg, "BC").generateKeyPair();
    }

    private static DelegationAuthTbs tbs() {
        PrincipalUid pu = new PrincipalUid(1, "corp.com", "zhangsan", new byte[32], null);
        return new DelegationAuthTbs(1, "agent-pqc", pu,
                new Reason("MAINT", "scheduled maintenance"),
                List.of(new Capability("http", "GET:/api/v1/users", new byte[]{0x01})),
                DelegationMode.AUTHORIZED, List.of(), 3600,
                Instant.parse("2026-08-18T00:00:00Z"), new byte[32]);
    }

    @Test
    void mldsaJwkRoundTripAndThumbprint() throws Exception {
        for (String alg : new String[]{"ML-DSA-44", "ML-DSA-65", "ML-DSA-87"}) {
            KeyPair keys = keyPair(alg);
            KeyHash.Jwk jwk = KeyHash.publicKeyToJwk(keys.getPublic());
            assertEquals("AKP", jwk.kty, alg);
            assertEquals(alg, jwk.alg, alg);
            assertTrue(jwk.pub != null && !jwk.pub.isEmpty(), alg);
            assertArrayEquals(keys.getPublic().getEncoded(), KeyHash.jwkToPublic(jwk).getEncoded(), alg);

            String canonical = "{\"alg\":\"" + alg + "\",\"kty\":\"AKP\",\"pub\":\"" + jwk.pub + "\"}";
            byte[] digest = java.security.MessageDigest.getInstance("SHA-256")
                    .digest(canonical.getBytes(StandardCharsets.US_ASCII));
            assertEquals(Jws.b64uEncode(digest), KeyHash.jwkThumbprint(jwk), alg);
            assertEquals(alg, CertJwk.algForPublicKey(keys.getPublic()), alg);
        }
    }

    @Test
    void mldsaJwsSignVerifyAndEd25519Alias() throws Exception {
        for (String alg : new String[]{"ML-DSA-44", "ML-DSA-65", "ML-DSA-87"}) {
            KeyPair keys = keyPair(alg);
            byte[] header = ("{\"alg\":\"" + alg + "\",\"typ\":\"aic+jwt\"}")
                    .getBytes(StandardCharsets.US_ASCII);
            byte[] payload = "{\"sub\":\"agent-109\"}".getBytes(StandardCharsets.US_ASCII);
            String token = Jws.signCompact(header, payload, alg, keys.getPrivate());
            Jws.verifyCompact(token, alg, keys.getPublic());
            assertThrows(AicException.class, () -> Jws.verifyCompact(token + "x", alg, keys.getPublic()));
        }

        KeyPair ed = keyPair("Ed25519");
        byte[] header = "{\"alg\":\"Ed25519\",\"typ\":\"aic+jwt\"}".getBytes(StandardCharsets.US_ASCII);
        byte[] payload = "{\"sub\":\"agent-109\"}".getBytes(StandardCharsets.US_ASCII);
        String token = Jws.signCompact(header, payload, "Ed25519", ed.getPrivate());
        Jws.verifyCompact(token, "Ed25519", ed.getPublic());
    }

    @Test
    void mldsaCertificateRoundTripAndCertJwk() throws Exception {
        KeyPair ca = keyPair("ML-DSA-65");
        KeyPair agent = keyPair("ML-DSA-65");
        DelegationAuthTbs tbs = tbs();
        byte[] caSpki = ca.getPublic().getEncoded();
        PrincipalUid pu = new PrincipalUid(1, "corp.com", "zhangsan",
                HashAlgorithms.keyHashFromSpki(Oids.SHA256, caSpki), null);
        DelegationAuthTbs bound = new DelegationAuthTbs(1, "agent-pqc", pu, tbs.reason, tbs.capabilities,
                tbs.delegationMode, tbs.authorizationConstraints, tbs.requestedLifetime, tbs.timestamp, tbs.nonce);
        Aic aic = new Aic(1, "agent-pqc", pu, bound.capabilities, DelegationMode.AUTHORIZED, List.of(),
                DelegationAuthCrypto.sign(bound, ca.getPrivate()), List.of());
        Instant now = Instant.parse("2026-08-18T00:00:00Z");
        X509CertificateHolder holder = AicCertificateBuilder.buildAgentCert(
                ca, new X500Name("CN=varwof-ca"), agent, aic,
                new X500Name("CN=agent-pqc"), BigInteger.valueOf(42), now, now.plusSeconds(3600), null);
        X509Certificate cert = AicCertificateBuilder.toJca(holder);
        cert.verify(ca.getPublic(), "BC");
        assertEquals("agent-pqc", AicCertificates.parseAic(holder).agentId());

        KeyHash.Jwk jwk = CertJwk.certToJwk(cert);
        assertEquals("AKP", jwk.kty);
        assertEquals("ML-DSA-65", jwk.alg);
        assertEquals("ML-DSA-65", CertJwk.algForPublicKey(agent.getPublic()));
        assertArrayEquals(agent.getPublic().getEncoded(), KeyHash.jwkToPublic(jwk).getEncoded());
        assertEquals(KeyHash.spkiHash(agent.getPublic().getEncoded(), "sha-256"), jwk.kid);

        KeyHash.PrincipalKeyMaterial material = new KeyHash.PrincipalKeyMaterial(List.of(cert), null);
        Claims.Principal principal = new Claims.Principal("corp.com", "agent-pqc", jwk.kid, "sha-256");
        assertArrayEquals(agent.getPublic().getEncoded(), material.lookupByBinding(principal).getEncoded());
        KeyHash.Jwk agentJwk = KeyHash.publicKeyToJwk(agent.getPublic());
        assertEquals(KeyHash.jwkThumbprint(agentJwk), KeyHash.keyHashOf(agent.getPublic(), "jkt"));
        KeyHash.PrincipalKeyMaterial jwkMaterial = new KeyHash.PrincipalKeyMaterial(null,
                java.util.Map.of("k1", agentJwk));
        Claims.Principal jktPrincipal = new Claims.Principal("corp.com", "agent-pqc",
                KeyHash.jwkThumbprint(agentJwk), "jkt");
        assertArrayEquals(agent.getPublic().getEncoded(), jwkMaterial.lookupByBinding(jktPrincipal).getEncoded());
    }

    @Test
    void compositeCertificateRoundTrip() throws Exception {
        KeyPair ca = keyPair("MLDSA65-ECDSA-P256-SHA512");
        KeyPair agent = keyPair("MLDSA65-ECDSA-P256-SHA512");
        PrincipalUid pu = new PrincipalUid(1, "corp.com", "zhangsan",
                HashAlgorithms.keyHashFromSpki(Oids.SHA256, ca.getPublic().getEncoded()), null);
        DelegationAuthTbs tbs = new DelegationAuthTbs(1, "agent-pqc", pu,
                new Reason("MAINT", "scheduled maintenance"),
                List.of(new Capability("http", "GET:/api/v1/users", new byte[]{0x01})),
                DelegationMode.AUTHORIZED, List.of(), 3600,
                Instant.parse("2026-08-18T00:00:00Z"), new byte[32]);
        Aic aic = new Aic(1, "agent-pqc", pu, tbs.capabilities, DelegationMode.AUTHORIZED, List.of(),
                DelegationAuthCrypto.sign(tbs, ca.getPrivate(), Oids.COMPOSITE_MLDSA65_ECDSA_P256_SHA512), List.of());
        Instant now = Instant.parse("2026-08-18T00:00:00Z");
        X509CertificateHolder holder = AicCertificateBuilder.buildAgentCert(
                ca, new X500Name("CN=varwof-ca"), agent, aic,
                new X500Name("CN=agent-pqc"), BigInteger.valueOf(43), now, now.plusSeconds(3600), null);
        X509Certificate cert = AicCertificateBuilder.toJca(holder);
        cert.verify(ca.getPublic(), "BC");
        assertTrue(cert.getPublicKey().getEncoded().length > 2000);
    }

    @Test
    void validatorRejectsPqcAlgorithmIdentifierParameters() throws Exception {
        KeyPair ca = keyPair("ML-DSA-65");
        PrincipalUid pu = new PrincipalUid(1, "corp.com", "zhangsan",
                HashAlgorithms.keyHashFromSpki(Oids.SHA256, ca.getPublic().getEncoded()), null);
        DelegationAuthTbs tbs = new DelegationAuthTbs(1, "agent-pqc", pu,
                new Reason("MAINT", "scheduled maintenance"),
                List.of(new Capability("http", "GET:/api/v1/users", new byte[]{0x01})),
                DelegationMode.AUTHORIZED, List.of(), 3600,
                Instant.parse("2026-08-18T00:00:00Z"), new byte[32]);
        DelegationAuthorization signed = DelegationAuthCrypto.sign(tbs, ca.getPrivate());
        DelegationAuthorization bad = new DelegationAuthorization(
                signed.reason(), signed.requestedLifetime(), signed.timestamp(), signed.nonce(),
                new AlgorithmIdentifier(signed.signatureAlgorithm().oid, new byte[]{0x05, 0x00}),
                signed.signatureValue());
        Aic aic = new Aic(1, "agent-pqc", pu, tbs.capabilities, DelegationMode.AUTHORIZED, List.of(),
                bad, List.of());
        assertThrows(AicException.class, () -> AicValidator.validate(aic));
    }

    // Go/CIRCL vector: seed 0x42*32, message "aic delegation authorization tbs".
    private static final String GO_MLDSA44_SPKI = "30820532300b06096086480165030403110382052100dfab4158c8952a54f8bd019ae3ccba701bd8f0baf78e308d71c2b6a7f95a70668d291af8c54de4c8707b0068be72e4da2d0e319d82fc23c1025858645449a927bf52cdf81fa06dc8c0791ba1ed14201d30670b539ddcd31d501b7b618db72039b4bf911245f76d0b41bcd4389f06a2fd6d312d644b27939034580c0ee3f1bd14528fefb59219d45fbe15371e509fd2784b4324e9a3d234fcf351254b571889713744f926df76b778cd3d6824f9442acf0c42d0c71797f2d59bf156f43348336faaca71819386d5983ff340499189dfaede03e29778908eadcc9390b85ac9a7b4900b5a7c5cd58d06423cd5cd666b77351008def98a1426b73179c50882b5318b21f9ff8235cc5a61f135a88e0a98d19e68b6405ef78a48eb50a2c3b772c03aa9c5f332efff9e93c79328ccfbf7353fba7c124023742799e4f424926d743cda109be5716951942395a51fc36b66dddd9afb45feca30adcd6809f484608db8f9b05820dec3a5fe076c8ba456c33755ea4f6cc69cb9a27d3e985ea4753815c3efc1decedaf4e488a91bb8216629d621860b75ea027d9b47843da4ee031b3a4aa3b1d1da2cc70a0d9d29eaa11e721991bed9204123464b2a823f85a01304097114ae9f66e5560db7830a6191380943d7dc4547b9980d74a9333408afff51816611ad1962641f9cb3e4cc5d5db896e11cdb15219bf88cc8dc3a97f8414c884824b2d9763930a10aeb5e4dc637a8bfce19e3a4b112a2d67d13e6e0ad1888dd89a828d3871376b740db3fef153f6656b4df6ce5602e6902382a6f5ada047a80e80077032cee6870eca2159363c8d57168a3f7766f32a5e59a6559a7609a5452194a3d292cf8c28466c6de926cc8e8bbbafde77c60be7becb75b86fe68707ef2cf4410fd725234bcf0869b35bf10ce1c9f5ea36461d1032181fd8871807179ab2e9bd7e24b53693dffb8753eca17ced2a675b174772a74a7fe5dc80ad10e66c98b9d7031334ce3168c96c3bf56c63b20dc4478a07daf394a5b68a929fdeb1e91b127464a765bfc0e9334e72be72d4c7236fb42b84822bc45249a5845494a4b5be3927561762ef9e3a39aa31c2765a4d217f9649017de1ab834bc31ad58dff16877c607283983fb29692e457ce5711827073578555b3612b46ddc2e92a308029540d354513231fb4f94a3c4f1e42956bd91e9d4c4d75725ba0542dc678cedb6de812c713015d67abd8a03f0bc03d894efdce2f326634d3e2c422b92890ca3eb7228920e2a485deadc60b92d9fbd5a82a8f1f012ef852049aa40413b4fa5d0e4ca2464978fbe56c5211c4e59998c048d689121cba0c011c783462452b1a183448d18a13c013184080e766afba778de67c12da98a6072a524bc2242d93bc6d9c0842c0bdf992a06c2e202588beed1adc7f03b21d50f7745869adfdfc9b33003fccf54180f6248f8726e4496d13e42e4dfb61b511d2cee098d783a85482bd600ce7204f052b5bdf786933c7fb8448b5809d1884335405c2c1b70053985aae87b655a01a25caf98c64620fdf2aca55c9c5d064674fa4f281a17172e1bbb6f804a5fa7850f8a457a8eebceedd9ec2c6d4a056f7a18b6e14b46dc1dd2bccfca8c755c635c8c59a95e52dbd53ad4483ad27bdb0bdd6198d076cc69e14375181c33d5ac7d8debb5f6de8901a8976fe3b919d0ac8564d213e71650cbc05ec8ab39a21039d2f33c3113ccff090e45031bc426915a43d4860d5623d685e6940340260febd35c06427d806cfa93b6e2df43ba7d1ffe60f3d63b5ed4e30386def7e7b94ee13ab21ac6eace87f7b286913d0e0e44b73827519cad3c5dd2d459e3a2cf952bedf59d8256f296";
    private static final String GO_MLDSA44_SIG = "800303431b6a03e6f6492a140d2c14fb686c8a4b4db2b5a740e3879c21b58129ff09f3c52e5a6193877a790bc3a1cb336b43f889581d414fab5ae4245486f5917112b3a11e46cbd1b04754a68f74bac1b144670a5f9dd0f8fd8e223a106e8671ed473e82deba77bf9867158f213976527a7f14453edabcabfce05764eeff96a375bc1f772f992ac1327e1dab4d08f183f31298b77eebc669a09dffcb65a59e63b996f70710cbd79d7fc72b3b764f754aa114b03854e473c7d6b0e8acf22e94ac5af93cc4fa7e53379be93b0bfd99c4e49d71a747379a89f2ff6da0dafc0465d9f90b7031d314caf9a4a511e636d2e1f6e164bf2625eaa95f5919d5fbf422e020963427f216249112ca491e584adc4bfd4715add6467838792d9a8e770d8af1f0d228712d485bbe2e797d636c72ad9474fdbb2f44651fbaa3e9b891cda11e0561398c12c10bfe430ca179b35c0fe9ac6cba88ab5682038f0902986b3e6a64d2f498cf61cc4c464c869f2bdbc7c5ed62b2a8479408bd703974f6e24cdc94142de38bd013716ce4aa6b0c24557ff8bd592f4a26942b8d93ede578986b7ffebf28dacc7c5a609aaf421b5594890835b0ea2d2af3169ee221707f9442aaae63fe208a25a7989ae0b4a30c6ff93aaadcf4601c8853331f22000af46643ce6d92be1a292c7089736a582c753fbab517a6c9046b377484343f20626af07358efd2f30b6ea361d857bea70764da31244d5919f96a008c47617f75adeccae09ef129092a7487d829bdb7f24f60860340787be112200ec4871668a865ffbbcdec52ab17a3c22461e5a62e54509da58ef84f4fbda78f667e132a9714e137d2aec3be596f24339671901de8b9fc83bc119a1295889ca8ab0517bf3e130f390199f8c9cd2575b9c98372becfaf15f825bda68803c0175d62413969dab59195802f2626027ef1ebffb231a16d2411d66d6416390ee7ebe22d73808c041a146ec493337cab1353509a29d6e0b6cfd7e3048cb95f7677ca5d823545ffd51709730f501a508ba3ce736bb575479ff53a83156b0a516a5c2cbbce920f8d4e47abea67684540d5a14820c6fdba5b0722525220e413697dd461b4198168206aab489e88bce2cc2a355978a96f555a0aaa0cf6bc3c5c6e28af7fe10cca597f14430e37be84f9a91f3436975c4bb80c18eea4ead7b446ff636c2e926aeba9592542a963488971c7fabebfc52a30f6a3f71eb56be72a70b5ef234a19dc9e19de47ddd606a4c1c1b4d2ef764358dada7fa97adc389a6465bdfa229835a2f80775ed7968e18bfbb987f5902cc80352931d9f5a0392cbc5ece698f8719aaf76c809dbca99fcc276e4fcbd6c20b24a2c1477c82c979f26de3127db317025a0b5f169009f02e6c9e5187e880ebd994cd4fd5ae576ddd22dad90b4cc9975d3aaece35be54ca94900380f5d8d691b821c6e5403b8b6de7c8add1e657595ab6da1a9a4675b4c448a7133994d37d7e6b5451c136b015f61b0f9f84e3afd3f1be643947b50be2dc93b9398af7ccc89e011465b8c8209f126130cd57a82ba3c984216cc16d367d5293b9d4f7381a5da3bec5baa46d906890e44532c8a30e69290a5fa7e73e7706fb81101be65c652c024549acd1c97a986496f36349bfa88ad3874cb13ad49a0d7e946d98f72bb69bcc31d9d71d6aa804cb184331771b050479d54d0c652c0bf64ab021e4f0093d7fdbcadf70c1620a13e859d0306bee4623ad557b23ad30e7522024977512ed2efbdf60fa6657ff517247cc75af5ce6948b4cc7baa0dcf62189d69be8acf3641f310ff7d544eb51d8482a17aa4c086ac78ba0773ad6cf72558d86dc0457f04c106114914f5121b5a8bfb3f13bc72d5628cc6036d476490ae9b5b3ef1f33897b1413f58d21e75c103791f3f4d426ed901720e0f1dda984dc7da6162e57ea7f712684d10e1e052016de5ba30adfc5d397d6d8fa528f1c8a3a8112f54bc8ab0e8125a64dea00c90ec2840227fec12f0eb833c4c9bb4b911d6016952fae6c98c2183b45c5e66491fedef7a7a230af038a2da39a54d199b11f8363b29f8e493974fc7edd3503822151627749a5557f18dae25acc159897c24b69d9412ae60417357ed5fd11452fd492b00f9748ddf39158782e3ccb4980984fdd6c864633cecc724cffd7f6008c08da33bac45f0406eca5663ff678ebece6ed2cff099c6a5c5f662ee5e4951b8834cf05277d4b46c2e530bb87ed410fe23857efee6a56a885805321ff5459c23638a7912fde282e55efe9ae3b6ae2d3eb759ec9234b28144c0fc35c72e5b40c224a4c397cc4638f4149237656ffe8eb4841ea4babf8a7e6a9040eb9f41e251b3fc9d1391bd52298901eb5c9b41726117a4f5ef984edf74d98e65b8855a66e2edd9659155291db6736255b198cbe1dbf00f51f5835896ee8e1f3cd521c4c3b06dc6d9e56981ff55d9f182ead4aad19f49aa6cd21b8565e52467172402b73ed59c0a095d4bb683fe3f13ec48206a91ecc768a05629416971ce56770ede293ea03e16239d15077350cc0477d3ff835402528f641d21cdfbf24a1f4a38174dd47f2dca1f2e68a4bbe2f8b5f82b8f1cb8e0835c541df4cfa3f14a72a92597f937cb9671b415fc6e88ca534dddb43924db02f0b41b0d43a4e19cb9d70ca11cc499650f4b45092a420ae2d314bb39ad4bc9ebaf736a4e5036adb63755a5233282bf6fe8b22bfc59e6dfe16ae1f6bf675499a05dd18cb1b52783f082b218c050a4e66bfb3e51187606ec701d180a8ca4c9d5db43e079cab671f6cedb8227efd61e063fe098c0ced5dd2c965b661baf71ca81f95842d61d188c6eb43e25f7b08193fb615d7edd922f8858b19c10bea597c8f129eef8e131da9fb909755a31cf8e8de685f403abfcc02b43551588b941121f0e9437babd4b99c6ed49e394acb007e2c61aff89b717b6565ff21675c1d7f77b9c98895d20054f558eda28898a068cca23bb1b26db244330b794df4b8bf3d084a7bfa17f9648ae2065a992508c7c8ab2d579da087bf88233ff16332e0b8635a5f2bf1c9aa94b5631741567556396ca6f35fe5b9def2bf17f990fc3b5704e7abf992dcd757d4acb9aa3246c37740b032f662eee023c6c720aec4b7cf22b36d9594ca8d400419bab69226566c7480c2f412f5bb2077797046e15f672d72b5cd344186a6903bac19d8ce2ffcf648722664604f37d4ed1b006a76113c917c20bb9cb42f86be67f4b9fdf39b6fa3d2bba18547dfebaa519460e9930322a6380f74c1548b2e70a17c145f35cdcff41559c32770d265b0114286393c2d6d904242a3b53606c748687b3d5fc0a12181b313c464756898f9599a1b3bcc0c7cacfd6dfe8ec04081f2a407274798d93a2a9c7c8cb000000000000000000000000000000000000000008152d3c";
    // Go/CIRCL RFC 10073 vector: id-MLDSA44-Ed25519-SHA512, same message.
    private static final String GO_COMPOSITE_SPKI = "30820551300a06082b060105050706270382054100dfab4158c8952a54f8bd019ae3ccba701bd8f0baf78e308d71c2b6a7f95a70668d291af8c54de4c8707b0068be72e4da2d0e319d82fc23c1025858645449a927bf52cdf81fa06dc8c0791ba1ed14201d30670b539ddcd31d501b7b618db72039b4bf911245f76d0b41bcd4389f06a2fd6d312d644b27939034580c0ee3f1bd14528fefb59219d45fbe15371e509fd2784b4324e9a3d234fcf351254b571889713744f926df76b778cd3d6824f9442acf0c42d0c71797f2d59bf156f43348336faaca71819386d5983ff340499189dfaede03e29778908eadcc9390b85ac9a7b4900b5a7c5cd58d06423cd5cd666b77351008def98a1426b73179c50882b5318b21f9ff8235cc5a61f135a88e0a98d19e68b6405ef78a48eb50a2c3b772c03aa9c5f332efff9e93c79328ccfbf7353fba7c124023742799e4f424926d743cda109be5716951942395a51fc36b66dddd9afb45feca30adcd6809f484608db8f9b05820dec3a5fe076c8ba456c33755ea4f6cc69cb9a27d3e985ea4753815c3efc1decedaf4e488a91bb8216629d621860b75ea027d9b47843da4ee031b3a4aa3b1d1da2cc70a0d9d29eaa11e721991bed9204123464b2a823f85a01304097114ae9f66e5560db7830a6191380943d7dc4547b9980d74a9333408afff51816611ad1962641f9cb3e4cc5d5db896e11cdb15219bf88cc8dc3a97f8414c884824b2d9763930a10aeb5e4dc637a8bfce19e3a4b112a2d67d13e6e0ad1888dd89a828d3871376b740db3fef153f6656b4df6ce5602e6902382a6f5ada047a80e80077032cee6870eca2159363c8d57168a3f7766f32a5e59a6559a7609a5452194a3d292cf8c28466c6de926cc8e8bbbafde77c60be7becb75b86fe68707ef2cf4410fd725234bcf0869b35bf10ce1c9f5ea36461d1032181fd8871807179ab2e9bd7e24b53693dffb8753eca17ced2a675b174772a74a7fe5dc80ad10e66c98b9d7031334ce3168c96c3bf56c63b20dc4478a07daf394a5b68a929fdeb1e91b127464a765bfc0e9334e72be72d4c7236fb42b84822bc45249a5845494a4b5be3927561762ef9e3a39aa31c2765a4d217f9649017de1ab834bc31ad58dff16877c607283983fb29692e457ce5711827073578555b3612b46ddc2e92a308029540d354513231fb4f94a3c4f1e42956bd91e9d4c4d75725ba0542dc678cedb6de812c713015d67abd8a03f0bc03d894efdce2f326634d3e2c422b92890ca3eb7228920e2a485deadc60b92d9fbd5a82a8f1f012ef852049aa40413b4fa5d0e4ca2464978fbe56c5211c4e59998c048d689121cba0c011c783462452b1a183448d18a13c013184080e766afba778de67c12da98a6072a524bc2242d93bc6d9c0842c0bdf992a06c2e202588beed1adc7f03b21d50f7745869adfdfc9b33003fccf54180f6248f8726e4496d13e42e4dfb61b511d2cee098d783a85482bd600ce7204f052b5bdf786933c7fb8448b5809d1884335405c2c1b70053985aae87b655a01a25caf98c64620fdf2aca55c9c5d064674fa4f281a17172e1bbb6f804a5fa7850f8a457a8eebceedd9ec2c6d4a056f7a18b6e14b46dc1dd2bccfca8c755c635c8c59a95e52dbd53ad4483ad27bdb0bdd6198d076cc69e14375181c33d5ac7d8debb5f6de8901a8976fe3b919d0ac8564d213e71650cbc05ec8ab39a21039d2f33c3113ccff090e45031bc426915a43d4860d5623d685e6940340260febd35c06427d806cfa93b6e2df43ba7d1ffe60f3d63b5ed4e30386def7e7b94ee13ab21ac6eace87f7b286913d0e0e44b73827519cad3c5dd2d459e3a2cf952bedf59d8256f29658936604abda112bc94933569c82f8d0cc0ddf92a3f8329f2f448f7f484a594c";
    private static final String GO_COMPOSITE_SIG = "fadf6f985b7cdb166463c6e306296e1e35748ff7172a1395e0769dc0b7eb2410082037116ee77f9eb5b8cb700124545fa1f45c0bbe1938c84e6407ff134b22c003df59b3b846c660b6eaf3d81370a07d8ceedca921bec9ea963588ccb2e017949090fba60e1cf4ba965cc1ba5dd9f50498b6b2f21fd655e4abc15c7fc8d8c662de6f25212b39d18490b757d272f45275392340ab4d682d1c34ef7177fb5e38a7f87576fa60d1e382f179af6c0b1360a6caa2e60b6bccf967462d29756e1674a5ac061c968849477b3ba3fa85690f0748ddd5afeff674e931446ca5cbe0b68f286ae3e9950002146ec214cf077f381a2ae9fd2262fea7a1dd1f4e42d70b780a440d5ad226ff843bdcd5ab6c23664359dcd550e1089ce56037d91648901d7347e84606579693974881e0b05f45a5148fe055969ca29b788c7d7ca576a3f9b61c4641ca9683e3e0450940350c6cd04f91aab3fa80d76ed695c6e752c968e5ec0974eebf5acf0305b148e1525de424e38366c805706ebe761088d4676dfe63ac4101c80b0b065d9a0f4d5340f2562e2f96719f0327684e865e6bedbe25676d3f04ff5a44f71038735ea948c15cdc7b47db28764c8e01c785dc3fb698835797914cb952bceae300d17c374107945584772c9b7e1a6203996954ca75f413ecb4fb5e7bdae8d88e35b2126de8bcd3349acba756b73e174707a9e972eafd4921716f94ca737b9eb75b321151d5ea9837b5fbf9b3c3eccdecd14846f58ee5b3d74c177e70b065ab597e31d5af0c965f4555417c79a39499d3a18f9a044f98b3cfd9c8b38bbdcfdfb0b0f8d6a7442e8391bf57adfdccfb36749436778808488fe49debcbc8d2d77fc472e21b8b7c8ce89e2e9c572d80b090ef386453f54cb0bf8bbfac039f970258988d74a78c440dc9a390c50b2198afb1ae20aacba35c21874ad095ac1b39a29397bdb90d213b1ec52bfa58e6cc560681919a02f73f153640fd1f2bb00a48862ffb54500786e33d800c8ee5d2a19c1cbbddccac9d791ddac1e783db8ba003fe750cd6f26a4c44395339fe0a4c88dc9184b74fb5eed0d8b361c71d481a26b185eea0d0b03d6776fe06163beda43794b85231d9747e57aa8b5f905947d38cafa1442f8326cc40c3059cd8fc38c4948a3ad63757d6b74038055ebc28b6d824e37f4547e9efb171c28f2232fb7339dbef6c1748bb84330dfed42bdff4196bdb5838972256c3212ebd932f7db815aeba9938dbb9a65e5277df72b7d8e497c6fdb857a26a7ca60231c84c4b539504e1d34930d34041b894cd9936d5cfccc71b4d19fb6311a9f9ff60709be05731011b1fa5ba5b8faf6fead9c7a4c53a846972c7c3862f12d0b742a1227f468bc7697ab534ed32c048c2de5dbd62db17d20256d75c7a21857a90f4724e2d0a8d615c64d3d7b1db2f5508aa383d19262b4f4142b0d10f0c535b56378317124a25b9e7c9ff5201ca092aed30c6278554cad500be1a53991755a09f2f16fa8e53a9545c74a9b103198f8aa22ae220e1d1587080cab3d42f6384194866b72d875db548f06e1c43255bc3b5b4f136e40ed32247fc26ff4dbcf5301fc7aaf356596a86c19845191f99b49455a5465ebb140fa1ae3bb9373caf7cc30164a32ee00019cd4b2cec27bb2468bf72d51f7045e7b22273431af426553d7072b368810efb4b53acadf436162b36a45c07aabec9fff3884f2a6e1a98151ebf7876bd78c8ec42bfca9ab1725182d4d8fcf5ea891f6e53f731b95e81d801c22eafa6fb211cfdef84e7e1400c31c362e711dfa68f997f5be84c2bff50fe23fab243490c65c8aa7fcf99bb284b5ec30faf6cb6d4300b07f63d613e2e6c74701bb8dbb6be73b496d1eebf99ece4cf0d706c97635f9324f85528e54297c0efdf87eb4a1542a22caceb35545d03ad15def25c46be6a0b8cf6ac420ebfd29b674671e46793f4736a64ccf6bfba6c27c740a789b9af0f031e29843e12eb15f6adb74c73f7268d7de11bf79e25cbcad16fbe02ec9bda857bc5331cafe37683aeb88d9b7f58edabf107186d3f9b177cd0919c2d21f386e5b7546a358768c890c0d330cdb53222972ffe34d346be4b6e2a582da43ff0e81b5a3f2d1fb0cf8fa028d4fe764abbdaa17d8d9cbfe307c3941857744f515b5fc57b4cc81f6bf2c46ee4e54a8bac2af284ec1f88b3034c99769cfc44e9944cf85447a4eefc1cd80897ecf39e8656a5213f01e6d17693f54b14cfdcbf24859fbfe3de7fd22a79d4aa506ee8976206c3ae2d359f8faf799a84fdad26212f68cc6da9d3bf6dfa1739fb207923c29835d4b0cf3debe70650b6e1012b758458b0e76b14f3ea40d446fc4c6261932eb8187c242301025cc1ea10782a6298dd52281afc02a09228067cd809c6ea0115daa54426578aea9358abddab4353770fcfd6ff60e6db5c881735d34edad5170337317d63aaadb2043337a26f3952fd8822a25dc0bdb3754dc8397e39b61c5009ba0fed521f27e672e6cd9e0d15313e796b7822231505fde7b31807e88a42021a2165e75c887eb08fcca5125b0a65be0788c5361858e6baa01c21400c7193931da26b0d7133924a32dfb97913214a63a3bcb69016f6f063930d8e8c6a397352af2d37f145b8c6b7fd4125c31741596f0ecb9b2365de9b3e51a01c7fb4bac599b5566c4bd2446cbb1bcec7a7f6f5842b517c78b4f59f9e62eb98126656b6b90dbb5dac7fe48e3409754556c66e28c9d67fd2aca63dfa731097eaf6c48e0337b681ced69d168c22753c6570a7333c231ca674eb25851a0fcf526b5780646ebc78fe53e23a5e299b33ed079d137660cf1263ebe83f5af11fe4b6d4e6ee7d7cf97a353b1e773d06bfa45b13cd39250bb012006bc83a9d2f9e575adb7fd94c463965ad15ea25e013182d6e250a781d765c805c943ad514ef9a96fa2b9c0c6da41cfa3d3abb1d6b23dba446d9e17adfe84e598915d67e5d2698143f5744ac6b207feb542383f805a7ac1a4bb0ff7ba3e9d4b73705fcf5d76172dc72dc97942ddd83f682a86b1d63c621f75ea6e97337c45c8cd86a43cad81f93cb43084fd820f4535b137dbecbfded73cb3b9dc51da98027bb88b3775c010aa746802526cdb65938683ba9a91212cb7c3570f54110b47caea609d0f7c8d297e8b15337a4b19702a100b97b46f2227228d4256f7286ebb0e209299ff5bd636c87eaa95b170f1e87b6b6c24c221cf7e2c25afc8f729733939f3c6cd19a22c58e4e6bb9758c944a7b83482e39eeb5c66026132727ed1a52a3640aed63e5b475fbe942ae4cfbe48de6bb595a698aa5a9c1c9dfe9edf6041a1b1c3031333d434f5458608091b2d1d2d6ddfafe001b363d4a4b595b64656f8baee5eefb2a355a69719699deee0000000000000000000000000000000000000000000c22323bb43fee719cec9bceebde31079d40f1a6d99592f12c12a4a2180bdd1d49e8397121afac4e2c9d380e35b5eddfd15e6d9fa8af0cb67ff67839946fafc4c3727f04";

    @Test
    void verifiesGoCirclVectors() throws Exception {
        byte[] msg = "aic delegation authorization tbs".getBytes(StandardCharsets.UTF_8);
        byte[] spki = java.util.HexFormat.of().parseHex(GO_MLDSA44_SPKI);
        byte[] sig = java.util.HexFormat.of().parseHex(GO_MLDSA44_SIG);
        java.security.PublicKey mlPub = java.security.KeyFactory.getInstance("ML-DSA-44", "BC")
                .generatePublic(new java.security.spec.X509EncodedKeySpec(spki));
        java.security.Signature mlSig = java.security.Signature.getInstance("ML-DSA-44", "BC");
        mlSig.initVerify(mlPub);
        mlSig.update(msg);
        assertTrue(mlSig.verify(sig), "Go ML-DSA-44 signature must verify under BouncyCastle");

        byte[] compSpki = java.util.HexFormat.of().parseHex(GO_COMPOSITE_SPKI);
        byte[] compSig = java.util.HexFormat.of().parseHex(GO_COMPOSITE_SIG);
        java.security.PublicKey compPub = java.security.KeyFactory.getInstance("MLDSA44-Ed25519-SHA512", "BC")
                .generatePublic(new java.security.spec.X509EncodedKeySpec(compSpki));
        java.security.Signature comp = java.security.Signature.getInstance("MLDSA44-Ed25519-SHA512", "BC");
        comp.initVerify(compPub);
        comp.update(msg);
        assertTrue(comp.verify(compSig), "Go Composite ML-DSA signature must verify under BouncyCastle");
    }

    @Test
    void verifiesCrossLanguageCompositeVectors() throws Exception {
        InputStream in = getClass().getResourceAsStream("/cross-language/composite/composite-interop.json");
        assertTrue(in != null, "missing composite interop fixture");
        JsonNode doc = new ObjectMapper().readTree(in);
        byte[] msg = Base64.getDecoder().decode(doc.get("message_b64").asText());
        int count = 0;
        java.util.Set<String> producers = new java.util.HashSet<>();
        for (JsonNode v : doc.get("vectors")) {
            count++;
            String producer = v.get("producer").asText();
            producers.add(producer);
            String alg = v.get("alg").asText();
            String oid = v.get("oid").asText();
            String bcAlg = alg.startsWith("id-") ? alg.substring(3) : alg;
            byte[] spki = Base64.getDecoder().decode(v.get("spki_b64").asText());
            byte[] sig = Base64.getDecoder().decode(v.get("sig_b64").asText());
            byte[] certDer = Base64.getDecoder().decode(v.get("cert_b64").asText());

            PublicKey pub = KeyFactory.getInstance(bcAlg, "BC")
                    .generatePublic(new X509EncodedKeySpec(spki));
            Signature verifier = Signature.getInstance(bcAlg, "BC");
            verifier.initVerify(pub);
            verifier.update(msg);
            assertTrue(verifier.verify(sig), producer + " " + alg + " signature");

            byte[] bad = sig.clone();
            bad[bad.length - 1] ^= 1;
            Signature badVerifier = Signature.getInstance(bcAlg, "BC");
            badVerifier.initVerify(pub);
            badVerifier.update(msg);
            assertFalse(badVerifier.verify(bad), producer + " " + alg + " tampered");

            X509Certificate cert = (X509Certificate) CertificateFactory.getInstance("X.509", "BC")
                    .generateCertificate(new ByteArrayInputStream(certDer));
            assertEquals(oid, cert.getSigAlgOID());
            cert.verify(pub, "BC");
            assertArrayEquals(spki, cert.getPublicKey().getEncoded(), producer + " " + alg + " cert key");

            KeyHash.Jwk jwk = KeyHash.publicKeyToJwk(spki);
            assertEquals("AKP", jwk.kty, producer + " " + alg);
            assertEquals(bcAlg, jwk.alg, producer + " " + alg);
            assertArrayEquals(spki, KeyHash.jwkToPublic(jwk).getEncoded(), producer + " " + alg + " jwk");
            assertEquals(bcAlg, CertJwk.algForPublicKey(pub), producer + " " + alg);
        }
        assertTrue(count > 0);
        assertTrue(producers.contains("go"));
        assertTrue(producers.contains("dotnet"));
    }

    @Test
    void rejectsMldsaSpkiWithParameters() throws Exception {
        KeyPair keys = keyPair("ML-DSA-44");
        org.bouncycastle.asn1.x509.SubjectPublicKeyInfo good =
                org.bouncycastle.asn1.x509.SubjectPublicKeyInfo.getInstance(keys.getPublic().getEncoded());
        org.bouncycastle.asn1.x509.SubjectPublicKeyInfo bad =
                new org.bouncycastle.asn1.x509.SubjectPublicKeyInfo(
                        new org.bouncycastle.asn1.x509.AlgorithmIdentifier(Oids.MLDSA44,
                                org.bouncycastle.asn1.DERNull.INSTANCE),
                        good.getPublicKeyData());
        byte[] badDer = bad.getEncoded();
        assertThrows(AicException.class, () -> KeyHash.publicKeyToJwk(badDer));
        assertEquals(null, KeyHash.publicKeyFromSpki(badDer));
        assertThrows(AicException.class, () -> CertJwk.algForSpki(badDer));
    }
}
