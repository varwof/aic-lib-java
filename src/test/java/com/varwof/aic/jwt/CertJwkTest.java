package com.varwof.aic.jwt;

import com.fasterxml.jackson.databind.JsonNode;
import com.varwof.aic.AicException;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo;
import org.bouncycastle.cert.X509v3CertificateBuilder;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.operator.ContentSigner;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

import java.math.BigInteger;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.PublicKey;
import java.security.Security;
import java.security.cert.X509Certificate;
import java.security.spec.ECGenParameterSpec;
import java.time.Instant;
import java.util.Arrays;
import java.util.Base64;
import java.util.Date;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** X.509 certificate to JWK/JWKS interop, mirroring Go {@code certjwk.go}. */
class CertJwkTest {

    @BeforeAll
    static void provider() {
        Security.addProvider(new BouncyCastleProvider());
    }

    private static KeyPair ec(String curve) throws Exception {
        KeyPairGenerator g = KeyPairGenerator.getInstance("EC");
        g.initialize(new ECGenParameterSpec(curve));
        return g.generateKeyPair();
    }

    private static KeyPair rsa(int bits) throws Exception {
        KeyPairGenerator g = KeyPairGenerator.getInstance("RSA");
        g.initialize(bits);
        return g.generateKeyPair();
    }

    private static KeyPair ed25519() throws Exception {
        return KeyPairGenerator.getInstance("Ed25519").generateKeyPair();
    }

    private static X509Certificate selfSigned(KeyPair keys, String signatureAlgorithm) throws Exception {
        X500Name name = new X500Name("CN=cert");
        Instant now = Instant.parse("2026-08-18T00:00:00Z");
        X509v3CertificateBuilder builder = new X509v3CertificateBuilder(
                name, BigInteger.ONE, Date.from(now.minusSeconds(3600)),
                Date.from(now.plusSeconds(3600)), name,
                SubjectPublicKeyInfo.getInstance(keys.getPublic().getEncoded()));
        ContentSigner signer = new JcaContentSignerBuilder(signatureAlgorithm)
                .setProvider("BC").build(keys.getPrivate());
        return new JcaX509CertificateConverter().setProvider("BC").getCertificate(builder.build(signer));
    }

    @Test
    void certToJwkCarriesCertificateBinding() throws Exception {
        X509Certificate cert = selfSigned(ec("secp256r1"), "SHA256withECDSA");
        KeyHash.Jwk jwk = CertJwk.certToJwk(cert);

        assertEquals("EC", jwk.kty);
        assertEquals("P-256", jwk.crv);
        assertEquals("sig", jwk.use);
        assertEquals(KeyHash.spkiHashPub(cert.getPublicKey(), "sha-256"), jwk.kid);
        assertNotNull(jwk.x5c);
        assertEquals(1, jwk.x5c.size());
        assertArrayEquals(cert.getEncoded(), Base64.getDecoder().decode(jwk.x5c.get(0)));
        assertEquals(Jws.b64uEncode(MessageDigest.getInstance("SHA-256").digest(cert.getEncoded())),
                jwk.x5t);
        assertArrayEquals(cert.getPublicKey().getEncoded(),
                KeyHash.jwkToPublic(jwk).getEncoded());
    }

    @Test
    void certToJwkRsaUsesMinimalUnsignedIntegers() throws Exception {
        X509Certificate cert = selfSigned(rsa(2048), "SHA256withRSA");
        KeyHash.Jwk jwk = CertJwk.certToJwk(cert);

        assertEquals("RSA", jwk.kty);
        byte[] n = Jws.b64uDecode(jwk.n);
        byte[] e = Jws.b64uDecode(jwk.e);
        assertFalse(n.length > 1 && n[0] == 0, "RSA modulus must be unsigned-minimal");
        assertFalse(e.length > 1 && e[0] == 0, "RSA exponent must be unsigned-minimal");
        assertEquals("RS256", CertJwk.algForPublicKey(cert.getPublicKey()));
        assertArrayEquals(cert.getPublicKey().getEncoded(),
                KeyHash.jwkToPublic(jwk).getEncoded());
    }

    @Test
    void certToJwkEd25519() throws Exception {
        KeyPair keys = ed25519();
        X509Certificate cert = selfSigned(keys, "Ed25519");
        KeyHash.Jwk jwk = CertJwk.certToJwk(cert);
        assertEquals("OKP", jwk.kty);
        assertEquals("Ed25519", jwk.crv);
        assertEquals("EdDSA", CertJwk.algForPublicKey(cert.getPublicKey()));
    }

    @Test
    void buildJwksDeduplicatesByKid() throws Exception {
        X509Certificate ec = selfSigned(ec("secp256r1"), "SHA256withECDSA");
        X509Certificate rsa = selfSigned(rsa(2048), "SHA256withRSA");

        CertJwk.Jwks jwks = CertJwk.buildJwks(Arrays.asList(ec, null, ec, rsa));
        assertEquals(2, jwks.keys.size());
        assertEquals(2, jwks.keys.stream().map(j -> j.kid).distinct().count());

        JsonNode parsed = JwtJson.parse(CertJwk.buildJwksJson(List.of(ec, rsa)));
        assertEquals(2, parsed.path("keys").size());
        assertTrue(parsed.path("keys").get(0).has("x5c"));
    }

    @Test
    void emptyCertificateSetYieldsEmptyKeys() {
        assertEquals(0, CertJwk.buildJwks(List.of()).keys.size());
        JsonNode parsed = JwtJson.parse(CertJwk.buildJwksJson(List.of()));
        assertTrue(parsed.path("keys").isArray());
        assertEquals(0, parsed.path("keys").size());
    }

    @Test
    void algForPublicKeyCoversImplementedAlgorithms() throws Exception {
        assertEquals("ES256", CertJwk.algForPublicKey(ec("secp256r1").getPublic()));
        assertEquals("ES384", CertJwk.algForPublicKey(ec("secp384r1").getPublic()));
        assertEquals("ES512", CertJwk.algForPublicKey(ec("secp521r1").getPublic()));
        assertEquals("RS256", CertJwk.algForPublicKey(rsa(2048).getPublic()));
        assertEquals("PS256", CertJwk.algForPublicKey(rsa(3072).getPublic()));
        assertEquals("EdDSA", CertJwk.algForPublicKey(ed25519().getPublic()));
    }

    @Test
    void jwkThumbprintIgnoresMetadata() throws Exception {
        KeyHash.Jwk withMetadata = CertJwk.certToJwk(selfSigned(ec("secp256r1"), "SHA256withECDSA"));
        KeyHash.Jwk minimal = new KeyHash.Jwk(
                withMetadata.kty, withMetadata.crv, withMetadata.x, withMetadata.y,
                withMetadata.n, withMetadata.e);
        assertEquals(KeyHash.jwkThumbprint(minimal), KeyHash.jwkThumbprint(withMetadata));
    }

    @Test
    void nilCertificateRejected() {
        assertThrows(AicException.class, () -> CertJwk.certToJwk((X509Certificate) null));
    }

    @Test
    void unsupportedPublicKeyTypeRejected() {
        PublicKey unsupported = new PublicKey() {
            @Override
            public String getAlgorithm() {
                return "unsupported";
            }

            @Override
            public String getFormat() {
                return "raw";
            }

            @Override
            public byte[] getEncoded() {
                return new byte[]{1};
            }
        };
        assertThrows(AicException.class, () -> CertJwk.algForPublicKey(unsupported));
    }
}
