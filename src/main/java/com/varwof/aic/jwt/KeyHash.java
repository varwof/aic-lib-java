package com.varwof.aic.jwt;

import com.varwof.aic.AicException;
import com.varwof.aic.HashAlgorithms;
import com.varwof.aic.KeyHashUtil;
import com.varwof.aic.Oids;
import com.varwof.aic.SigAlgorithms;
import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.DERBitString;
import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo;
import org.bouncycastle.jce.ECNamedCurveTable;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.math.ec.ECCurve;

import java.math.BigInteger;
import java.security.KeyFactory;
import java.security.PublicKey;
import java.security.Security;
import java.security.interfaces.ECPublicKey;
import java.security.interfaces.RSAPublicKey;
import java.security.spec.RSAPublicKeySpec;
import java.util.List;
import java.util.Map;

/**
 * Key material and hash bindings for AIC-JWT (draft-wei-aic-jwt Section 9).
 * Mirrors Go {@code types/aicjwt/keyhash.go}: RFC 7638 JWK thumbprints,
 * SPKI hashes, JWK&lt;-&gt;public conversions and principal key lookup.
 */
public final class KeyHash {
    private KeyHash() {
    }

    static {
        if (Security.getProvider("BC") == null) {
            Security.addProvider(new BouncyCastleProvider());
        }
    }

    /** hash_alg values implemented here (SHA-2/SHA-3 family plus jkt). */
    public static final Map<String, Integer> SUPPORTED_HASH_ALGS = Map.of(
            "sha-256", 32, "sha-384", 48, "sha-512", 64,
            "sha3-256", 32, "sha3-384", 48, "sha3-512", 64, "jkt", 32);

    /** RFC 7517 public JWK supporting EC, RSA and OKP, with optional key-set metadata. */
    @com.fasterxml.jackson.annotation.JsonInclude(com.fasterxml.jackson.annotation.JsonInclude.Include.NON_EMPTY)
    public static final class Jwk {
        public String kty;
        public String crv;
        public String x;
        public String y;
        public String n;
        public String e;
        public String alg;
        public String pub;
        public String priv;
        public String kid;
        public String use;
        public java.util.List<String> x5c;
        public String x5t;

        public Jwk() {
        }

        public Jwk(String kty, String crv, String x, String y, String n, String e) {
            this.kty = kty;
            this.crv = crv;
            this.x = x;
            this.y = y;
            this.n = n;
            this.e = e;
        }
    }

    /** Computes hash_alg(SPKI) over an X.509 SubjectPublicKeyInfo DER blob. */
    public static String spkiHash(byte[] spkiDer, String hashAlg) {
        switch (hashAlg) {
            case "sha-256":
                return Jws.b64uEncode(HashAlgorithms.keyHashFromSpki(Oids.SHA256, spkiDer));
            case "sha-384":
                return Jws.b64uEncode(HashAlgorithms.keyHashFromSpki(Oids.SHA384, spkiDer));
            case "sha-512":
                return Jws.b64uEncode(HashAlgorithms.keyHashFromSpki(Oids.SHA512, spkiDer));
            case "sha3-256":
                return Jws.b64uEncode(HashAlgorithms.keyHashFromSpki(Oids.SHA3_256, spkiDer));
            case "sha3-384":
                return Jws.b64uEncode(HashAlgorithms.keyHashFromSpki(Oids.SHA3_384, spkiDer));
            case "sha3-512":
                return Jws.b64uEncode(HashAlgorithms.keyHashFromSpki(Oids.SHA3_512, spkiDer));
            default:
                throw new AicException("unsupported SPKI hash algorithm \"" + hashAlg + "\"");
        }
    }

    /** Computes hash_alg(SPKI) directly from a public key. */
    public static String spkiHashPub(PublicKey pub, String hashAlg) {
        return spkiHash(pub.getEncoded(), hashAlg);
    }

    /** RFC 7638 JWK thumbprint for EC, RSA, OKP and AKP keys. */
    public static String jwkThumbprint(Jwk j) {
        String canon;
        switch (j.kty) {
            case "EC":
                canon = "{\"crv\":\"" + j.crv + "\",\"kty\":\"EC\",\"x\":\"" + j.x + "\",\"y\":\"" + j.y + "\"}";
                break;
            case "RSA":
                canon = "{\"e\":\"" + j.e + "\",\"kty\":\"RSA\",\"n\":\"" + j.n + "\"}";
                break;
            case "OKP":
                canon = "{\"crv\":\"" + j.crv + "\",\"kty\":\"OKP\",\"x\":\"" + j.x + "\"}";
                break;
            case "AKP":
                if (j.alg == null || j.alg.isEmpty() || j.pub == null || j.pub.isEmpty()) {
                    throw new AicException("AKP JWK requires alg and pub for thumbprint");
                }
                canon = "{\"alg\":\"" + j.alg + "\",\"kty\":\"AKP\",\"pub\":\"" + j.pub + "\"}";
                break;
            default:
                throw new AicException("unsupported kty \"" + j.kty + "\"");
        }
        try {
            java.security.MessageDigest md = java.security.MessageDigest.getInstance("SHA-256");
            return Jws.b64uEncode(md.digest(canon.getBytes(java.nio.charset.StandardCharsets.US_ASCII)));
        } catch (java.security.NoSuchAlgorithmException ex) {
            throw new AicException("SHA-256 unavailable: " + ex.getMessage());
        }
    }

    private static void requirePqcParamsAbsent(SubjectPublicKeyInfo spki) {
        ASN1ObjectIdentifier oid = spki.getAlgorithm().getAlgorithm();
        if (SigAlgorithms.requiresAbsentParameters(oid) && spki.getAlgorithm().getParameters() != null) {
            throw new AicException(oid.getId() + " SubjectPublicKeyInfo AlgorithmIdentifier parameters must be absent");
        }
    }

    private static ASN1ObjectIdentifier mldsaOidForName(String name) {
        if ("ML-DSA-44".equals(name)) {
            return Oids.MLDSA44;
        }
        if ("ML-DSA-65".equals(name)) {
            return Oids.MLDSA65;
        }
        if ("ML-DSA-87".equals(name)) {
            return Oids.MLDSA87;
        }
        return null;
    }

    private static int mldsaPublicKeyLength(String name) {
        switch (name) {
            case "ML-DSA-44":
                return 1312;
            case "ML-DSA-65":
                return 1952;
            case "ML-DSA-87":
                return 2592;
            default:
                throw new AicException("unsupported ML-DSA parameter set \"" + name + "\"");
        }
    }

    /** Converts a public key to a minimal JWK. */
    public static Jwk publicKeyToJwk(PublicKey pub) {
        try {
            byte[] spkiDer = pub.getEncoded();
            if (spkiDer != null) {
                Jwk jwk = publicKeyToJwk(spkiDer);
                if (jwk != null) {
                    return jwk;
                }
            }
        } catch (Exception ex) {
            // fall through to the classical key checks below
        }
        if (pub instanceof ECPublicKey) {
            ECPublicKey k = (ECPublicKey) pub;
            int bits = curveBits(k);
            String crv;
            switch (bits) {
                case 256:
                    crv = "P-256";
                    break;
                case 384:
                    crv = "P-384";
                    break;
                case 521:
                    crv = "P-521";
                    break;
                default:
                    throw new AicException("unsupported curve");
            }
            int size = (bits + 7) / 8;
            byte[] xb = toFixed(k.getW().getAffineX(), size);
            byte[] yb = toFixed(k.getW().getAffineY(), size);
            return new Jwk("EC", crv, Jws.b64uEncode(xb), Jws.b64uEncode(yb), null, null);
        }
        if (pub instanceof RSAPublicKey) {
            RSAPublicKey k = (RSAPublicKey) pub;
            return new Jwk("RSA", null, null, null,
                    Jws.b64uEncode(toMinimal(k.getModulus())),
                    Jws.b64uEncode(toMinimal(k.getPublicExponent())));
        }
        throw new AicException("unsupported public key type " + pub.getClass().getName());
    }

    /** Converts a DER SubjectPublicKeyInfo to a minimal JWK (ML-DSA AKP or Ed25519 OKP), or null. */
    public static Jwk publicKeyToJwk(byte[] spkiDer) {
        try {
            SubjectPublicKeyInfo spki = SubjectPublicKeyInfo.getInstance(spkiDer);
            requirePqcParamsAbsent(spki);
            ASN1ObjectIdentifier oid = spki.getAlgorithm().getAlgorithm();
            if (Oids.MLDSA44.equals(oid) || Oids.MLDSA65.equals(oid) || Oids.MLDSA87.equals(oid)) {
                String name = SigAlgorithms.jcaName(oid);
                byte[] raw = spki.getPublicKeyData().getBytes();
                if (raw.length != mldsaPublicKeyLength(name)) {
                    throw new AicException("ML-DSA public key length " + raw.length + " invalid for " + name);
                }
                Jwk jwk = new Jwk("AKP", null, null, null, null, null);
                jwk.alg = name;
                jwk.pub = Jws.b64uEncode(raw);
                return jwk;
            }
            if (SigAlgorithms.isComposite(oid)) {
                String name = SigAlgorithms.jcaName(oid);
                byte[] raw = spki.getPublicKeyData().getBytes();
                Jwk jwk = new Jwk("AKP", null, null, null, null, null);
                jwk.alg = name;
                jwk.pub = Jws.b64uEncode(raw);
                return jwk;
            }
            if (Oids.ED25519.equals(oid)) {
                byte[] raw = spki.getPublicKeyData().getBytes();
                return new Jwk("OKP", "Ed25519", Jws.b64uEncode(raw), null, null, null);
            }
        } catch (AicException ex) {
            throw ex;
        } catch (Exception ex) {
            throw new AicException("cannot inspect public key: " + ex.getMessage());
        }
        return null;
    }

    /** Converts a minimal JWK back to a public key. */
    public static PublicKey jwkToPublic(Jwk j) {
        try {
            switch (j.kty) {
                case "EC": {
                    String name;
                    switch (j.crv) {
                        case "P-256":
                            name = "secp256r1";
                            break;
                        case "P-384":
                            name = "secp384r1";
                            break;
                        case "P-521":
                            name = "secp521r1";
                            break;
                        default:
                            throw new AicException("unsupported curve \"" + j.crv + "\"");
                    }
                    org.bouncycastle.jce.spec.ECNamedCurveParameterSpec spec =
                            ECNamedCurveTable.getParameterSpec(name);
                    ECCurve curve = spec.getCurve();
                    byte[] xb = Jws.b64uDecode(j.x);
                    byte[] yb = Jws.b64uDecode(j.y);
                    org.bouncycastle.math.ec.ECPoint point = curve.createPoint(
                            new BigInteger(1, xb), new BigInteger(1, yb));
                    org.bouncycastle.jce.spec.ECPublicKeySpec keySpec =
                            new org.bouncycastle.jce.spec.ECPublicKeySpec(point, spec);
                    KeyFactory kf = KeyFactory.getInstance("EC", "BC");
                    return kf.generatePublic(keySpec);
                }
                case "RSA": {
                    BigInteger n = new BigInteger(1, Jws.b64uDecode(j.n));
                    BigInteger e = new BigInteger(1, Jws.b64uDecode(j.e));
                    KeyFactory kf = KeyFactory.getInstance("RSA");
                    return kf.generatePublic(new RSAPublicKeySpec(n, e));
                }
                case "OKP": {
                    byte[] xb = Jws.b64uDecode(j.x);
                    if (!"Ed25519".equals(j.crv)) {
                        throw new AicException("unsupported OKP crv \"" + j.crv + "\"");
                    }
                    // rebuild the X.509 SubjectPublicKeyInfo for Ed25519
                    org.bouncycastle.asn1.x509.SubjectPublicKeyInfo spki =
                            new org.bouncycastle.asn1.x509.SubjectPublicKeyInfo(
                                    new org.bouncycastle.asn1.x509.AlgorithmIdentifier(Oids.ED25519),
                                    new org.bouncycastle.asn1.DERBitString(xb));
                    KeyFactory kf = KeyFactory.getInstance("X.509");
                    return kf.generatePublic(new java.security.spec.X509EncodedKeySpec(spki.getEncoded()));
                }
                case "AKP": {
                    if (j.alg == null || j.alg.isEmpty()) {
                        throw new AicException("AKP JWK requires alg");
                    }
                    if (j.pub == null || j.pub.isEmpty()) {
                        throw new AicException("AKP JWK requires pub");
                    }
                    if (j.priv != null && !j.priv.isEmpty()) {
                        throw new AicException("AKP JWK with priv is not a public key");
                    }
                    ASN1ObjectIdentifier oid = mldsaOidForName(j.alg);
                    if (oid == null) {
                        oid = SigAlgorithms.oidForName(j.alg);
                        if (oid == null || !SigAlgorithms.isComposite(oid)) {
                            throw new AicException("unsupported AKP alg \"" + j.alg + "\"");
                        }
                        byte[] raw = Jws.b64uDecode(j.pub);
                        SubjectPublicKeyInfo spki = new SubjectPublicKeyInfo(
                                new org.bouncycastle.asn1.x509.AlgorithmIdentifier(oid),
                                new DERBitString(raw));
                        return KeyFactory.getInstance(j.alg, "BC")
                                .generatePublic(new java.security.spec.X509EncodedKeySpec(spki.getEncoded()));
                    }
                    byte[] raw = Jws.b64uDecode(j.pub);
                    if (raw.length != mldsaPublicKeyLength(j.alg)) {
                        throw new AicException("AKP pub length " + raw.length + " invalid for " + j.alg);
                    }
                    SubjectPublicKeyInfo spki = new SubjectPublicKeyInfo(
                            new org.bouncycastle.asn1.x509.AlgorithmIdentifier(oid),
                            new DERBitString(raw));
                    return KeyFactory.getInstance(j.alg, "BC")
                            .generatePublic(new java.security.spec.X509EncodedKeySpec(spki.getEncoded()));
                }
                default:
                    throw new AicException("unsupported kty \"" + j.kty + "\"");
            }
        } catch (AicException ex) {
            throw ex;
        } catch (Exception ex) {
            throw new AicException("cannot import JWK: " + ex.getMessage());
        }
    }

    /**
     * Computes the binding of a public key for the given hash_alg: "jkt"
     * uses the RFC 7638 thumbprint, otherwise the SPKI hash.
     */
    public static String keyHashOf(PublicKey pub, String hashAlg) {
        if ("jkt".equals(hashAlg)) {
            return jwkThumbprint(publicKeyToJwk(pub));
        }
        if (hashAlg == null || hashAlg.isEmpty()) {
            hashAlg = "sha-256";
        }
        return spkiHashPub(pub, hashAlg);
    }

    /** Optional credential bundle: X5C certs (PKI mode) or JWKs (pure-JSON). */
    public static final class PrincipalKeyMaterial {
        public List<java.security.cert.X509Certificate> x5c;
        public Map<String, Jwk> jwk;

        public PrincipalKeyMaterial() {
        }

        public PrincipalKeyMaterial(List<java.security.cert.X509Certificate> x5c, Map<String, Jwk> jwk) {
            this.x5c = x5c;
            this.jwk = jwk;
        }

        /** Finds a principal key whose binding matches the principal claim. */
        public PublicKey lookupByBinding(Claims.Principal p) {
            if ("jkt".equals(p.hashAlg)) {
                if (jwk != null) {
                    for (Jwk j : jwk.values()) {
                        if (jwkThumbprint(j).equals(p.keyHash)) {
                            return jwkToPublic(j);
                        }
                    }
                }
                throw new AicException("no JWK matches key_hash " + p.keyHash);
            }
            String alg = p.hashAlg;
            if (alg == null || alg.isEmpty()) {
                alg = "sha-256";
            }
            if (x5c != null) {
                for (java.security.cert.X509Certificate cert : x5c) {
                    try {
                        byte[] spki = KeyHashUtil.spkiDer(cert);
                        if (spkiHash(spki, alg).equals(p.keyHash)) {
                            try {
                                return cert.getPublicKey();
                            } catch (Exception ex) {
                                PublicKey pub = publicKeyFromSpki(spki);
                                if (pub != null) {
                                    return pub;
                                }
                            }
                        }
                    } catch (AicException ex) {
                        continue;
                    }
                }
            }
            throw new AicException("no certificate matches key_hash " + p.keyHash);
        }
    }

    /** Parses a DER SubjectPublicKeyInfo into a JCA public key when possible. */
    public static PublicKey publicKeyFromSpki(byte[] spkiDer) {
        try {
            SubjectPublicKeyInfo spki = SubjectPublicKeyInfo.getInstance(spkiDer);
            requirePqcParamsAbsent(spki);
            ASN1ObjectIdentifier oid = spki.getAlgorithm().getAlgorithm();
            if (Oids.MLDSA44.equals(oid) || Oids.MLDSA65.equals(oid) || Oids.MLDSA87.equals(oid)) {
                return KeyFactory.getInstance(SigAlgorithms.jcaName(oid), "BC")
                        .generatePublic(new java.security.spec.X509EncodedKeySpec(spkiDer));
            }
            if (SigAlgorithms.isComposite(oid)) {
                return KeyFactory.getInstance(SigAlgorithms.jcaName(oid), "BC")
                        .generatePublic(new java.security.spec.X509EncodedKeySpec(spkiDer));
            }
            if (Oids.ED25519.equals(oid)) {
                return KeyFactory.getInstance("Ed25519", "BC")
                        .generatePublic(new java.security.spec.X509EncodedKeySpec(spkiDer));
            }
            if (oid.getId().equals("1.2.840.10045.2.1")) {
                return KeyFactory.getInstance("EC", "BC")
                        .generatePublic(new java.security.spec.X509EncodedKeySpec(spkiDer));
            }
            if (oid.getId().equals("1.2.840.113549.1.1.1")) {
                return KeyFactory.getInstance("RSA", "BC")
                        .generatePublic(new java.security.spec.X509EncodedKeySpec(spkiDer));
            }
        } catch (Exception ex) {
            return null;
        }
        return null;
    }

    /** Decodes a JWK JSON object. */
    public static Jwk parseJwk(byte[] raw) {
        try {
            return JwtJson.MAPPER.readValue(raw, Jwk.class);
        } catch (Exception ex) {
            throw new AicException("invalid JWK: " + ex.getMessage());
        }
    }

    static int curveBits(ECPublicKey k) {
        return k.getParams().getCurve().getField().getFieldSize();
    }

    /** Minimal unsigned big-endian magnitude, matching Go big.Int.Bytes(). */
    private static byte[] toMinimal(BigInteger v) {
        byte[] raw = v.abs().toByteArray();
        int offset = 0;
        while (offset < raw.length - 1 && raw[offset] == 0) {
            offset++;
        }
        byte[] out = new byte[raw.length - offset];
        System.arraycopy(raw, offset, out, 0, out.length);
        return out;
    }

    private static byte[] toFixed(BigInteger v, int size) {
        byte[] raw = v.toByteArray();
        if (raw.length == size) {
            return raw;
        }
        if (raw.length == size + 1 && raw[0] == 0) {
            // strip the sign/guard byte
            byte[] trimmed = new byte[size];
            System.arraycopy(raw, 1, trimmed, 0, size);
            return trimmed;
        }
        byte[] out = new byte[size];
        int src = 0;
        while (src < raw.length - 1 && raw[src] == 0) {
            src++;
        }
        System.arraycopy(raw, src, out, size - (raw.length - src), raw.length - src);
        return out;
    }
}