package com.varwof.aic.jwt;

import com.varwof.aic.AicException;
import com.varwof.aic.KeyHashUtil;
import com.varwof.aic.Oids;
import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo;

import java.security.MessageDigest;
import java.security.PublicKey;
import java.security.cert.CertificateEncodingException;
import java.security.cert.X509Certificate;
import java.security.interfaces.ECPublicKey;
import java.security.interfaces.RSAPublicKey;
import java.util.ArrayList;
import java.util.Base64;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;

/**
 * X.509 certificate &rarr; JWK / JWKS interop. Mirrors Go
 * {@code types/aicjwt/certjwk.go}.
 *
 * <p>The {@code kid} is the base64url SHA-256 of the certificate's
 * SubjectPublicKeyInfo, matching the AIC-JWT key_hash semantics. A JWKS key
 * therefore names the exact certificate the X.509 chain is rooted at.</p>
 */
public final class CertJwk {
    private CertJwk() {
    }

    /** A JWK Set (RFC 7517 §5). */
    public static final class Jwks {
        public List<KeyHash.Jwk> keys;

        public Jwks() {
            this.keys = new ArrayList<>();
        }

        public Jwks(List<KeyHash.Jwk> keys) {
            this.keys = keys == null ? new ArrayList<>() : new ArrayList<>(keys);
        }
    }

    /**
     * Convert an X.509 certificate into a JWK carrying the CF identity
     * binding: {@code kid} = SPKI hash, {@code x5c} = the certificate,
     * {@code x5t} = SHA-256 thumbprint.
     */
    public static KeyHash.Jwk certToJwk(X509Certificate cert) {
        if (cert == null) {
            throw new AicException("cert = nil for CertToJWK");
        }
        byte[] spki = KeyHashUtil.spkiDer(cert);
        if (spki == null || spki.length == 0) {
            throw new AicException("cert public key is nil");
        }
        KeyHash.Jwk jwk = KeyHash.publicKeyToJwk(spki);
        if (jwk == null) {
            PublicKey pub = cert.getPublicKey();
            if (pub == null) {
                throw new AicException("cert public key is nil");
            }
            jwk = KeyHash.publicKeyToJwk(pub);
        }
        jwk.kid = KeyHash.spkiHash(spki, "sha-256");
        jwk.use = "sig";
        try {
            byte[] raw = cert.getEncoded();
            jwk.x5c = List.of(Base64.getEncoder().encodeToString(raw));
            jwk.x5t = Jws.b64uEncode(MessageDigest.getInstance("SHA-256").digest(raw));
        } catch (CertificateEncodingException ex) {
            throw new AicException("cert: encode failed: " + ex.getMessage(), ex);
        } catch (java.security.NoSuchAlgorithmException ex) {
            throw new AicException("SHA-256 unavailable: " + ex.getMessage(), ex);
        }
        return jwk;
    }

    /** Build a JWKS from certificates; keys are deduplicated by {@code kid}. */
    public static Jwks buildJwks(List<X509Certificate> certs) {
        if (certs == null || certs.isEmpty()) {
            return new Jwks();
        }
        List<KeyHash.Jwk> keys = new ArrayList<>(certs.size());
        Set<String> seen = new LinkedHashSet<>();
        for (X509Certificate cert : certs) {
            if (cert == null) {
                continue;
            }
            KeyHash.Jwk jwk = certToJwk(cert);
            if (seen.add(jwk.kid)) {
                keys.add(jwk);
            }
        }
        return new Jwks(keys);
    }

    /** Return the marshaled JWKS for a certificate set. */
    public static byte[] buildJwksJson(List<X509Certificate> certs) {
        try {
            return JwtJson.MAPPER.writeValueAsBytes(buildJwks(certs));
        } catch (com.fasterxml.jackson.core.JsonProcessingException ex) {
            throw new AicException("JWKS: marshal failed: " + ex.getMessage(), ex);
        }
    }

    /**
     * Derive the JOSE algorithm implied by a public key: P-256/P-384/P-521
     * &rarr; ES256/ES384/ES512, RSA &ge; 3072 bits &rarr; PS256, smaller RSA
     * &rarr; RS256, Ed25519 &rarr; EdDSA.
     */
    public static String algForPublicKey(PublicKey pub) {
        if (pub == null) {
            throw new AicException("unsupported public key type <nil>");
        }
        try {
            String fromSpki = algForSpki(pub.getEncoded());
            if (fromSpki != null) {
                return fromSpki;
            }
        } catch (AicException ex) {
            if (ex.getMessage() != null && ex.getMessage().contains("parameters must be absent")) {
                throw ex;
            }
        } catch (Exception ex) {
            // fall through to the classical checks below
        }
        if (pub instanceof ECPublicKey ec) {
            int bits = ec.getParams().getCurve().getField().getFieldSize();
            switch (bits) {
                case 256:
                    return "ES256";
                case 384:
                    return "ES384";
                case 521:
                    return "ES512";
                default:
                    throw new AicException("unsupported EC curve");
            }
        }
        if (pub instanceof RSAPublicKey rsa) {
            return rsa.getModulus().bitLength() >= 3072 ? "PS256" : "RS256";
        }
        try {
            SubjectPublicKeyInfo spki = SubjectPublicKeyInfo.getInstance(pub.getEncoded());
            if (Oids.ED25519.equals(spki.getAlgorithm().getAlgorithm())) {
                return "EdDSA";
            }
        } catch (Exception ex) {
            throw new AicException("cannot inspect public key: " + ex.getMessage(), ex);
        }
        throw new AicException("unsupported public key type " + pub.getClass().getName());
    }

    /** Derives the JOSE algorithm implied by a DER SubjectPublicKeyInfo, or null when not PQC. */
    public static String algForSpki(byte[] spkiDer) {
        if (spkiDer == null) {
            throw new AicException("unsupported public key type <nil>");
        }
        try {
            SubjectPublicKeyInfo spki = SubjectPublicKeyInfo.getInstance(spkiDer);
            ASN1ObjectIdentifier oid = spki.getAlgorithm().getAlgorithm();
            if (com.varwof.aic.SigAlgorithms.requiresAbsentParameters(oid)
                    && spki.getAlgorithm().getParameters() != null) {
                throw new AicException(oid.getId()
                        + " SubjectPublicKeyInfo AlgorithmIdentifier parameters must be absent");
            }
            if (Oids.MLDSA44.equals(oid) || Oids.MLDSA65.equals(oid) || Oids.MLDSA87.equals(oid)) {
                return com.varwof.aic.SigAlgorithms.jcaName(oid);
            }
            if (com.varwof.aic.SigAlgorithms.isComposite(oid)) {
                return com.varwof.aic.SigAlgorithms.jcaName(oid);
            }
            if (Oids.ED25519.equals(oid)) {
                return "EdDSA";
            }
        } catch (AicException ex) {
            throw ex;
        } catch (Exception ex) {
            throw new AicException("cannot inspect public key: " + ex.getMessage(), ex);
        }
        return null;
    }
}
