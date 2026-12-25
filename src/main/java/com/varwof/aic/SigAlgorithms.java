package com.varwof.aic;

import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.jce.provider.BouncyCastleProvider;

import java.security.Key;
import java.security.NoSuchAlgorithmException;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.interfaces.ECKey;
import java.security.interfaces.RSAKey;
import java.security.spec.ECFieldFp;
import java.security.spec.EllipticCurve;
import java.security.spec.MGF1ParameterSpec;
import java.security.spec.PSSParameterSpec;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * Mapping between X.509 signature AlgorithmIdentifiers and JCA signer/verifier
 * primitives, plus defaults chosen per key type. RSA keys default to RSASSA-PSS
 * with SHA-256 (the draft's preference), matching the member implementations;
 * ECDSA keys pick the digest matching their curve.
 */
public final class SigAlgorithms {
    private SigAlgorithms() {
    }

    /** Post-quantum ML-DSA and Composite ML-DSA OID -> BC JCA signature name. */
    private static final Map<ASN1ObjectIdentifier, String> PQC_JCA_NAMES = new LinkedHashMap<>();
    private static final Map<String, ASN1ObjectIdentifier> PQC_OIDS_BY_NAME = new LinkedHashMap<>();

    private static void registerPqc(ASN1ObjectIdentifier oid, String name) {
        PQC_JCA_NAMES.put(oid, name);
        PQC_OIDS_BY_NAME.put(name, oid);
    }

    static {
        // ensure the BouncyCastle provider is registered before any use
        if (java.security.Security.getProvider("BC") == null) {
            java.security.Security.addProvider(new BouncyCastleProvider());
        }
        registerPqc(Oids.MLDSA44, "ML-DSA-44");
        registerPqc(Oids.MLDSA65, "ML-DSA-65");
        registerPqc(Oids.MLDSA87, "ML-DSA-87");
        registerPqc(Oids.COMPOSITE_MLDSA44_RSA2048_PSS_SHA256, "MLDSA44-RSA2048-PSS-SHA256");
        registerPqc(Oids.COMPOSITE_MLDSA44_RSA2048_PKCS15_SHA256, "MLDSA44-RSA2048-PKCS15-SHA256");
        registerPqc(Oids.COMPOSITE_MLDSA44_ED25519_SHA512, "MLDSA44-Ed25519-SHA512");
        registerPqc(Oids.COMPOSITE_MLDSA44_ECDSA_P256_SHA256, "MLDSA44-ECDSA-P256-SHA256");
        registerPqc(Oids.COMPOSITE_MLDSA65_RSA3072_PSS_SHA512, "MLDSA65-RSA3072-PSS-SHA512");
        registerPqc(Oids.COMPOSITE_MLDSA65_RSA3072_PKCS15_SHA512, "MLDSA65-RSA3072-PKCS15-SHA512");
        registerPqc(Oids.COMPOSITE_MLDSA65_RSA4096_PSS_SHA512, "MLDSA65-RSA4096-PSS-SHA512");
        registerPqc(Oids.COMPOSITE_MLDSA65_RSA4096_PKCS15_SHA512, "MLDSA65-RSA4096-PKCS15-SHA512");
        registerPqc(Oids.COMPOSITE_MLDSA65_ECDSA_P256_SHA512, "MLDSA65-ECDSA-P256-SHA512");
        registerPqc(Oids.COMPOSITE_MLDSA65_ECDSA_P384_SHA512, "MLDSA65-ECDSA-P384-SHA512");
        registerPqc(Oids.COMPOSITE_MLDSA65_ECDSA_BRAINPOOL_P256R1_SHA512, "MLDSA65-ECDSA-brainpoolP256r1-SHA512");
        registerPqc(Oids.COMPOSITE_MLDSA65_ED25519_SHA512, "MLDSA65-Ed25519-SHA512");
        registerPqc(Oids.COMPOSITE_MLDSA87_ECDSA_P384_SHA512, "MLDSA87-ECDSA-P384-SHA512");
        registerPqc(Oids.COMPOSITE_MLDSA87_ECDSA_BRAINPOOL_P384R1_SHA512, "MLDSA87-ECDSA-brainpoolP384r1-SHA512");
        registerPqc(Oids.COMPOSITE_MLDSA87_ED448_SHAKE256, "MLDSA87-Ed448-SHAKE256");
        registerPqc(Oids.COMPOSITE_MLDSA87_RSA3072_PSS_SHA512, "MLDSA87-RSA3072-PSS-SHA512");
        registerPqc(Oids.COMPOSITE_MLDSA87_RSA4096_PSS_SHA512, "MLDSA87-RSA4096-PSS-SHA512");
        registerPqc(Oids.COMPOSITE_MLDSA87_ECDSA_P521_SHA512, "MLDSA87-ECDSA-P521-SHA512");
    }

    /** JCA signature algorithm name for a signature OID; throws when unsupported. */
    public static String jcaName(ASN1ObjectIdentifier oid) {
        String pqc = PQC_JCA_NAMES.get(oid);
        if (pqc != null) {
            return pqc;
        }
        if (Oids.ECDSA_WITH_SHA256.equals(oid)) {
            return "SHA256withECDSA";
        }
        if (Oids.ECDSA_WITH_SHA384.equals(oid)) {
            return "SHA384withECDSA";
        }
        if (Oids.ECDSA_WITH_SHA512.equals(oid)) {
            return "SHA512withECDSA";
        }
        if (Oids.RSA_WITH_SHA256.equals(oid)) {
            return "SHA256withRSA";
        }
        if (Oids.RSA_WITH_SHA384.equals(oid)) {
            return "SHA384withRSA";
        }
        if (Oids.RSA_WITH_SHA512.equals(oid)) {
            return "SHA512withRSA";
        }
        if (Oids.RSA_PSS.equals(oid)) {
            return "SHA256withRSAandMGF1"; // salt/hash configured explicitly by caller
        }
        if (Oids.ED25519.equals(oid)) {
            return "Ed25519";
        }
        throw new AicException("signature: unsupported algorithm OID " + oid);
    }

    /** Digest OID implied by a (non-PSS) signature OID, when applicable. */
    public static ASN1ObjectIdentifier digestOid(ASN1ObjectIdentifier sigOid) {
        if (Oids.ECDSA_WITH_SHA256.equals(sigOid) || Oids.RSA_WITH_SHA256.equals(sigOid)) {
            return Oids.SHA256;
        }
        if (Oids.ECDSA_WITH_SHA384.equals(sigOid) || Oids.RSA_WITH_SHA384.equals(sigOid)) {
            return Oids.SHA384;
        }
        if (Oids.ECDSA_WITH_SHA512.equals(sigOid) || Oids.RSA_WITH_SHA512.equals(sigOid)) {
            return Oids.SHA512;
        }
        return null; // PSS, Ed25519 -> none
    }

    public static boolean isSupported(ASN1ObjectIdentifier oid) {
        try {
            jcaName(oid);
            return true;
        } catch (AicException ex) {
            return false;
        }
    }

    /** True when the algorithm requires AlgorithmIdentifier parameters to be absent. */
    public static boolean requiresAbsentParameters(ASN1ObjectIdentifier oid) {
        return PQC_JCA_NAMES.containsKey(oid);
    }

    /** True for pure ML-DSA and Composite ML-DSA signature/key OIDs. */
    public static boolean isPQC(ASN1ObjectIdentifier oid) {
        return oid != null && PQC_JCA_NAMES.containsKey(oid);
    }

    /** True when oid is one of the RFC 10073 Composite ML-DSA signature OIDs. */
    public static boolean isComposite(ASN1ObjectIdentifier oid) {
        String name = PQC_JCA_NAMES.get(oid);
        return name != null && name.startsWith("MLDSA");
    }

    /** Reverse lookup: BC JCA signature/key algorithm name to its OID, or null. */
    public static ASN1ObjectIdentifier oidForName(String name) {
        return PQC_OIDS_BY_NAME.get(name);
    }

    /** Recommended signature OID for the given private key. */
    public static ASN1ObjectIdentifier forKey(PrivateKey key) {
        String algorithm = key.getAlgorithm();
        if (algorithm != null) {
            ASN1ObjectIdentifier pqc = PQC_OIDS_BY_NAME.get(algorithm);
            if (pqc != null) {
                return pqc;
            }
        }
        if (key instanceof ECKey) {
            int bits = curveBits((ECKey) key);
            if (bits >= 521) {
                return Oids.ECDSA_WITH_SHA512;
            }
            if (bits >= 384) {
                return Oids.ECDSA_WITH_SHA384;
            }
            return Oids.ECDSA_WITH_SHA256;
        }
        if (key instanceof RSAKey) {
            return Oids.RSA_PSS;
        }
        if ("Ed25519".equals(key.getAlgorithm())) {
            return Oids.ED25519;
        }
        throw new AicException("signature: unsupported key type " + key.getAlgorithm());
    }

    static int curveBits(ECKey key) {
        EllipticCurve curve = key.getParams().getCurve();
        return curve.getField().getFieldSize();
    }

    /** PSS parameters matching the digests used by the AIC family. */
    public static PSSParameterSpec pssParamSpec(ASN1ObjectIdentifier digestOid, String mdName) {
        int digestBits = HashAlgorithms.outputLength(digestOid) * 8;
        return new PSSParameterSpec(mdName, "MGF1", new MGF1ParameterSpec(mdName), digestBits / 8, 1);
    }

    static java.security.Signature signatureFor(ASN1ObjectIdentifier sigOid, String provider) throws NoSuchAlgorithmException {
        if (provider == null || provider.isEmpty()) {
            provider = null;
        }
        String name = jcaName(sigOid);
        try {
            return provider == null ? java.security.Signature.getInstance(name) : java.security.Signature.getInstance(name, provider);
        } catch (java.security.NoSuchProviderException ex) {
            throw new NoSuchAlgorithmException("provider " + provider + " missing: " + ex.getMessage());
        }
    }

    /** Verify a DER signature against a message, choosing JCA name + PSS param by OID. */
    public static boolean verify(ASN1ObjectIdentifier sigOid, PublicKey key, byte[] message, byte[] signature) {
        try {
            java.security.Signature sig = signatureFor(sigOid, "BC");
            if (Oids.RSA_PSS.equals(sigOid)) {
                sig.setParameter(pssParamSpec(Oids.SHA256, "SHA-256"));
            }
            if (Oids.ED25519.equals(sigOid) && signature.length != 64) {
                return false;
            }
            if (Oids.MLDSA44.equals(sigOid) && signature.length != 2420) {
                return false;
            }
            if (Oids.MLDSA65.equals(sigOid) && signature.length != 3309) {
                return false;
            }
            if (Oids.MLDSA87.equals(sigOid) && signature.length != 4627) {
                return false;
            }
            sig.initVerify(key);
            sig.update(message);
            return sig.verify(signature);
        } catch (Exception ex) {
            return false;
        }
    }
}