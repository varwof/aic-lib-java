package com.varwof.aic;

import org.bouncycastle.asn1.ASN1ObjectIdentifier;

/**
 * OID assignments for the Varwof AIC family (IANA PEN 1.3.6.1.4.1.66257).
 * Mirrors the canonical table in the Go reference implementation
 * ({@code types/oid.go}) and draft-wei-aic-identity-cert-00 section 4.1.
 */
public final class Oids {
    private Oids() {
    }

    /** id-varwof : 1.3.6.1.4.1.66257 */
    public static final ASN1ObjectIdentifier VARWOF = new ASN1ObjectIdentifier("1.3.6.1.4.1.66257");

    // ---- AIC extension tree (identity & authorization core) ----
    /** AIC extension OID : 1.3.6.1.4.1.66257.1.1 */
    public static final ASN1ObjectIdentifier AIC = VARWOF.branch("1.1");
    /** AgentIdentity sub-OID : 1.3.6.1.4.1.66257.1.1.1 */
    public static final ASN1ObjectIdentifier AIC_AGENT_IDENTITY = VARWOF.branch("1.1.1");
    /** DelegationAuthorization sub-OID : 1.3.6.1.4.1.66257.1.1.2 */
    public static final ASN1ObjectIdentifier AIC_DELEGATION_AUTHORIZATION = VARWOF.branch("1.1.2");
    /** DelegationDepthControl : 1.3.6.1.4.1.66257.1.1.4 */
    public static final ASN1ObjectIdentifier DELEGATION_DEPTH_CONTROL = VARWOF.branch("1.1.4");
    /** chainDepth : 1.3.6.1.4.1.66257.1.1.4.1 */
    public static final ASN1ObjectIdentifier DDC_CHAIN_DEPTH = VARWOF.branch("1.1.4.1");
    /** maxDepth : 1.3.6.1.4.1.66257.1.1.4.2 */
    public static final ASN1ObjectIdentifier DDC_MAX_DEPTH = VARWOF.branch("1.1.4.2");

    /** PrincipalAuthorization extension OID : 1.3.6.1.4.1.66257.1.2 */
    public static final ASN1ObjectIdentifier PRINCIPAL_AUTHORIZATION = VARWOF.branch("1.2");
    /** Renewal token : 1.3.6.1.4.1.66257.1.6 */
    public static final ASN1ObjectIdentifier RENEWAL_TOKEN = VARWOF.branch("1.6");

    // ---- 3.x certification extensions ----
    /** Identity extension : 1.3.6.1.4.1.66257.1 */
    public static final ASN1ObjectIdentifier IDENTITY_EXT = VARWOF.branch("1");
    /** Certification extension : 1.3.6.1.4.1.66257.3 */
    public static final ASN1ObjectIdentifier CERTIFICATION_EXT = VARWOF.branch("3");
    /** 1.3.6.1.4.1.66257.3.1 */
    public static final ASN1ObjectIdentifier MARKET_ACCESS_ID = VARWOF.branch("3.1");
    /** 1.3.6.1.4.1.66257.3.2 */
    public static final ASN1ObjectIdentifier TRUST_LEVEL = VARWOF.branch("3.2");
    /** 1.3.6.1.4.1.66257.3.3 */
    public static final ASN1ObjectIdentifier CROSS_BORDER = VARWOF.branch("3.3");

    // ---- 5.x GM algorithms ----
    /** 1.3.6.1.4.1.66257.5 */
    public static final ASN1ObjectIdentifier GM = VARWOF.branch("5");
    /** SM2 signature : 1.3.6.1.4.1.66257.5.1 */
    public static final ASN1ObjectIdentifier SM2_SIG = VARWOF.branch("5.1");
    /** SM3 hash : 1.3.6.1.4.1.66257.5.2 */
    public static final ASN1ObjectIdentifier SM3_HASH = VARWOF.branch("5.2");
    /** SM4 encryption : 1.3.6.1.4.1.66257.5.3 */
    public static final ASN1ObjectIdentifier SM4_ENC = VARWOF.branch("5.3");
    /** SM2-with-SM3 signature : 1.3.6.1.4.1.66257.5.4 */
    public static final ASN1ObjectIdentifier SM2_SM3_SIG = VARWOF.branch("5.4");

    // ---- 6.x Certificate Transparency ----
    /** 1.3.6.1.4.1.66257.6 */
    public static final ASN1ObjectIdentifier CT = VARWOF.branch("6");
    /** SCT : 1.3.6.1.4.1.66257.6.1 */
    public static final ASN1ObjectIdentifier CT_SCT = VARWOF.branch("6.1");
    /** CT log : 1.3.6.1.4.1.66257.6.2 */
    public static final ASN1ObjectIdentifier CT_LOG = VARWOF.branch("6.2");

    // ---- Signature algorithm OIDs ----
    /** 1.2.840.10045.4.3.2 ecdsa-with-SHA256 */
    public static final ASN1ObjectIdentifier ECDSA_WITH_SHA256 = new ASN1ObjectIdentifier("1.2.840.10045.4.3.2");
    /** 1.2.840.10045.4.3.3 ecdsa-with-SHA384 */
    public static final ASN1ObjectIdentifier ECDSA_WITH_SHA384 = new ASN1ObjectIdentifier("1.2.840.10045.4.3.3");
    /** 1.2.840.10045.4.3.4 ecdsa-with-SHA512 */
    public static final ASN1ObjectIdentifier ECDSA_WITH_SHA512 = new ASN1ObjectIdentifier("1.2.840.10045.4.3.4");
    /** 1.2.840.113549.1.1.11 sha256WithRSAEncryption */
    public static final ASN1ObjectIdentifier RSA_WITH_SHA256 = new ASN1ObjectIdentifier("1.2.840.113549.1.1.11");
    /** 1.2.840.113549.1.1.12 sha384WithRSAEncryption */
    public static final ASN1ObjectIdentifier RSA_WITH_SHA384 = new ASN1ObjectIdentifier("1.2.840.113549.1.1.12");
    /** 1.2.840.113549.1.1.13 sha512WithRSAEncryption */
    public static final ASN1ObjectIdentifier RSA_WITH_SHA512 = new ASN1ObjectIdentifier("1.2.840.113549.1.1.13");
    /** 1.2.840.113549.1.1.10 RSASSA-PSS */
    public static final ASN1ObjectIdentifier RSA_PSS = new ASN1ObjectIdentifier("1.2.840.113549.1.1.10");
    /** 1.3.101.112 Ed25519 */
    public static final ASN1ObjectIdentifier ED25519 = new ASN1ObjectIdentifier("1.3.101.112");

    // ---- Post-quantum ML-DSA OIDs (RFC 9881) ----
    /** 2.16.840.1.101.3.4.3.17 id-ml-dsa-44 */
    public static final ASN1ObjectIdentifier MLDSA44 = new ASN1ObjectIdentifier("2.16.840.1.101.3.4.3.17");
    /** 2.16.840.1.101.3.4.3.18 id-ml-dsa-65 */
    public static final ASN1ObjectIdentifier MLDSA65 = new ASN1ObjectIdentifier("2.16.840.1.101.3.4.3.18");
    /** 2.16.840.1.101.3.4.3.19 id-ml-dsa-87 */
    public static final ASN1ObjectIdentifier MLDSA87 = new ASN1ObjectIdentifier("2.16.840.1.101.3.4.3.19");

    // ---- Composite ML-DSA OIDs (RFC 10073) ----
    /** 1.3.6.1.5.5.7.6.37 id-MLDSA44-RSA2048-PSS-SHA256 */
    public static final ASN1ObjectIdentifier COMPOSITE_MLDSA44_RSA2048_PSS_SHA256 = new ASN1ObjectIdentifier("1.3.6.1.5.5.7.6.37");
    /** 1.3.6.1.5.5.7.6.38 id-MLDSA44-RSA2048-PKCS15-SHA256 */
    public static final ASN1ObjectIdentifier COMPOSITE_MLDSA44_RSA2048_PKCS15_SHA256 = new ASN1ObjectIdentifier("1.3.6.1.5.5.7.6.38");
    /** 1.3.6.1.5.5.7.6.39 id-MLDSA44-Ed25519-SHA512 */
    public static final ASN1ObjectIdentifier COMPOSITE_MLDSA44_ED25519_SHA512 = new ASN1ObjectIdentifier("1.3.6.1.5.5.7.6.39");
    /** 1.3.6.1.5.5.7.6.40 id-MLDSA44-ECDSA-P256-SHA256 */
    public static final ASN1ObjectIdentifier COMPOSITE_MLDSA44_ECDSA_P256_SHA256 = new ASN1ObjectIdentifier("1.3.6.1.5.5.7.6.40");
    /** 1.3.6.1.5.5.7.6.41 id-MLDSA65-RSA3072-PSS-SHA512 */
    public static final ASN1ObjectIdentifier COMPOSITE_MLDSA65_RSA3072_PSS_SHA512 = new ASN1ObjectIdentifier("1.3.6.1.5.5.7.6.41");
    /** 1.3.6.1.5.5.7.6.42 id-MLDSA65-RSA3072-PKCS15-SHA512 */
    public static final ASN1ObjectIdentifier COMPOSITE_MLDSA65_RSA3072_PKCS15_SHA512 = new ASN1ObjectIdentifier("1.3.6.1.5.5.7.6.42");
    /** 1.3.6.1.5.5.7.6.43 id-MLDSA65-RSA4096-PSS-SHA512 */
    public static final ASN1ObjectIdentifier COMPOSITE_MLDSA65_RSA4096_PSS_SHA512 = new ASN1ObjectIdentifier("1.3.6.1.5.5.7.6.43");
    /** 1.3.6.1.5.5.7.6.44 id-MLDSA65-RSA4096-PKCS15-SHA512 */
    public static final ASN1ObjectIdentifier COMPOSITE_MLDSA65_RSA4096_PKCS15_SHA512 = new ASN1ObjectIdentifier("1.3.6.1.5.5.7.6.44");
    /** 1.3.6.1.5.5.7.6.45 id-MLDSA65-ECDSA-P256-SHA512 */
    public static final ASN1ObjectIdentifier COMPOSITE_MLDSA65_ECDSA_P256_SHA512 = new ASN1ObjectIdentifier("1.3.6.1.5.5.7.6.45");
    /** 1.3.6.1.5.5.7.6.46 id-MLDSA65-ECDSA-P384-SHA512 */
    public static final ASN1ObjectIdentifier COMPOSITE_MLDSA65_ECDSA_P384_SHA512 = new ASN1ObjectIdentifier("1.3.6.1.5.5.7.6.46");
    /** 1.3.6.1.5.5.7.6.47 id-MLDSA65-ECDSA-brainpoolP256r1-SHA512 */
    public static final ASN1ObjectIdentifier COMPOSITE_MLDSA65_ECDSA_BRAINPOOL_P256R1_SHA512 = new ASN1ObjectIdentifier("1.3.6.1.5.5.7.6.47");
    /** 1.3.6.1.5.5.7.6.48 id-MLDSA65-Ed25519-SHA512 */
    public static final ASN1ObjectIdentifier COMPOSITE_MLDSA65_ED25519_SHA512 = new ASN1ObjectIdentifier("1.3.6.1.5.5.7.6.48");
    /** 1.3.6.1.5.5.7.6.49 id-MLDSA87-ECDSA-P384-SHA512 */
    public static final ASN1ObjectIdentifier COMPOSITE_MLDSA87_ECDSA_P384_SHA512 = new ASN1ObjectIdentifier("1.3.6.1.5.5.7.6.49");
    /** 1.3.6.1.5.5.7.6.50 id-MLDSA87-ECDSA-brainpoolP384r1-SHA512 */
    public static final ASN1ObjectIdentifier COMPOSITE_MLDSA87_ECDSA_BRAINPOOL_P384R1_SHA512 = new ASN1ObjectIdentifier("1.3.6.1.5.5.7.6.50");
    /** 1.3.6.1.5.5.7.6.51 id-MLDSA87-Ed448-SHAKE256 */
    public static final ASN1ObjectIdentifier COMPOSITE_MLDSA87_ED448_SHAKE256 = new ASN1ObjectIdentifier("1.3.6.1.5.5.7.6.51");
    /** 1.3.6.1.5.5.7.6.52 id-MLDSA87-RSA3072-PSS-SHA512 */
    public static final ASN1ObjectIdentifier COMPOSITE_MLDSA87_RSA3072_PSS_SHA512 = new ASN1ObjectIdentifier("1.3.6.1.5.5.7.6.52");
    /** 1.3.6.1.5.5.7.6.53 id-MLDSA87-RSA4096-PSS-SHA512 */
    public static final ASN1ObjectIdentifier COMPOSITE_MLDSA87_RSA4096_PSS_SHA512 = new ASN1ObjectIdentifier("1.3.6.1.5.5.7.6.53");
    /** 1.3.6.1.5.5.7.6.54 id-MLDSA87-ECDSA-P521-SHA512 */
    public static final ASN1ObjectIdentifier COMPOSITE_MLDSA87_ECDSA_P521_SHA512 = new ASN1ObjectIdentifier("1.3.6.1.5.5.7.6.54");

    // ---- Hash algorithm OIDs ----
    /** 2.16.840.1.101.3.4.2.1 SHA-256 */
    public static final ASN1ObjectIdentifier SHA256 = new ASN1ObjectIdentifier("2.16.840.1.101.3.4.2.1");
    /** 2.16.840.1.101.3.4.2.2 SHA-384 */
    public static final ASN1ObjectIdentifier SHA384 = new ASN1ObjectIdentifier("2.16.840.1.101.3.4.2.2");
    /** 2.16.840.1.101.3.4.2.3 SHA-512 */
    public static final ASN1ObjectIdentifier SHA512 = new ASN1ObjectIdentifier("2.16.840.1.101.3.4.2.3");
    /** 2.16.840.1.101.3.4.2.8 SHA3-256 */
    public static final ASN1ObjectIdentifier SHA3_256 = new ASN1ObjectIdentifier("2.16.840.1.101.3.4.2.8");
    /** 2.16.840.1.101.3.4.2.9 SHA3-384 */
    public static final ASN1ObjectIdentifier SHA3_384 = new ASN1ObjectIdentifier("2.16.840.1.101.3.4.2.9");
    /** 2.16.840.1.101.3.4.2.10 SHA3-512 */
    public static final ASN1ObjectIdentifier SHA3_512 = new ASN1ObjectIdentifier("2.16.840.1.101.3.4.2.10");
    /** 1.2.156.10197.1.401 SM3 */
    public static final ASN1ObjectIdentifier SM3 = new ASN1ObjectIdentifier("1.2.156.10197.1.401");
}