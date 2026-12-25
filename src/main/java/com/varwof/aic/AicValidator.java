package com.varwof.aic;

import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo;
import org.bouncycastle.cert.X509CertificateHolder;

import java.security.PublicKey;
import java.security.cert.X509Certificate;
import java.util.Arrays;
import java.util.List;
import java.util.Set;

/**
 * Validation of {@link Aic} and its sub-structures. Port of Go
 * {@code ValidateAIC}, {@code ValidatePrincipalUidKeyHash}, and
 * {@code ValidateMaxConcurrentParam}; rejects the same inputs.
 */
public final class AicValidator {
    private AicValidator() {
    }

    private static final String CONSTRAINT_SCHEME = "varwof/constraint-v1";
    private static final Set<String> CONSTRAINT_SCHEMES = Set.of("constraint", "constraint-v1", CONSTRAINT_SCHEME);

    private static final List<ASN1ObjectIdentifier> KNOWN_EXTENSION_OIDS = List.of(
            Oids.AIC_AGENT_IDENTITY,
            Oids.AIC_DELEGATION_AUTHORIZATION,
            Oids.DELEGATION_DEPTH_CONTROL,
            Oids.PRINCIPAL_AUTHORIZATION,
            Oids.MARKET_ACCESS_ID);

    public static void validate(Aic aic) {
        if (aic == null) {
            throw new AicException("aic: nil");
        }
        if (aic.version() != 1 && aic.version() != 2) {
            throw new AicException("aic: version " + aic.version() + " unsupported, must be 1 or 2");
        }
        if (aic.agentId().length() < 1 || aic.agentId().length() > 256) {
            throw new AicException("aic: agentId length " + aic.agentId().length() + ": must be 1-256");
        }
        List<Capability> caps = aic.capabilities();
        if (caps.size() > Limits.MAX_CAPABILITIES) {
            throw new AicException("aic: capabilities count " + caps.size() + " exceeds max " + Limits.MAX_CAPABILITIES);
        }
        for (int i = 0; i < caps.size(); i++) {
            Capability cap = caps.get(i);
            checkLen("aic: capability[" + i + "].schemeId", cap.schemeId(), 1, 128);
            checkLen("aic: capability[" + i + "].capabilityId", cap.capabilityId(), 1, 256);
            if (cap.hasParameters() && cap.parameters().length > Limits.MAX_CAP_PARAMS) {
                throw new AicException("aic: capability[" + i + "].parameters length " + cap.parameters().length
                        + ": must be 0-" + Limits.MAX_CAP_PARAMS);
            }
            if (cap.hasParameters() && !JsonUtil.isJsonContainer(cap.parameters())) {
                throw new AicException("aic: capability[" + i
                        + "].parameters: must be a JSON object or array");
            }
            if (CONSTRAINT_SCHEME.equals(cap.schemeId())) {
                throw new AicException("aic: capability[" + i + "].schemeId \"" + CONSTRAINT_SCHEME
                        + "\": constraint scheme forbidden in capabilities");
            }
        }
        if (aic.extensions().size() > Limits.MAX_EXTENSIONS_SLOTS) {
            throw new AicException("aic: extensions count " + aic.extensions().size()
                    + " exceeds max " + Limits.MAX_EXTENSIONS_SLOTS);
        }
        for (int i = 0; i < aic.extensions().size(); i++) {
            ExtField ext = aic.extensions().get(i);
            if (ext.critical() && !KNOWN_EXTENSION_OIDS.contains(ext.extnId())) {
                throw new AicException("aic: extensions[" + i + "] has unknown critical OID " + ext.extnId().getId());
            }
        }
        PrincipalUid pu = aic.principalUid();
        checkLen("aic: principalUid.realm", pu.realm, 1, 128);
        checkLen("aic: principalUid.identifier", pu.identifier, 1, 256);
        validatePrincipalUidKeyHash(pu);

        DelegationAuthorization da = aic.delegationAuthorization();
        if (da == null || !da.isPresent()) {
            throw new AicException("aic: delegationAuthorization is required but missing");
        }
        if (da.signatureAlgorithm() != null
                && SigAlgorithms.requiresAbsentParameters(da.signatureAlgorithm().oid)
                && da.signatureAlgorithm().hasParameters()) {
            throw new AicException("aic: " + da.signatureAlgorithm().oid.getId()
                    + " AlgorithmIdentifier parameters must be absent");
        }
        if (da.reason().reasonCode().isEmpty()) {
            throw new AicException("aic: delegationAuth.reason.reasonCode: must not be empty");
        }
        if (da.reason().description().isEmpty()) {
            throw new AicException("aic: delegationAuth.reason.description: must not be empty");
        }
        if (da.reason().reasonCode().length() > 64) {
            throw new AicException("aic: delegationAuth.reason.reasonCode length " + da.reason().reasonCode().length() + ": must be <= 64");
        }
        if (da.reason().description().length() > 512) {
            throw new AicException("aic: delegationAuth.reason.description length " + da.reason().description().length() + ": must be <= 512");
        }
        if (da.nonce() == null || da.nonce().length != Limits.MAX_NONCE_LEN) {
            throw new AicException("aic: delegationAuth.nonce length "
                    + (da.nonce() == null ? 0 : da.nonce().length) + ": must be exactly " + Limits.MAX_NONCE_LEN + " bytes");
        }
        int lifetime = da.requestedLifetime();
        if (lifetime == 0) {
            lifetime = Limits.MIN_REQUESTED_LIFETIME;
        }
        if (lifetime < 1 || lifetime > Limits.MAX_REQUESTED_LIFETIME) {
            throw new AicException("aic: delegationAuth.requestedLifetime " + da.requestedLifetime()
                    + ": must be 1-" + Limits.MAX_REQUESTED_LIFETIME);
        }
        validateConstraints("aic", aic.authorizationConstraints());
        validateDelegationDepthControl(aic);
    }

    /**
     * Enforce the AIC -03 single-level profile on DelegationDepthControl
     * extensions: chainDepth must be 0, never exceed maxDepth, and both values
     * must fit 0..255.
     */
    public static void validateDelegationDepthControl(Aic aic) {
        if (aic == null) {
            return;
        }
        for (int i = 0; i < aic.extensions().size(); i++) {
            ExtField ext = aic.extensions().get(i);
            if (!Oids.DELEGATION_DEPTH_CONTROL.equals(ext.extnId())) {
                continue;
            }
            DelegationDepthControl ddc;
            try {
                ddc = DelegationDepthControl.parse(ext.extnValue());
            } catch (AicException ex) {
                throw new AicException("aic: extensions[" + i + "] DelegationDepthControl: "
                        + ex.getMessage());
            }
            if (ddc.chainDepth() < 0 || ddc.chainDepth() > 255
                    || ddc.maxDepth() < 0 || ddc.maxDepth() > 255) {
                throw new AicException("aic: extensions[" + i
                        + "] DelegationDepthControl chainDepth/maxDepth out of range");
            }
            if (ddc.chainDepth() != 0) {
                throw new AicException("aic: DelegationDepthControl chainDepth " + ddc.chainDepth()
                        + " not supported: this revision defines single-level delegation only");
            }
            if (ddc.chainDepth() > ddc.maxDepth()) {
                throw new AicException("aic: DelegationDepthControl chainDepth " + ddc.chainDepth()
                        + " exceeds maxDepth " + ddc.maxDepth());
            }
        }
    }

    /** True for pure ML-DSA and Composite ML-DSA signature OIDs. */
    public static boolean isPQCSignatureOID(ASN1ObjectIdentifier oid) {
        return SigAlgorithms.isPQC(oid);
    }

    /** True when the public key carries a pure or Composite ML-DSA SPKI. */
    public static boolean isPQCPublicKey(PublicKey pub) {
        if (pub == null) {
            return false;
        }
        try {
            SubjectPublicKeyInfo spki = SubjectPublicKeyInfo.getInstance(pub.getEncoded());
            return isPQCSignatureOID(spki.getAlgorithm().getAlgorithm());
        } catch (Exception ex) {
            return false;
        }
    }

    /** Apply the delegation-authorization signature part of the policy. */
    public static void validateAICPolicy(Aic aic, AlgorithmPolicy policy) {
        if (aic == null) {
            throw new AicException("aic: nil");
        }
        if (policy == null) {
            policy = AlgorithmPolicy.none();
        }
        if (policy.requirePQC()
                && (aic.delegationAuthorization() == null
                || aic.delegationAuthorization().signatureAlgorithm() == null
                || !isPQCSignatureOID(aic.delegationAuthorization().signatureAlgorithm().oid))) {
            String got = aic.delegationAuthorization() == null
                    || aic.delegationAuthorization().signatureAlgorithm() == null
                    ? "missing" : aic.delegationAuthorization().signatureAlgorithm().oid.getId();
            throw new AicException("aic: deployment policy requires ML-DSA or Composite ML-DSA; "
                    + "delegationAuthorization uses " + got);
        }
    }

    /** Check a certificate's outer signature and subject key against the policy. */
    public static void validateCertificatePolicy(X509Certificate cert, AlgorithmPolicy policy) {
        if (cert == null) {
            throw new AicException("certificate: nil");
        }
        if (policy == null || !policy.requirePQC()) {
            return;
        }
        ASN1ObjectIdentifier sigAlg;
        try {
            sigAlg = new ASN1ObjectIdentifier(cert.getSigAlgOID());
        } catch (Exception ex) {
            throw new AicException("certificate policy: outer signature: " + ex.getMessage());
        }
        if (!isPQCSignatureOID(sigAlg)) {
            throw new AicException("certificate policy: outer signature " + sigAlg
                    + " is not ML-DSA or Composite ML-DSA");
        }
        if (!isPQCPublicKey(cert.getPublicKey())) {
            throw new AicException("certificate policy: subject public key is not ML-DSA or Composite ML-DSA");
        }
    }

    /** Holder overload for BC-parsed certificates. */
    public static void validateCertificatePolicy(X509CertificateHolder cert, AlgorithmPolicy policy) {
        if (cert == null) {
            throw new AicException("certificate: nil");
        }
        if (policy == null || !policy.requirePQC()) {
            return;
        }
        ASN1ObjectIdentifier sigAlg = cert.getSignatureAlgorithm().getAlgorithm();
        if (!isPQCSignatureOID(sigAlg)) {
            throw new AicException("certificate policy: outer signature " + sigAlg
                    + " is not ML-DSA or Composite ML-DSA");
        }
        ASN1ObjectIdentifier keyAlg = cert.getSubjectPublicKeyInfo().getAlgorithm().getAlgorithm();
        if (!isPQCSignatureOID(keyAlg)) {
            throw new AicException("certificate policy: subject public key is not ML-DSA or Composite ML-DSA");
        }
    }

    /** Enforce the policy over the AIC and every supplied path certificate. */
    public static void validateAICPolicyWithCertificates(Aic aic, List<X509Certificate> certs,
                                                         AlgorithmPolicy policy) {
        validateAICPolicy(aic, policy);
        if (certs != null) {
            for (int i = 0; i < certs.size(); i++) {
                try {
                    validateCertificatePolicy(certs.get(i), policy);
                } catch (AicException ex) {
                    throw new AicException("certificate[" + i + "]: " + ex.getMessage());
                }
            }
        }
    }

    private static void validateConstraints(String prefix, List<Capability> constraints) {
        if (constraints.size() > Limits.MAX_AUTHORIZATION_CONSTRAINTS) {
            throw new AicException(prefix + ": authorizationConstraints count " + constraints.size()
                    + " exceeds max " + Limits.MAX_AUTHORIZATION_CONSTRAINTS);
        }
        for (int i = 0; i < constraints.size(); i++) {
            Capability c = constraints.get(i);
            if (!CONSTRAINT_SCHEMES.contains(c.schemeId())) {
                throw new AicException(prefix + ": authorizationConstraints[" + i + "].schemeId \"" + c.schemeId()
                        + "\": must be \"constraint\", \"constraint-v1\", or \"varwof/constraint-v1\"");
            }
            if (c.capabilityId().isEmpty()) {
                throw new AicException(prefix + ": authorizationConstraints[" + i + "].capabilityId: must not be empty");
            }
            if (c.hasParameters() && c.parameters().length > Limits.MAX_CONSTRAINT_PARAMS) {
                throw new AicException(prefix + ": authorizationConstraints[" + i + "].parameters length "
                        + c.parameters().length + ": must be 0-" + Limits.MAX_CONSTRAINT_PARAMS);
            }
            if (c.hasParameters() && !JsonUtil.isJsonContainer(c.parameters())) {
                throw new AicException(prefix + ": authorizationConstraints[" + i
                        + "].parameters: must be a JSON object or array");
            }
            if ("max-concurrent".equals(c.capabilityId()) && c.hasParameters()) {
                try {
                    validateMaxConcurrentParam(c.parameters());
                } catch (AicException ex) {
                    throw new AicException(prefix + ": authorizationConstraints[" + i + "]: " + ex.getMessage());
                }
            }
        }
    }

    /** keyHash length must equal the declared hashAlgo output length (default SHA-256 = 32). */
    public static void validatePrincipalUidKeyHash(PrincipalUid pu) {
        if (pu == null || pu.keyHash.length == 0) {
            throw new AicException("aic: principalUid.keyHash: required");
        }
        ASN1ObjectIdentifier algo = pu.hashAlgoOid();
        String name = HashAlgorithms.nameForOid(algo);
        if (name.isEmpty()) {
            throw new AicException("aic: principalUid.hashAlgo " + algo.getId() + ": unsupported keyHash algorithm");
        }
        Integer want = HashAlgorithms.outputLength(algo);
        if (want == null) {
            throw new AicException("aic: principalUid.hashAlgo " + algo.getId() + ": no output length mapping (requires external dependency)");
        }
        if (pu.keyHash.length != want) {
            throw new AicException("aic: principalUid.keyHash length " + pu.keyHash.length
                    + ": must be " + want + " (" + name + ")");
        }
    }

    /** {"max": N} with N in 1..1024; empty input is "not configured" (valid). */
    public static void validateMaxConcurrentParam(byte[] raw) {
        int start = 0;
        int end = raw.length;
        while (start < end && isSpace(raw[start])) {
            start++;
        }
        while (end > start && isSpace(raw[end - 1])) {
            end--;
        }
        if (end - start == 0) {
            return;
        }
        try {
            com.fasterxml.jackson.databind.JsonNode node = JsonUtil.MAPPER.reader().readTree(raw, start, end - start);
            if (!node.isObject() || node.size() != 1 || node.get("max") == null || !node.get("max").canConvertToInt()) {
                throw new AicException("max-concurrent: must be JSON object {\"max\": N}");
            }
            int max = node.get("max").asInt();
            if (max < 1 || max > 1024) {
                throw new AicException("max-concurrent: max " + max + ": must be 1-1024");
            }
        } catch (AicException ex) {
            throw ex;
        } catch (Exception ex) {
            throw new AicException("max-concurrent: invalid JSON: " + ex.getMessage());
        }
    }

    private static boolean isSpace(byte b) {
        return b == ' ' || b == '\t' || b == '\n' || b == '\r';
    }

    private static void checkLen(String what, String s, int min, int max) {
        if (s == null || s.length() < min || s.length() > max) {
            throw new AicException(what + " length " + (s == null ? 0 : s.length()) + ": must be " + min + "-" + max);
        }
    }
}