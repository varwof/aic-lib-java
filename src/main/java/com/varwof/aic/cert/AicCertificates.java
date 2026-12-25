package com.varwof.aic.cert;

import com.varwof.aic.Aic;
import com.varwof.aic.KeyHashUtil;
import com.varwof.aic.Oids;
import com.varwof.aic.PrincipalAuthorization;
import com.varwof.aic.SigAlgorithms;
import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.x509.AlgorithmIdentifier;
import org.bouncycastle.asn1.x509.BasicConstraints;
import org.bouncycastle.asn1.x509.ExtendedKeyUsage;
import org.bouncycastle.asn1.x509.KeyPurposeId;
import org.bouncycastle.asn1.x509.KeyUsage;
import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo;
import org.bouncycastle.cert.X509CertificateHolder;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.operator.ContentVerifierProvider;
import org.bouncycastle.operator.jcajce.JcaContentVerifierProviderBuilder;

import java.io.IOException;
import java.security.PublicKey;
import java.security.Security;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Date;
import java.util.List;

/**
 * Extraction of the AIC and PrincipalAuthorization extensions from X.509
 * certificates. Port of Go {@code ParseAIC} / {@code ParseUserPermissionExtension}.
 */
public final class AicCertificates {
    static {
        if (Security.getProvider("BC") == null) {
            Security.addProvider(new BouncyCastleProvider());
        }
    }

    private AicCertificates() {
    }

    /** Convert a JCA certificate to the BouncyCastle holder used for PQC-aware checks. */
    public static X509CertificateHolder toHolder(java.security.cert.X509Certificate cert) {
        if (cert == null) {
            throw new com.varwof.aic.AicException("certificate: nil");
        }
        try {
            return new X509CertificateHolder(cert.getEncoded());
        } catch (Exception ex) {
            throw new com.varwof.aic.AicException("certificate: encode failed: " + ex.getMessage(), ex);
        }
    }

    /** Outer signature algorithm OID of a certificate (PQC OIDs included). */
    public static ASN1ObjectIdentifier certificateSignatureOid(X509CertificateHolder cert) {
        if (cert == null) {
            throw new com.varwof.aic.AicException("certificate: nil");
        }
        return cert.getSignatureAlgorithm().getAlgorithm();
    }

    public static ASN1ObjectIdentifier certificateSignatureOid(java.security.cert.X509Certificate cert) {
        return certificateSignatureOid(toHolder(cert));
    }

    /** True when a certificate's outer signature uses ML-DSA or Composite ML-DSA. */
    public static boolean isPqcCertificate(X509CertificateHolder cert) {
        return SigAlgorithms.isPQC(certificateSignatureOid(cert));
    }

    public static boolean isPqcCertificate(java.security.cert.X509Certificate cert) {
        return isPqcCertificate(toHolder(cert));
    }

    /** Subject public key as a JCA key (PQC keys included). */
    public static PublicKey certificatePublicKey(X509CertificateHolder cert) {
        if (cert == null) {
            throw new com.varwof.aic.AicException("certificate: nil");
        }
        return AicCertificateBuilder.toJca(cert).getPublicKey();
    }

    public static PublicKey certificatePublicKey(java.security.cert.X509Certificate cert) {
        if (cert == null) {
            throw new com.varwof.aic.AicException("certificate: nil");
        }
        return cert.getPublicKey();
    }

    /** DER SubjectPublicKeyInfo of a certificate. */
    public static byte[] spkiDer(X509CertificateHolder cert) {
        if (cert == null) {
            throw new com.varwof.aic.AicException("certificate: nil");
        }
        try {
            return cert.getSubjectPublicKeyInfo().getEncoded();
        } catch (Exception ex) {
            throw new com.varwof.aic.AicException("certificate: SPKI encode failed: " + ex.getMessage(), ex);
        }
    }

    public static byte[] spkiDer(java.security.cert.X509Certificate cert) {
        return KeyHashUtil.spkiDer(cert);
    }

    private static void checkSignatureAlgorithmParameters(X509CertificateHolder cert) {
        AlgorithmIdentifier ai = cert.getSignatureAlgorithm();
        ASN1ObjectIdentifier oid = ai.getAlgorithm();
        if (SigAlgorithms.requiresAbsentParameters(oid) && ai.getParameters() != null) {
            throw new com.varwof.aic.AicException("certificate: " + oid.getId()
                    + " AlgorithmIdentifier parameters must be absent");
        }
    }

    /** Verify a certificate signature against an explicit SPKI without parent-CA constraints. */
    public static void checkSignature(X509CertificateHolder cert, SubjectPublicKeyInfo publicKey) {
        if (cert == null || publicKey == null) {
            throw new com.varwof.aic.AicException("certificate: nil certificate or public key");
        }
        checkSignatureAlgorithmParameters(cert);
        try {
            ContentVerifierProvider verifier = new JcaContentVerifierProviderBuilder()
                    .setProvider("BC").build(publicKey);
            if (!cert.isSignatureValid(verifier)) {
                throw new com.varwof.aic.AicException("certificate: signature verification failed");
            }
        } catch (com.varwof.aic.AicException ex) {
            throw ex;
        } catch (Exception ex) {
            throw new com.varwof.aic.AicException("certificate: signature verification: "
                    + ex.getMessage(), ex);
        }
    }

    private static boolean isIssuerCa(X509CertificateHolder issuer) {
        BasicConstraints bc = BasicConstraints.fromExtensions(issuer.getExtensions());
        if (bc == null) {
            return issuer.getVersionNumber() < 3;
        }
        if (!bc.isCA()) {
            return false;
        }
        KeyUsage ku = KeyUsage.fromExtensions(issuer.getExtensions());
        return ku == null || ku.hasUsages(KeyUsage.keyCertSign);
    }

    /**
     * Verify cert's signature with issuer, enforcing the parent CA constraints
     * (basicConstraints CA + keyUsage keyCertSign when keyUsage is present),
     * matching Go {@code CheckSignatureFrom}.
     */
    public static void checkSignatureFrom(X509CertificateHolder cert, X509CertificateHolder issuer) {
        if (cert == null || issuer == null) {
            throw new com.varwof.aic.AicException("certificate: nil certificate in checkSignatureFrom");
        }
        if (!isIssuerCa(issuer)) {
            throw new com.varwof.aic.AicException("certificate: issuer is not a CA");
        }
        checkSignature(cert, issuer.getSubjectPublicKeyInfo());
    }

    public static void checkSignatureFrom(java.security.cert.X509Certificate cert,
            java.security.cert.X509Certificate issuer) {
        checkSignatureFrom(toHolder(cert), toHolder(issuer));
    }

    private static boolean validAt(X509CertificateHolder cert, Instant now) {
        Date nb = cert.getNotBefore();
        Date na = cert.getNotAfter();
        Instant n = now != null ? now : Instant.now();
        return !n.isBefore(nb.toInstant()) && !n.isAfter(na.toInstant());
    }

    private static boolean sameCert(X509CertificateHolder a, X509CertificateHolder b) {
        try {
            return Arrays.equals(a.getEncoded(), b.getEncoded());
        } catch (Exception ex) {
            return false;
        }
    }

    private static boolean checkEkus(X509CertificateHolder cert, List<KeyPurposeId> requiredEkus) {
        if (requiredEkus == null || requiredEkus.isEmpty()) {
            return true;
        }
        ExtendedKeyUsage eku = ExtendedKeyUsage.fromExtensions(cert.getExtensions());
        if (eku == null) {
            return true;
        }
        for (KeyPurposeId required : requiredEkus) {
            if (eku.hasKeyPurposeId(required)) {
                return true;
            }
        }
        return false;
    }

    /**
     * Verify leaf against explicit roots and optional intermediates, supporting
     * ML-DSA and Composite ML-DSA certificate signatures. Returns leaf-first
     * chains (leaf -> ... -> root), matching Go {@code VerifyCertificateChain}.
     */
    public static List<List<X509CertificateHolder>> verifyCertificateChain(
            X509CertificateHolder leaf, List<X509CertificateHolder> intermediates,
            List<X509CertificateHolder> roots, Instant now, List<KeyPurposeId> requiredEkus) {
        if (leaf == null) {
            throw new com.varwof.aic.AicException("certificate: nil leaf");
        }
        if (roots == null || roots.isEmpty()) {
            throw new com.varwof.aic.AicException("certificate: no trust roots");
        }
        Instant at = now != null ? now : Instant.now();
        List<X509CertificateHolder> inter = intermediates != null ? intermediates : List.of();
        if (!validAt(leaf, at)) {
            throw new com.varwof.aic.AicException("certificate: leaf not valid at " + at);
        }
        if (!checkEkus(leaf, requiredEkus)) {
            throw new com.varwof.aic.AicException("certificate: leaf key usage does not permit requested usage");
        }
        for (X509CertificateHolder root : roots) {
            if (root != null && sameCert(leaf, root)) {
                List<List<X509CertificateHolder>> self = new ArrayList<>();
                self.add(List.of(leaf));
                return self;
            }
        }
        List<List<X509CertificateHolder>> paths = new ArrayList<>();
        walkChain(new ArrayList<>(List.of(leaf)), inter, roots, at, requiredEkus, paths);
        if (paths.isEmpty()) {
            throw new com.varwof.aic.AicException(
                    "certificate: no valid chain from leaf to the trust roots");
        }
        return paths;
    }

    public static List<List<X509CertificateHolder>> verifyCertificateChain(
            X509CertificateHolder leaf, List<X509CertificateHolder> intermediates,
            List<X509CertificateHolder> roots, Instant now) {
        return verifyCertificateChain(leaf, intermediates, roots, now, null);
    }

    private static void walkChain(List<X509CertificateHolder> chain,
            List<X509CertificateHolder> intermediates, List<X509CertificateHolder> roots,
            Instant now, List<KeyPurposeId> requiredEkus,
            List<List<X509CertificateHolder>> out) {
        if (chain.size() > 16) {
            return;
        }
        X509CertificateHolder cur = chain.get(chain.size() - 1);
        List<X509CertificateHolder> candidates = new ArrayList<>();
        candidates.addAll(intermediates);
        candidates.addAll(roots);
        for (X509CertificateHolder cand : candidates) {
            if (cand == null || !cur.getIssuer().equals(cand.getSubject())) {
                continue;
            }
            boolean seen = false;
            for (X509CertificateHolder existing : chain) {
                if (sameCert(existing, cand)) {
                    seen = true;
                    break;
                }
            }
            if (seen || !validAt(cand, now)) {
                continue;
            }
            if (!isIssuerCa(cand) || !checkEkus(cand, requiredEkus)) {
                continue;
            }
            try {
                checkSignature(cur, cand.getSubjectPublicKeyInfo());
            } catch (com.varwof.aic.AicException ex) {
                continue;
            }
            List<X509CertificateHolder> next = new ArrayList<>(chain);
            next.add(cand);
            boolean isRoot = false;
            for (X509CertificateHolder root : roots) {
                if (root != null && sameCert(root, cand)) {
                    isRoot = true;
                    break;
                }
            }
            if (isRoot) {
                out.add(next);
            } else {
                walkChain(next, intermediates, roots, now, requiredEkus, out);
            }
        }
    }

    public static boolean hasAicExtension(org.bouncycastle.asn1.x509.Extensions exts) {
        return exts != null && exts.getExtension(Oids.AIC) != null;
    }

    public static boolean hasAicExtension(X509CertificateHolder holder) {
        return holder != null && holder.getExtension(Oids.AIC) != null;
    }

    /** Parse the AIC extension and validate its content (combines parseAic + AicValidator.validate). */
    public static Aic parseAndValidateAic(X509CertificateHolder holder) {
        Aic aic = parseAic(holder);
        com.varwof.aic.AicValidator.validate(aic);
        return aic;
    }

    public static Aic parseAndValidateAic(java.security.cert.X509Certificate cert) {
        Aic aic = parseAic(cert);
        com.varwof.aic.AicValidator.validate(aic);
        return aic;
    }

    /** Parse and validate the PrincipalAuthorization extension; returns null when absent. */
    public static PrincipalAuthorization parseAndValidatePrincipalAuthorization(X509CertificateHolder holder) {
        PrincipalAuthorization pa = parsePrincipalAuthorization(holder);
        if (pa != null) {
            com.varwof.aic.PrincipalAuthorizationValidator.validate(pa);
        }
        return pa;
    }

    public static PrincipalAuthorization parseAndValidatePrincipalAuthorization(java.security.cert.X509Certificate cert)
            throws IOException {
        PrincipalAuthorization pa = parsePrincipalAuthorization(cert);
        if (pa != null) {
            com.varwof.aic.PrincipalAuthorizationValidator.validate(pa);
        }
        return pa;
    }

    /** Parse the AIC extension value; throws when absent or malformed. */
    public static Aic parseAic(X509CertificateHolder holder) {
        if (holder == null) {
            throw new com.varwof.aic.AicException("aic: nil certificate");
        }
        org.bouncycastle.asn1.x509.Extension ext = holder.getExtension(Oids.AIC);
        if (ext == null) {
            throw new com.varwof.aic.AicException("aic: AIC extension not present");
        }
        return Aic.parse(ext.getExtnValue().getOctets());
    }

    public static Aic parseAic(java.security.cert.X509Certificate cert) {
        byte[] value = extensionValue(cert, Oids.AIC);
        if (value == null) {
            throw new com.varwof.aic.AicException("aic: AIC extension not present");
        }
        return Aic.parse(value);
    }

    /** Parse the PrincipalAuthorization extension; returns null when absent. */
    public static PrincipalAuthorization parsePrincipalAuthorization(X509CertificateHolder holder) {
        if (holder == null) {
            return null;
        }
        org.bouncycastle.asn1.x509.Extension ext = holder.getExtension(Oids.PRINCIPAL_AUTHORIZATION);
        if (ext == null) {
            return null;
        }
        return PrincipalAuthorization.parse(ext.getExtnValue().getOctets());
    }

    public static PrincipalAuthorization parsePrincipalAuthorization(java.security.cert.X509Certificate cert)
            throws IOException {
        byte[] value = extensionValue(cert, Oids.PRINCIPAL_AUTHORIZATION);
        if (value == null) {
            return null;
        }
        return PrincipalAuthorization.parse(value);
    }

    private static byte[] extensionValue(java.security.cert.X509Certificate cert, org.bouncycastle.asn1.ASN1ObjectIdentifier oid) {
        if (cert == null) {
            return null;
        }
        try {
            X509CertificateHolder holder = new X509CertificateHolder(cert.getEncoded());
            org.bouncycastle.asn1.x509.Extension ext = holder.getExtension(oid);
            return ext == null ? null : ext.getExtnValue().getOctets();
        } catch (Exception ex) {
            throw new com.varwof.aic.AicException("cert: could not read extension " + oid, ex);
        }
    }
}