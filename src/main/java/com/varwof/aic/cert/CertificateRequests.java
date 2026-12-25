package com.varwof.aic.cert;

import com.varwof.aic.AicException;
import com.varwof.aic.SigAlgorithms;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x509.AlgorithmIdentifier;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.operator.ContentSigner;
import org.bouncycastle.operator.ContentVerifierProvider;
import org.bouncycastle.operator.jcajce.JcaContentVerifierProviderBuilder;
import org.bouncycastle.pkcs.PKCS10CertificationRequest;
import org.bouncycastle.pkcs.jcajce.JcaPKCS10CertificationRequestBuilder;
import org.bouncycastle.util.io.pem.PemObject;
import org.bouncycastle.util.io.pem.PemReader;
import org.bouncycastle.util.io.pem.PemWriter;

import java.io.StringReader;
import java.io.StringWriter;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.Security;

/**
 * PQC-aware PKCS#10 certificate request helpers. Classical, pure ML-DSA and
 * Composite ML-DSA signing keys are supported; parsing and signature checks
 * match Go {@code types/cert_request.go}.
 */
public final class CertificateRequests {
    static {
        if (Security.getProvider("BC") == null) {
            Security.addProvider(new BouncyCastleProvider());
        }
    }

    private CertificateRequests() {
    }

    /** Build a PKCS#10 request for the given key pair and subject. */
    public static PKCS10CertificationRequest build(PrivateKey privateKey, PublicKey publicKey,
                                                    X500Name subject) {
        if (privateKey == null || publicKey == null) {
            throw new AicException("certificate request: nil key");
        }
        if (subject == null) {
            throw new AicException("certificate request: nil subject");
        }
        try {
            ContentSigner signer = AicCertificateBuilder.contentSignerFor(privateKey);
            JcaPKCS10CertificationRequestBuilder builder =
                    new JcaPKCS10CertificationRequestBuilder(subject, publicKey);
            return builder.build(signer);
        } catch (AicException ex) {
            throw ex;
        } catch (Exception ex) {
            throw new AicException("certificate request: build failed: " + ex.getMessage(), ex);
        }
    }

    public static byte[] buildDer(PrivateKey privateKey, PublicKey publicKey, X500Name subject) {
        try {
            return build(privateKey, publicKey, subject).getEncoded();
        } catch (AicException ex) {
            throw ex;
        } catch (Exception ex) {
            throw new AicException("certificate request: encode failed: " + ex.getMessage(), ex);
        }
    }

    public static String buildPem(PrivateKey privateKey, PublicKey publicKey, X500Name subject) {
        try {
            byte[] der = buildDer(privateKey, publicKey, subject);
            StringWriter sw = new StringWriter();
            try (PemWriter pw = new PemWriter(sw)) {
                pw.writeObject(new PemObject("CERTIFICATE REQUEST", der));
            }
            return sw.toString();
        } catch (AicException ex) {
            throw ex;
        } catch (Exception ex) {
            throw new AicException("certificate request: PEM encode failed: " + ex.getMessage(), ex);
        }
    }

    /** Parse a DER PKCS#10 request (ML-DSA and Composite ML-DSA included). */
    public static PKCS10CertificationRequest parse(byte[] der) {
        if (der == null || der.length == 0) {
            throw new AicException("certificate request: nil DER");
        }
        try {
            return new PKCS10CertificationRequest(der);
        } catch (Exception ex) {
            throw new AicException("certificate request: parse failed: " + ex.getMessage(), ex);
        }
    }

    /** Parse a PEM PKCS#10 request. */
    public static PKCS10CertificationRequest parsePem(String pem) {
        if (pem == null || pem.isEmpty()) {
            throw new AicException("certificate request: nil PEM");
        }
        try (PemReader reader = new PemReader(new StringReader(pem))) {
            PemObject obj = reader.readPemObject();
            if (obj == null) {
                throw new AicException("certificate request: no PEM block found");
            }
            return parse(obj.getContent());
        } catch (AicException ex) {
            throw ex;
        } catch (Exception ex) {
            throw new AicException("certificate request: PEM parse failed: " + ex.getMessage(), ex);
        }
    }

    /**
     * Verify the request's self-signature, rejecting PQC signature algorithms
     * that carry forbidden AlgorithmIdentifier parameters.
     */
    public static void checkSignature(PKCS10CertificationRequest csr) {
        if (csr == null) {
            throw new AicException("certificate request: nil");
        }
        AlgorithmIdentifier ai = csr.getSignatureAlgorithm();
        if (SigAlgorithms.requiresAbsentParameters(ai.getAlgorithm())
                && ai.getParameters() != null) {
            throw new AicException("certificate request: " + ai.getAlgorithm().getId()
                    + " AlgorithmIdentifier parameters must be absent");
        }
        try {
            ContentVerifierProvider verifier = new JcaContentVerifierProviderBuilder()
                    .setProvider("BC").build(csr.getSubjectPublicKeyInfo());
            if (!csr.isSignatureValid(verifier)) {
                throw new AicException("certificate request: signature verification failed");
            }
        } catch (AicException ex) {
            throw ex;
        } catch (Exception ex) {
            throw new AicException("certificate request: signature verification: "
                    + ex.getMessage(), ex);
        }
    }

    /** Parse and verify a DER PKCS#10 request. */
    public static PKCS10CertificationRequest parseAndVerify(byte[] der) {
        PKCS10CertificationRequest csr = parse(der);
        checkSignature(csr);
        return csr;
    }
}
