package com.varwof.aic;

import static org.junit.jupiter.api.Assertions.*;

import java.io.ByteArrayInputStream;
import java.security.MessageDigest;
import java.security.Security;
import java.security.Signature;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.util.Base64;
import java.util.Collection;

import org.bouncycastle.asn1.ASN1Encoding;
import org.bouncycastle.asn1.x509.CertificateList;
import org.bouncycastle.cert.X509CRLHolder;
import org.bouncycastle.cert.X509CertificateHolder;
import org.bouncycastle.cert.ocsp.BasicOCSPResp;
import org.bouncycastle.cert.ocsp.CertificateStatus;
import org.bouncycastle.cert.ocsp.OCSPResp;
import org.bouncycastle.cms.CMSSignedData;
import org.bouncycastle.cms.SignerInformation;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.junit.jupiter.api.Test;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;

/**
 * Cross-language PQC protocol interop: Go core generates ML-DSA-65 CRL, OCSP
 * BasicResponse and CMS SignedData; BouncyCastle parses and verifies them.
 */
class PqcProtocolInteropTest {
    private static final String MLDSA65_OID = "2.16.840.1.101.3.4.3.18";

    static {
        if (Security.getProvider("BC") == null) {
            Security.addProvider(new BouncyCastleProvider());
        }
    }

    private static X509Certificate parseCert(byte[] der) throws Exception {
        return (X509Certificate) CertificateFactory.getInstance("X.509", "BC")
                .generateCertificate(new ByteArrayInputStream(der));
    }

    private static boolean verifyMldsa(X509Certificate cert, byte[] msg, byte[] sig) throws Exception {
        Signature verifier = Signature.getInstance("ML-DSA-65", "BC");
        verifier.initVerify(cert.getPublicKey());
        verifier.update(msg);
        return verifier.verify(sig);
    }

    @Test
    void verifiesGoPqcCrlOcspCms() throws Exception {
        JsonNode doc;
        try (var in = getClass().getResourceAsStream("/cross-language/pqc/pqc-protocol-interop.json")) {
            assertNotNull(in, "missing PQC protocol interop fixture");
            doc = new ObjectMapper().readTree(in);
        }
        Base64.Decoder b64 = Base64.getDecoder();

        // CRL
        JsonNode crlNode = doc.get("crl");
        X509Certificate ca = parseCert(b64.decode(crlNode.get("ca_cert_b64").asText()));
        byte[] crlDer = b64.decode(crlNode.get("crl_der_b64").asText());
        X509CRLHolder crl = new X509CRLHolder(crlDer);
        CertificateList cl = crl.toASN1Structure();
        assertEquals(MLDSA65_OID, cl.getSignatureAlgorithm().getAlgorithm().getId());
        byte[] crlTbs = cl.getTBSCertList().getEncoded(ASN1Encoding.DER);
        byte[] crlSig = cl.getSignature().getOctets();
        assertTrue(verifyMldsa(ca, crlTbs, crlSig), "Go ML-DSA-65 CRL signature must verify under BouncyCastle");

        // OCSP
        JsonNode ocspNode = doc.get("ocsp");
        X509Certificate issuer = parseCert(b64.decode(ocspNode.get("issuer_cert_b64").asText()));
        X509Certificate responder = parseCert(b64.decode(ocspNode.get("responder_cert_b64").asText()));
        byte[] ocspDer = b64.decode(ocspNode.get("response_der_b64").asText());
        OCSPResp ocspResp = new OCSPResp(ocspDer);
        assertEquals(OCSPResp.SUCCESSFUL, ocspResp.getStatus());
        BasicOCSPResp basic = (BasicOCSPResp) ocspResp.getResponseObject();
        assertEquals(MLDSA65_OID, basic.getSignatureAlgOID().getId());
        assertTrue(verifyMldsa(responder, basic.getTBSResponseData(), basic.getSignature()),
                "Go ML-DSA-65 OCSP signature must verify under BouncyCastle");
        assertEquals(1, basic.getResponses().length);
        assertEquals(CertificateStatus.GOOD, basic.getResponses()[0].getCertStatus());
        assertNotNull(issuer);

        // CMS / PKCS#7 SignedData
        JsonNode cmsNode = doc.get("cms");
        X509Certificate signer = parseCert(b64.decode(cmsNode.get("cert_b64").asText()));
        byte[] content = b64.decode(cmsNode.get("content_b64").asText());
        byte[] sdDer = b64.decode(cmsNode.get("signed_data_b64").asText());
        CMSSignedData cms = new CMSSignedData(sdDer);
        Collection<?> signers = cms.getSignerInfos().getSigners();
        assertEquals(1, signers.size());
        SignerInformation si = (SignerInformation) signers.iterator().next();
        assertEquals(MLDSA65_OID, si.getEncryptionAlgOID());
        byte[] signedAttrs = si.getEncodedSignedAttributes();
        assertNotNull(signedAttrs);
        assertTrue(verifyMldsa(signer, signedAttrs, si.getSignature()),
                "Go ML-DSA-65 CMS signature must verify under BouncyCastle");

        @SuppressWarnings("unchecked")
        Collection<X509CertificateHolder> matched = cms.getCertificates().getMatches(si.getSID());
        assertEquals(1, matched.size());
        assertArrayEquals(signer.getEncoded(), matched.iterator().next().getEncoded());

        // messageDigest signed attribute binds the detached content.
        MessageDigest sha256 = MessageDigest.getInstance("SHA-256");
        byte[] md = org.bouncycastle.asn1.ASN1OctetString.getInstance(
                si.getSignedAttributes()
                        .get(org.bouncycastle.asn1.pkcs.PKCSObjectIdentifiers.pkcs_9_at_messageDigest)
                        .getAttrValues().getObjectAt(0))
                .getOctets();
        assertArrayEquals(sha256.digest(content), md);
    }
}
