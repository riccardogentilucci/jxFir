package org.jxfir;

import eu.europa.esig.dss.enumerations.DigestAlgorithm;
import eu.europa.esig.dss.enumerations.SignatureAlgorithm;
import eu.europa.esig.dss.model.DSSDocument;
import eu.europa.esig.dss.model.ToBeSigned;
import eu.europa.esig.dss.model.x509.CertificateToken;
import eu.europa.esig.dss.xades.XAdESSignatureParameters;
import eu.europa.esig.dss.xades.signature.XAdESService;

import java.util.Collections;
import java.util.Date;
import java.util.List;

/**
 * A pending signature on an {@link XFirContainer}, used for the two-step (external / remote) signing flow:
 * <ol>
 *     <li>{@link XFirContainer#prepareSignature} creates the request, fixing the signing certificate,
 *     the signing time and the signature coverage (all the data XML files currently in the xFIR);</li>
 *     <li>{@link #getDataToSign()} returns the bytes to be signed by the external signer (e.g. RENTRI remote
 *     signature, smart card, HSM) with {@link #getSignatureAlgorithm()};</li>
 *     <li>{@link XFirContainer#addSignature(XFirSignatureRequest, eu.europa.esig.dss.model.SignatureValue)}
 *     completes the XAdES signature and adds it to the container.</li>
 * </ol>
 */
public final class XFirSignatureRequest {

    private final XFirContainer container;
    private final String signatureFileName;
    private final List<DSSDocument> coveredDocuments;
    private final XAdESSignatureParameters parameters;
    private final XAdESService service;
    private ToBeSigned dataToSign;

    XFirSignatureRequest(XFirContainer container, String signatureFileName, List<DSSDocument> coveredDocuments,
                         XAdESSignatureParameters parameters, XAdESService service) {
        this.container = container;
        this.signatureFileName = signatureFileName;
        this.coveredDocuments = List.copyOf(coveredDocuments);
        this.parameters = parameters;
        this.service = service;
    }

    /** Signature file name (inside META-INF/). */
    public String getSignatureFileName() {
        return signatureFileName;
    }

    /** Names of the data files covered by this signature. */
    public List<String> getCoveredFileNames() {
        return coveredDocuments.stream().map(DSSDocument::getName).toList();
    }

    /** Bytes (canonicalized ds:SignedInfo) to be signed with {@link #getSignatureAlgorithm()}. */
    public synchronized ToBeSigned getDataToSign() {
        if (dataToSign == null) {
            parameters.setRootDocument(XFirContainer.newSignaturesRoot());
            dataToSign = service.getDataToSign(coveredDocuments, parameters);
        }
        return dataToSign;
    }

    /** The digest algorithm used for the signature value. */
    public DigestAlgorithm getDigestAlgorithm() {
        return parameters.getDigestAlgorithm();
    }

    /** The signature algorithm expected for the signature value. */
    public SignatureAlgorithm getSignatureAlgorithm() {
        return parameters.getSignatureAlgorithm();
    }

    /** The signing certificate. */
    public CertificateToken getSigningCertificate() {
        return parameters.getSigningCertificate();
    }

    /** The claimed signing time put in the XAdES SignedProperties. */
    public Date getSigningDate() {
        return parameters.bLevel().getSigningDate();
    }

    XFirContainer container() {
        return container;
    }

    List<DSSDocument> coveredDocuments() {
        return Collections.unmodifiableList(coveredDocuments);
    }

    XAdESSignatureParameters parameters() {
        return parameters;
    }

    XAdESService service() {
        return service;
    }
}
