package org.jxfir;

import eu.europa.esig.dss.diagnostic.CertificateWrapper;
import eu.europa.esig.dss.diagnostic.DiagnosticData;
import eu.europa.esig.dss.diagnostic.SignatureWrapper;
import eu.europa.esig.dss.enumerations.ASiCContainerType;
import eu.europa.esig.dss.enumerations.Indication;
import eu.europa.esig.dss.enumerations.SignatureLevel;
import eu.europa.esig.dss.enumerations.SubIndication;
import eu.europa.esig.dss.model.InMemoryDocument;
import eu.europa.esig.dss.model.x509.CertificateToken;
import eu.europa.esig.dss.simplereport.SimpleReport;
import eu.europa.esig.dss.spi.validation.CertificateVerifier;
import eu.europa.esig.dss.spi.validation.CommonCertificateVerifier;
import eu.europa.esig.dss.spi.x509.CommonTrustedCertificateSource;
import eu.europa.esig.dss.validation.SignedDocumentValidator;
import eu.europa.esig.dss.validation.reports.Reports;
import org.w3c.dom.Document;
import org.w3c.dom.Element;
import org.w3c.dom.NodeList;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Collection;
import java.util.Comparator;
import java.util.Date;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.zip.ZipEntry;

/**
 * Verifies an xFIR: ASiC-E structure, RENTRI specific rules (file names, manifest, XSD validity of the data files,
 * signature coverage) and the XAdES signatures (via EU DSS).
 *
 * <p>By default the validation is offline and no certificate is trusted: signatures are verified for integrity and
 * cryptographic validity, the certificate chain trust is reported in {@link XFirSignatureInfo#trustedChain()}.
 * Use {@link #withTrustedCertificates(Collection)} or {@link #withCertificateVerifier(CertificateVerifier)}
 * (e.g. configured with EU trusted lists, OCSP/CRL sources) for a full validation.</p>
 */
public final class XFirValidator {

    private static final String MANIFEST_NS = "urn:oasis:names:tc:opendocument:xmlns:manifest:1.0";

    private final List<CertificateToken> trusted = new ArrayList<>();
    private CertificateVerifier certificateVerifier;

    /** Creates an offline validator with no trusted certificates. */
    public XFirValidator() {
    }

    /** Adds trust anchors (e.g. the CA certificates of the signers). Ignored if a custom verifier is set. */
    public XFirValidator withTrustedCertificates(Collection<CertificateToken> certificates) {
        trusted.addAll(certificates);
        return this;
    }

    /** Uses a fully configured DSS certificate verifier (trusted lists, revocation sources, AIA...). */
    public XFirValidator withCertificateVerifier(CertificateVerifier verifier) {
        this.certificateVerifier = verifier;
        return this;
    }

    /** Validates an xFIR file. */
    public XFirValidationReport validate(Path xfir) throws IOException {
        return validate(Files.readAllBytes(xfir));
    }

    /** Validates an in-memory container. */
    public XFirValidationReport validate(XFirContainer container) {
        return validate(container.toByteArray());
    }

    /** Validates an xFIR. */
    public XFirValidationReport validate(byte[] xfir) {
        Objects.requireNonNull(xfir, "xfir");
        List<String> errors = new ArrayList<>();
        List<String> warnings = new ArrayList<>();

        if (xfir.length > XFirNames.MAX_XFIR_SIZE) {
            errors.add("The xFIR exceeds the maximum size of 3 MB (" + xfir.length + " bytes)");
        }
        XFirZip.FirstEntryInfo first = XFirZip.firstEntry(xfir);
        if (!first.startsWithPk34()) {
            errors.add("The file does not start with the ZIP local file header signature (PK\\3\\4)");
            return new XFirValidationReport(errors, warnings, List.of(), null);
        }
        if (!XFirNames.MIMETYPE_ENTRY.equals(first.name())) {
            errors.add("The first ZIP entry must be 'mimetype', found: " + first.name());
        } else {
            if (first.method() != ZipEntry.STORED) {
                errors.add("The 'mimetype' entry must be STORED (not compressed)");
            }
            if (first.extraLength() != 0) {
                errors.add("The 'mimetype' entry must not have extra fields");
            }
        }

        Map<String, XFirZip.Entry> entries;
        try {
            entries = XFirZip.read(xfir);
        } catch (XFirException e) {
            errors.add(e.getMessage());
            return new XFirValidationReport(errors, warnings, List.of(), null);
        }

        XFirZip.Entry mimetype = entries.get(XFirNames.MIMETYPE_ENTRY);
        if (mimetype == null) {
            errors.add("Missing 'mimetype' entry");
        } else if (!XFirNames.MIMETYPE_ASIC_E.equals(new String(mimetype.data(), StandardCharsets.US_ASCII))) {
            errors.add("The 'mimetype' content must be " + XFirNames.MIMETYPE_ASIC_E);
        }

        // ---- root files
        List<String> rootFiles = entries.keySet().stream()
                .filter(n -> !n.contains("/") && !XFirNames.MIMETYPE_ENTRY.equals(n)).toList();
        String vidimazione = null;
        String numeroFir = null;
        List<String> dataFiles = new ArrayList<>();
        for (String n : rootFiles) {
            if (n.endsWith(".xml") && !XFirNames.METADATI.equals(n) && XFirFileType.fromFileName(n).isEmpty()) {
                try {
                    Optional<String> num = XFirContainer.readNumeroFir(entries.get(n).data());
                    if (num.isPresent()) {
                        if (vidimazione != null) {
                            errors.add("More than one vidimazione XML: " + vidimazione + ", " + n);
                        }
                        vidimazione = n;
                        numeroFir = num.get();
                    }
                } catch (XFirException e) {
                    errors.add(n + " is not well-formed XML: " + e.getMessage());
                }
            }
        }
        if (vidimazione == null) {
            errors.add("Missing the vidimazione XML ({NumeroFIR}.xml with root fd:eFIR)");
        } else if (!vidimazione.equals(numeroFir + ".xml")) {
            errors.add("The vidimazione file must be named " + numeroFir + ".xml, found " + vidimazione);
        }
        String cbor = numeroFir == null ? null : numeroFir + ".cbor";
        if (cbor != null && !entries.containsKey(cbor)) {
            errors.add("Missing the QR code file " + cbor);
        }
        if (!entries.containsKey(XFirNames.METADATI)) {
            errors.add("Missing " + XFirNames.METADATI);
        } else {
            XFirXml.validate(entries.get(XFirNames.METADATI).data())
                    .forEach(e -> errors.add(XFirNames.METADATI + ": " + e));
        }

        long attachmentsSize = 0;
        for (String n : rootFiles) {
            Optional<XFirFileType> type = XFirFileType.fromFileName(n);
            if (type.isPresent()) {
                dataFiles.add(n);
                XFirXml.validate(type.get(), entries.get(n).data()).forEach(e -> errors.add(n + ": " + e));
            } else if (n.toLowerCase().endsWith(".pdf")) {
                byte[] d = entries.get(n).data();
                attachmentsSize += d.length;
                if (d.length > XFirNames.MAX_ATTACHMENT_SIZE) {
                    errors.add("Attachment " + n + " exceeds 1 MB");
                }
                if (d.length < 5 || !new String(d, 0, 5, StandardCharsets.US_ASCII).equals("%PDF-")) {
                    warnings.add("Attachment " + n + " does not look like a PDF file");
                }
            } else if (!n.equals(vidimazione) && !n.equals(cbor) && !n.equals(XFirNames.METADATI)) {
                errors.add("Unexpected file in the xFIR root: " + n);
            }
        }
        if (!dataFiles.isEmpty() && !dataFiles.contains(XFirFileType.PARTENZA.fileName())
                && !dataFiles.contains(XFirFileType.ANNULLAMENTO.fileName())) {
            warnings.add("Data files present without partenza.xml");
        }

        // ---- META-INF
        checkManifest(entries, rootFiles, errors, warnings);
        Map<String, List<String>> coverage = new LinkedHashMap<>();
        Map<String, String> signatureIds = new HashMap<>();
        for (String n : entries.keySet()) {
            if (!n.startsWith(XFirNames.META_INF) || n.equals(XFirNames.MANIFEST)) {
                continue;
            }
            if (!XFirNames.isSignatureEntry(n)) {
                warnings.add("Unexpected META-INF entry: " + n);
                continue;
            }
            String sigName = n.substring(XFirNames.META_INF.length());
            if (!sigName.startsWith(XFirNames.SIGNATURE_PREFIX)) {
                warnings.add("Signature file name not compliant with the xFIR naming (signatures-*.xml): " + sigName);
            }
            checkSignatureFile(sigName, entries.get(n).data(), dataFiles, entries, coverage, signatureIds, errors);
        }
        Set<String> covered = new HashSet<>();
        coverage.values().forEach(covered::addAll);
        for (String d : dataFiles) {
            if (!covered.contains(d)) {
                warnings.add("Data file not covered by any signature: " + d);
            }
        }

        // ---- DSS validation
        Reports reports = null;
        List<XFirSignatureInfo> infos = new ArrayList<>();
        if (!coverage.isEmpty()) {
            try {
                reports = dssValidate(xfir);
                infos = signatureInfos(reports, coverage, signatureIds, errors);
            } catch (RuntimeException e) {
                errors.add("Signature validation failed: " + e.getMessage());
            }
        }
        checkMonotonicCoverage(infos, warnings);
        return new XFirValidationReport(errors, warnings, infos, reports);
    }

    private static void checkManifest(Map<String, XFirZip.Entry> entries, List<String> rootFiles,
                                      List<String> errors, List<String> warnings) {
        XFirZip.Entry manifest = entries.get(XFirNames.MANIFEST);
        if (manifest == null) {
            errors.add("Missing " + XFirNames.MANIFEST);
            return;
        }
        Document doc;
        try {
            doc = XFirXml.parse(manifest.data());
        } catch (XFirException e) {
            errors.add(XFirNames.MANIFEST + " is not well-formed XML");
            return;
        }
        Element root = doc.getDocumentElement();
        if (!MANIFEST_NS.equals(root.getNamespaceURI()) || !"manifest".equals(root.getLocalName())) {
            errors.add(XFirNames.MANIFEST + " root element must be manifest:manifest (ODF)");
            return;
        }
        Map<String, String> listed = new LinkedHashMap<>();
        NodeList nl = root.getElementsByTagNameNS(MANIFEST_NS, "file-entry");
        for (int i = 0; i < nl.getLength(); i++) {
            Element fe = (Element) nl.item(i);
            listed.put(fe.getAttributeNS(MANIFEST_NS, "full-path"), fe.getAttributeNS(MANIFEST_NS, "media-type"));
        }
        if (!XFirNames.MIMETYPE_ASIC_E.equals(listed.get("/"))) {
            errors.add(XFirNames.MANIFEST + ": missing file-entry '/' with media type " + XFirNames.MIMETYPE_ASIC_E);
        }
        for (String n : rootFiles) {
            String mt = listed.get(n);
            if (mt == null) {
                errors.add(XFirNames.MANIFEST + ": file not listed: " + n);
            } else if (!mt.equals(XFirContainer.mediaType(n))) {
                warnings.add(XFirNames.MANIFEST + ": unexpected media type for " + n + ": " + mt);
            }
        }
        for (String n : listed.keySet()) {
            if (!n.equals("/") && !entries.containsKey(n)) {
                errors.add(XFirNames.MANIFEST + ": listed file not present: " + n);
            } else if (XFirNames.isSignatureEntry(n)) {
                warnings.add(XFirNames.MANIFEST + ": signature files should not be listed: " + n);
            }
        }
    }

    private static void checkSignatureFile(String sigName, byte[] xml, List<String> dataFiles,
                                           Map<String, XFirZip.Entry> entries, Map<String, List<String>> coverage,
                                           Map<String, String> signatureIds, List<String> errors) {
        Document doc;
        try {
            doc = XFirXml.parse(xml);
        } catch (XFirException e) {
            errors.add(sigName + " is not well-formed XML");
            return;
        }
        Element root = doc.getDocumentElement();
        if (!"XAdESSignatures".equals(root.getLocalName())) {
            errors.add(sigName + ": root element must be asic:XAdESSignatures");
        }
        NodeList sigs = doc.getElementsByTagNameNS(XFirContainer.DS_NAMESPACE, "Signature");
        if (sigs.getLength() != 1) {
            errors.add(sigName + ": must contain exactly one ds:Signature, found " + sigs.getLength());
        }
        if (sigs.getLength() > 0) {
            signatureIds.put(((Element) sigs.item(0)).getAttribute("Id"), sigName);
        }
        List<String> refs = XFirContainer.signatureReferences(xml);
        coverage.put(sigName, refs);
        if (refs.isEmpty()) {
            errors.add(sigName + ": the signature does not reference any file");
        }
        for (String r : refs) {
            if (!entries.containsKey(r)) {
                errors.add(sigName + ": referenced file not found: " + r);
            } else if (!dataFiles.contains(r)) {
                errors.add(sigName + ": only data XML files may be signed, found reference to " + r);
            }
        }
    }

    private Reports dssValidate(byte[] xfir) {
        SignedDocumentValidator v = SignedDocumentValidator.fromDocument(new InMemoryDocument(xfir, "fir.xfir"));
        v.setCertificateVerifier(certificateVerifier != null ? certificateVerifier : offlineVerifier());
        return v.validateDocument();
    }

    private CertificateVerifier offlineVerifier() {
        CommonCertificateVerifier cv = new CommonCertificateVerifier();
        cv.setAIASource(null);
        cv.setOcspSource(null);
        cv.setCrlSource(null);
        if (!trusted.isEmpty()) {
            CommonTrustedCertificateSource ts = new CommonTrustedCertificateSource();
            trusted.forEach(ts::addCertificate);
            cv.setTrustedCertSources(ts);
        }
        return cv;
    }

    private static List<XFirSignatureInfo> signatureInfos(Reports reports, Map<String, List<String>> coverage,
                                                          Map<String, String> signatureIds, List<String> errors) {
        DiagnosticData dd = reports.getDiagnosticData();
        SimpleReport sr = reports.getSimpleReport();
        if (dd.getContainerType() != ASiCContainerType.ASiC_E) {
            errors.add("DSS did not recognize the file as an ASiC-E container (detected: " + dd.getContainerType() + ")");
        }
        List<SignatureWrapper> sigs = dd.getSignatures();
        if (sigs.size() != coverage.size()) {
            errors.add("DSS found " + sigs.size() + " signatures, expected " + coverage.size());
        }
        List<XFirSignatureInfo> infos = new ArrayList<>();
        for (SignatureWrapper s : sigs) {
            String file = signatureIds.get(s.getDAIdentifier() != null ? s.getDAIdentifier() : "");
            if (file == null) {
                file = Optional.ofNullable(s.getFilename()).map(f -> f.startsWith(XFirNames.META_INF)
                        ? f.substring(XFirNames.META_INF.length()) : f).orElse(s.getId());
            }
            CertificateWrapper cert = s.getSigningCertificate();
            Indication ind = sr.getIndication(s.getId());
            SubIndication sub = sr.getSubIndication(s.getId());
            XFirSignatureInfo info = new XFirSignatureInfo(file, s.getDAIdentifier(), sr.getSignedBy(s.getId()),
                    cert == null ? null : cert.getCertificateDN(), s.getClaimedSigningTime(),
                    coverage.getOrDefault(file, List.of()), String.valueOf(s.getSignatureFormat()),
                    s.isSignatureIntact(), s.isSignatureValid(), s.isTrustedChain(),
                    ind == null ? null : ind.name(), sub == null ? null : sub.name());
            infos.add(info);
            if (!info.intact()) {
                errors.add(file + ": signed data not intact (digest mismatch or missing file)");
            }
            if (!info.valid()) {
                errors.add(file + ": invalid signature value");
            }
            if (cert == null) {
                errors.add(file + ": signing certificate not identified");
            }
            if (s.getSignatureFormat() != SignatureLevel.XAdES_BASELINE_B
                    && !String.valueOf(s.getSignatureFormat()).startsWith("XAdES-BASELINE")) {
                errors.add(file + ": unexpected signature format " + s.getSignatureFormat());
            }
        }
        infos.sort(Comparator.comparing(XFirSignatureInfo::signingTime, Comparator.nullsLast(Comparator.naturalOrder())));
        return infos;
    }

    /** Each signature must cover all the files covered by the previous ones (in signing time order). */
    private static void checkMonotonicCoverage(List<XFirSignatureInfo> infos, List<String> warnings) {
        Set<String> previous = new HashSet<>();
        Date previousTime = null;
        for (XFirSignatureInfo s : infos) {
            boolean sameTime = previousTime != null && previousTime.equals(s.signingTime());
            if (!sameTime && !s.coveredFiles().containsAll(previous)) {
                warnings.add(s.fileName() + " does not cover all the files signed before it");
            }
            previous.addAll(s.coveredFiles());
            previousTime = s.signingTime();
        }
    }
}
