package org.jxfir;

import eu.europa.esig.dss.diagnostic.SignatureWrapper;
import eu.europa.esig.dss.enumerations.DigestAlgorithm;
import eu.europa.esig.dss.enumerations.MimeTypeEnum;
import eu.europa.esig.dss.enumerations.SignatureLevel;
import eu.europa.esig.dss.enumerations.SignaturePackaging;
import eu.europa.esig.dss.asic.common.definition.ASiCManifestElement;
import eu.europa.esig.dss.asic.common.definition.ASiCManifestNamespace;
import eu.europa.esig.dss.model.DSSDocument;
import eu.europa.esig.dss.model.InMemoryDocument;
import eu.europa.esig.dss.model.SignatureValue;
import eu.europa.esig.dss.model.x509.CertificateToken;
import eu.europa.esig.dss.spi.DSSUtils;
import eu.europa.esig.dss.spi.validation.CommonCertificateVerifier;
import eu.europa.esig.dss.token.DSSPrivateKeyEntry;
import eu.europa.esig.dss.token.SignatureTokenConnection;
import eu.europa.esig.dss.validation.SignedDocumentValidator;
import eu.europa.esig.dss.validation.reports.Reports;
import eu.europa.esig.dss.xades.XAdESSignatureParameters;
import eu.europa.esig.dss.xades.signature.XAdESService;
import eu.europa.esig.dss.xml.utils.DomUtils;
import org.jxfir.model.Accettazione;
import org.jxfir.model.AnnotazioneAggiuntiva;
import org.jxfir.model.Annullamento;
import org.jxfir.model.Autore;
import org.jxfir.model.DatiPartenza;
import org.jxfir.model.DestinatarioSuccessivo;
import org.jxfir.model.Metadati;
import org.jxfir.model.SostaTecnica;
import org.jxfir.model.TrasbordoParziale;
import org.jxfir.model.TrasbordoTotale;
import org.jxfir.model.Trasportatore;
import org.jxfir.model.Trasporto;
import org.w3c.dom.Document;
import org.w3c.dom.Element;
import org.w3c.dom.Node;
import org.w3c.dom.NodeList;

import javax.xml.crypto.dsig.CanonicalizationMethod;
import javax.xml.datatype.DatatypeConfigurationException;
import javax.xml.datatype.DatatypeFactory;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.io.UncheckedIOException;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Date;
import java.util.GregorianCalendar;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.TimeZone;
import java.util.function.Consumer;
import java.util.regex.Pattern;

/**
 * In-memory representation of a RENTRI xFIR document: an ASiC-E container holding the virtual stamp
 * ("vidimazione virtuale"), the QR code CBOR, {@code metadati.xml}, the data XML files of the FIR life cycle,
 * optional PDF attachments and the detached XAdES Baseline-B signatures in {@code META-INF/signatures-*.xml}.
 *
 * <p>Entries already present are never modified: their bytes are preserved when the container is saved, so
 * existing signatures stay valid. Instances are not thread-safe.</p>
 *
 * <pre>{@code
 * XFirContainer fir = XFirContainer.create(vidimazioneXml, qrCodeBytes, "MySoftware", "1.0");
 * fir.addPartenza(datiPartenza);
 * fir.addTrasporto(trasporto);
 * fir.signAsProduttore(token, producerKey);
 * fir.signAsTrasportatore(1, token, transporterKey);
 * fir.save(Path.of("fir.xfir"));
 * }</pre>
 */
public final class XFirContainer {

    /** Namespace of the RENTRI virtual stamp XML ({@code fd:eFIR}). */
    public static final String VIDIMAZIONE_NAMESPACE = "urn:it:rentri:vidimazione-fir:1.0";
    /** XMLDSig namespace. */
    public static final String DS_NAMESPACE = "http://www.w3.org/2000/09/xmldsig#";
    /** Default value of fir:Versione in metadati.xml. */
    public static final String METADATI_VERSIONE = "1.0";

    private static final Pattern NUMERO_FIR_SEPARATORS = Pattern.compile("[ \\t\\-/_]");

    private final Map<String, XFirZip.Entry> entries;
    private String numeroFir;
    private boolean manifestDirty;

    private XFirContainer(Map<String, XFirZip.Entry> entries, String numeroFir, boolean manifestDirty) {
        this.entries = entries;
        this.numeroFir = numeroFir;
        this.manifestDirty = manifestDirty;
    }

    // ------------------------------------------------------------------------------------------------ creation

    /**
     * Creates a new xFIR from the data returned by the RENTRI "vidimazione" API.
     *
     * @param vidimazioneXml the "xml" field of the API response (the signed {@code fd:eFIR} document)
     * @param qrCodeBytes    the "qr_code_bytes" field of the API response (base64-decoded)
     * @param metadati       content of {@code metadati.xml}
     */
    public static XFirContainer create(byte[] vidimazioneXml, byte[] qrCodeBytes, Metadati metadati) {
        Objects.requireNonNull(vidimazioneXml, "vidimazioneXml");
        Objects.requireNonNull(qrCodeBytes, "qrCodeBytes");
        Objects.requireNonNull(metadati, "metadati");
        String numero = readNumeroFir(vidimazioneXml)
                .orElseThrow(() -> new XFirException("fd:NumeroFir not found in the vidimazione XML"));
        if (qrCodeBytes.length == 0) {
            throw new XFirException("Empty QR code bytes");
        }
        byte[] metadatiXml = XFirXml.marshal(metadati);
        List<String> errors = XFirXml.validate(metadatiXml);
        if (!errors.isEmpty()) {
            throw new XFirException("Invalid metadati: " + String.join("; ", errors));
        }
        Map<String, XFirZip.Entry> entries = new LinkedHashMap<>();
        long now = System.currentTimeMillis();
        entries.put(numero + ".xml", new XFirZip.Entry(numero + ".xml", vidimazioneXml.clone(), now));
        entries.put(numero + ".cbor", new XFirZip.Entry(numero + ".cbor", qrCodeBytes.clone(), now));
        entries.put(XFirNames.METADATI, new XFirZip.Entry(XFirNames.METADATI, metadatiXml, now));
        return new XFirContainer(entries, numero, true);
    }

    /**
     * Creates a new xFIR, generating {@code metadati.xml} with the current date/time.
     *
     * @see #create(byte[], byte[], Metadati)
     */
    public static XFirContainer create(byte[] vidimazioneXml, byte[] qrCodeBytes, String idSoftware, String versioneSoftware) {
        return create(vidimazioneXml, qrCodeBytes, newMetadati(idSoftware, versioneSoftware, null));
    }

    /** Builds a {@link Metadati} object (Versione "1.0", DataCreazione = now, UTC). */
    public static Metadati newMetadati(String idSoftware, String versioneSoftware, String emailUri) {
        Objects.requireNonNull(idSoftware, "idSoftware");
        Autore autore = new Autore();
        autore.setIdSoftware(idSoftware);
        autore.setVersioneSoftware(versioneSoftware);
        autore.setEmailURI(emailUri);
        Metadati m = new Metadati();
        m.setVersione(METADATI_VERSIONE);
        GregorianCalendar cal = new GregorianCalendar(TimeZone.getTimeZone("UTC"));
        cal.setTimeInMillis(Instant.now().truncatedTo(ChronoUnit.MILLIS).toEpochMilli());
        try {
            m.setDataCreazione(DatatypeFactory.newInstance().newXMLGregorianCalendar(cal));
        } catch (DatatypeConfigurationException e) {
            throw new XFirException("Cannot create date", e);
        }
        m.setAutore(autore);
        return m;
    }

    /** Opens an existing xFIR. */
    public static XFirContainer open(byte[] xfir) {
        Map<String, XFirZip.Entry> entries = XFirZip.read(xfir);
        entries.remove(XFirNames.MIMETYPE_ENTRY);
        XFirContainer c = new XFirContainer(entries, null, !entries.containsKey(XFirNames.MANIFEST));
        c.numeroFir = c.findVidimazione().map(Map.Entry::getKey).orElse(null);
        return c;
    }

    /** Opens an existing xFIR. */
    public static XFirContainer open(InputStream in) throws IOException {
        return open(in.readAllBytes());
    }

    /** Opens an existing xFIR. */
    public static XFirContainer open(Path path) throws IOException {
        return open(Files.readAllBytes(path));
    }

    /** Extracts {@code fd:NumeroFir} from a RENTRI virtual stamp XML. */
    public static Optional<String> readNumeroFir(byte[] vidimazioneXml) {
        Document doc = XFirXml.parse(vidimazioneXml);
        Element root = doc.getDocumentElement();
        if (!VIDIMAZIONE_NAMESPACE.equals(root.getNamespaceURI())) {
            return Optional.empty();
        }
        NodeList nl = root.getElementsByTagNameNS(VIDIMAZIONE_NAMESPACE, "NumeroFir");
        if (nl.getLength() == 0) {
            return Optional.empty();
        }
        String v = nl.item(0).getTextContent().trim();
        return v.isEmpty() ? Optional.empty() : Optional.of(v);
    }

    /** Finds the vidimazione XML: NumeroFir -> file name. */
    private Optional<Map.Entry<String, String>> findVidimazione() {
        for (XFirZip.Entry e : entries.values()) {
            String n = e.name();
            if (n.contains("/") || !n.endsWith(".xml") || XFirNames.METADATI.equals(n)
                    || XFirFileType.fromFileName(n).isPresent()) {
                continue;
            }
            try {
                Optional<String> num = readNumeroFir(e.data());
                if (num.isPresent()) {
                    return Optional.of(Map.entry(num.get(), n));
                }
            } catch (XFirException ignored) {
                // not an XML file
            }
        }
        return Optional.empty();
    }

    // ------------------------------------------------------------------------------------------------ queries

    /** The FIR number, taken from the vidimazione XML ({@code fd:NumeroFir}). */
    public String getNumeroFir() {
        return numeroFir;
    }

    /** Name of the virtual stamp file, {@code {NumeroFIR}.xml}. */
    public String getVidimazioneFileName() {
        return numeroFir == null ? null : numeroFir + ".xml";
    }

    /** Name of the QR code file, {@code {NumeroFIR}.cbor}. */
    public String getQrCodeFileName() {
        return numeroFir == null ? null : numeroFir + ".cbor";
    }

    /** All entry names (except {@code mimetype}). */
    public List<String> getEntryNames() {
        return List.copyOf(entries.keySet());
    }

    /** Whether the container has the given entry. */
    public boolean hasEntry(String name) {
        return entries.containsKey(name);
    }

    /** Content of an entry (a copy). */
    public byte[] getEntry(String name) {
        XFirZip.Entry e = entries.get(name);
        if (e == null) {
            throw new XFirException("Entry not found: " + name);
        }
        return e.data().clone();
    }

    /** The data XML files, in the order they were added. */
    public List<String> getDataFileNames() {
        return entries.keySet().stream().filter(n -> XFirFileType.fromFileName(n).isPresent()).toList();
    }

    /** The data XML files of the given type, in the order they were added. */
    public List<String> getDataFileNames(XFirFileType type) {
        return entries.keySet().stream().filter(type::matches).toList();
    }

    /** The PDF attachments. */
    public List<String> getAttachmentNames() {
        return entries.keySet().stream().filter(n -> !n.contains("/") && isPdfName(n)).toList();
    }

    /** The signature file names (without the META-INF/ prefix). */
    public List<String> getSignatureFileNames() {
        return entries.keySet().stream().filter(XFirNames::isSignatureEntry)
                .map(n -> n.substring(XFirNames.META_INF.length())).toList();
    }

    /** Raw content of a signature file. */
    public byte[] getSignature(String signatureFileName) {
        return getEntry(XFirNames.signatureEntry(signatureFileName));
    }

    /** The files referenced (covered) by the given signature file. */
    public List<String> getSignatureCoverage(String signatureFileName) {
        return signatureReferences(getSignature(signatureFileName));
    }

    /** The data files not covered by any signature. */
    public List<String> getUnsignedDataFileNames() {
        List<String> covered = new ArrayList<>();
        for (String s : getSignatureFileNames()) {
            covered.addAll(getSignatureCoverage(s));
        }
        return getDataFileNames().stream().filter(n -> !covered.contains(n)).toList();
    }

    /** Parsed {@code metadati.xml}. */
    public Metadati getMetadati() {
        return XFirXml.unmarshal(getEntry(XFirNames.METADATI), Metadati.class);
    }

    /** Parsed {@code partenza.xml}, if present. */
    public Optional<DatiPartenza> getPartenza() {
        return hasEntry(XFirFileType.PARTENZA.fileName())
                ? Optional.of(getDataFile(XFirFileType.PARTENZA.fileName(), DatiPartenza.class))
                : Optional.empty();
    }

    /** Parses a data file into its model class (see {@link XFirXml#modelClass(XFirFileType)}). */
    public <T> T getDataFile(String fileName, Class<T> cls) {
        XFirFileType type = XFirFileType.fromFileName(fileName)
                .orElseThrow(() -> new IllegalArgumentException("Not a data file name: " + fileName));
        if (!XFirXml.modelClass(type).equals(cls)) {
            throw new IllegalArgumentException(fileName + " maps to " + XFirXml.modelClass(type).getName());
        }
        return XFirXml.unmarshal(getEntry(fileName), cls);
    }

    // ------------------------------------------------------------------------------------------------ data files

    /** Adds {@code partenza.xml} (F1). */
    public String addPartenza(DatiPartenza partenza) {
        return addDataFile(XFirFileType.PARTENZA, partenza);
    }

    /** Adds the next {@code trasportoNNN.xml} (F2). */
    public String addTrasporto(Trasporto trasporto) {
        return addDataFile(XFirFileType.TRASPORTO, trasporto);
    }

    /** Adds {@code accettazione.xml} (F3). */
    public String addAccettazione(Accettazione accettazione) {
        return addDataFile(XFirFileType.ACCETTAZIONE, accettazione);
    }

    /** Adds the next {@code sosta-tecnicaNNN.xml} (E1). */
    public String addSostaTecnica(SostaTecnica sostaTecnica) {
        return addDataFile(XFirFileType.SOSTA_TECNICA, sostaTecnica);
    }

    /** Adds the next {@code trasbordo-parzialeNNN.xml} (E2). */
    public String addTrasbordoParziale(TrasbordoParziale trasbordoParziale) {
        return addDataFile(XFirFileType.TRASBORDO_PARZIALE, trasbordoParziale);
    }

    /** Adds the next {@code annotazioneNNN.xml} (E3). */
    public String addAnnotazione(AnnotazioneAggiuntiva annotazione) {
        return addDataFile(XFirFileType.ANNOTAZIONE, annotazione);
    }

    /** Adds the next {@code destinatario-successivoNNN.xml} (E4). */
    public String addDestinatarioSuccessivo(DestinatarioSuccessivo destinatario) {
        return addDataFile(XFirFileType.DESTINATARIO_SUCCESSIVO, destinatario);
    }

    /** Adds the next {@code accettazione-successivaNNN.xml} (E5). */
    public String addAccettazioneSuccessiva(Accettazione accettazione) {
        return addDataFile(XFirFileType.ACCETTAZIONE_SUCCESSIVA, accettazione);
    }

    /** Adds {@code trasbordo-totale.xml} (E6). */
    public String addTrasbordoTotale(TrasbordoTotale trasbordoTotale) {
        return addDataFile(XFirFileType.TRASBORDO_TOTALE, trasbordoTotale);
    }

    /** Adds {@code annullamento.xml}. */
    public String addAnnullamento(Annullamento annullamento) {
        return addDataFile(XFirFileType.ANNULLAMENTO, annullamento);
    }

    /**
     * Marshals and adds a data file of the given type, with the next free sequence number for numbered types.
     *
     * @return the name of the added file
     */
    public String addDataFile(XFirFileType type, Object model) {
        return addDataFile(type, XFirXml.marshal(type, model));
    }

    /**
     * Adds an already serialized data file of the given type, with the next free sequence number for numbered types.
     * The XML is validated against the RENTRI XSD.
     *
     * @return the name of the added file
     */
    public String addDataFile(XFirFileType type, byte[] xml) {
        String name = type.isNumbered() ? type.fileName(nextNumber(type)) : type.fileName();
        addDataFile(name, xml);
        return name;
    }

    /**
     * Adds an already serialized data file with an explicit name (e.g. {@code trasporto002.xml}).
     * The XML is validated against the RENTRI XSD and some consistency rules are checked.
     */
    public void addDataFile(String fileName, byte[] xml) {
        XFirFileType type = XFirFileType.fromFileName(fileName)
                .orElseThrow(() -> new IllegalArgumentException("Not an xFIR data file name: " + fileName));
        if (entries.containsKey(fileName)) {
            throw new XFirException(fileName + " already present in the xFIR");
        }
        XFirXml.requireValid(type, xml);
        checkConsistency(type, xml);
        putRootEntry(fileName, xml.clone());
    }

    private int nextNumber(XFirFileType type) {
        return getDataFileNames(type).stream().mapToInt(type::numberOf).max().orElse(0) + 1;
    }

    private void checkConsistency(XFirFileType type, byte[] xml) {
        if (numeroFir == null) {
            throw new XFirException("The xFIR has no vidimazione XML");
        }
        if (type == XFirFileType.PARTENZA) {
            DatiPartenza p = XFirXml.unmarshal(xml, DatiPartenza.class);
            if (!normalizeNumeroFir(p.getNumeroFIR()).equals(normalizeNumeroFir(numeroFir))) {
                throw new XFirException("NumeroFIR " + p.getNumeroFIR() + " differs from the vidimazione " + numeroFir);
            }
            return;
        }
        if (type == XFirFileType.ANNULLAMENTO) {
            return;
        }
        DatiPartenza partenza = getPartenza()
                .orElseThrow(() -> new XFirException("partenza.xml must be added before " + type));
        if (type == XFirFileType.TRASPORTO) {
            Trasporto t = XFirXml.unmarshal(xml, Trasporto.class);
            boolean known = partenza.getTrasportatori() != null && partenza.getTrasportatori().getTrasportatore().stream()
                    .map(Trasportatore::getId).anyMatch(id -> id == t.getIdRef());
            if (!known) {
                throw new XFirException("Trasporto idRef=" + t.getIdRef() + " does not match any Trasportatore id in partenza.xml");
            }
        }
    }

    private static String normalizeNumeroFir(String n) {
        return n == null ? "" : NUMERO_FIR_SEPARATORS.matcher(n).replaceAll("").toUpperCase();
    }

    /**
     * Removes a data file not yet covered by any signature (e.g. to correct it before signing).
     */
    public void removeUnsignedDataFile(String fileName) {
        if (XFirFileType.fromFileName(fileName).isEmpty() || !entries.containsKey(fileName)) {
            throw new XFirException("Data file not found: " + fileName);
        }
        if (!getUnsignedDataFileNames().contains(fileName)) {
            throw new XFirException(fileName + " is covered by a signature and cannot be removed");
        }
        entries.remove(fileName);
        manifestDirty = true;
    }

    // ------------------------------------------------------------------------------------------------ attachments

    /**
     * Adds a PDF attachment (max 1 MB). Attachments are not covered by the signatures.
     */
    public void addAttachment(String fileName, byte[] pdf) {
        Objects.requireNonNull(pdf, "pdf");
        if (fileName == null || fileName.isBlank() || fileName.contains("/") || fileName.contains("\\")
                || !isPdfName(fileName)) {
            throw new IllegalArgumentException("Attachment name must be a plain file name with .pdf extension: " + fileName);
        }
        if (entries.containsKey(fileName)) {
            throw new XFirException(fileName + " already present in the xFIR");
        }
        if (pdf.length > XFirNames.MAX_ATTACHMENT_SIZE) {
            throw new XFirException("Attachment " + fileName + " exceeds 1 MB");
        }
        if (pdf.length < 5 || !new String(pdf, 0, 5, StandardCharsets.US_ASCII).equals("%PDF-")) {
            throw new XFirException(fileName + " is not a PDF file");
        }
        putRootEntry(fileName, pdf.clone());
    }

    /** Removes a PDF attachment. */
    public void removeAttachment(String fileName) {
        if (!getAttachmentNames().contains(fileName)) {
            throw new XFirException("Attachment not found: " + fileName);
        }
        entries.remove(fileName);
        manifestDirty = true;
    }

    private static boolean isPdfName(String n) {
        return n.toLowerCase().endsWith(".pdf");
    }

    private void putRootEntry(String name, byte[] data) {
        entries.put(name, new XFirZip.Entry(name, data, System.currentTimeMillis()));
        manifestDirty = true;
    }

    // ------------------------------------------------------------------------------------------------ signatures

    /** Signs as producer: {@code signatures-produttore.xml}. */
    public String signAsProduttore(SignatureTokenConnection token, DSSPrivateKeyEntry key) {
        return sign(XFirNames.SIGNATURE_PRODUTTORE, token, key);
    }

    /** Signs as the n-th transporter: {@code signatures-trasportoNNN.xml}. */
    public String signAsTrasportatore(int number, SignatureTokenConnection token, DSSPrivateKeyEntry key) {
        return sign(XFirNames.signatureTrasporto(number), token, key);
    }

    /** Signs as producer who is also the first transporter: {@code signatures-produttore-trasportatore.xml}. */
    public String signAsProduttoreTrasportatore(SignatureTokenConnection token, DSSPrivateKeyEntry key) {
        return sign(XFirNames.SIGNATURE_PRODUTTORE_TRASPORTATORE, token, key);
    }

    /**
     * Signs after adding the given data file, using the signature file name listed by the specification
     * (e.g. {@code annotazione001.xml -> signatures-annotazione001.xml}).
     */
    public String signFor(String dataFileName, SignatureTokenConnection token, DSSPrivateKeyEntry key) {
        if (!entries.containsKey(dataFileName)) {
            throw new XFirException("Data file not found: " + dataFileName);
        }
        return sign(XFirNames.signatureFor(dataFileName), token, key);
    }

    /**
     * Adds a XAdES Baseline-B signature covering all the data XML files currently in the xFIR.
     *
     * @param signatureFileName signature file name, {@code signatures-*.xml}
     * @return the signature file name
     */
    public String sign(String signatureFileName, SignatureTokenConnection token, DSSPrivateKeyEntry key) {
        return sign(signatureFileName, token, key, null);
    }

    /**
     * Adds a XAdES Baseline-B signature covering all the data XML files currently in the xFIR.
     *
     * @param customizer optional callback to tune the signature parameters (e.g. encryption algorithm)
     */
    public String sign(String signatureFileName, SignatureTokenConnection token, DSSPrivateKeyEntry key,
                       Consumer<XAdESSignatureParameters> customizer) {
        Objects.requireNonNull(token, "token");
        Objects.requireNonNull(key, "key");
        CertificateToken[] chain = key.getCertificateChain();
        XFirSignatureRequest request = prepareSignature(signatureFileName, key.getCertificate(),
                chain == null ? List.of() : Arrays.asList(chain), customizer);
        SignatureValue value = token.sign(request.getDataToSign(), request.getSignatureAlgorithm(), key);
        return addSignature(request, value);
    }

    /**
     * Prepares a signature whose value is computed externally (two-step / remote signing).
     *
     * @param signatureFileName  signature file name, {@code signatures-*.xml}
     * @param signingCertificate signer certificate
     * @param certificateChain   certificate chain to be included in ds:KeyInfo (may contain the signer certificate)
     */
    public XFirSignatureRequest prepareSignature(String signatureFileName, CertificateToken signingCertificate,
                                                 List<CertificateToken> certificateChain) {
        return prepareSignature(signatureFileName, signingCertificate, certificateChain, null);
    }

    /**
     * Prepares a signature whose value is computed externally (two-step / remote signing).
     *
     * @param customizer optional callback to tune the signature parameters
     */
    public XFirSignatureRequest prepareSignature(String signatureFileName, CertificateToken signingCertificate,
                                                 List<CertificateToken> certificateChain,
                                                 Consumer<XAdESSignatureParameters> customizer) {
        String name = XFirNames.checkSignatureFileName(signatureFileName);
        Objects.requireNonNull(signingCertificate, "signingCertificate");
        if (entries.containsKey(XFirNames.signatureEntry(name))) {
            throw new XFirException("Signature file already present: " + name);
        }
        List<DSSDocument> docs = coveredDocuments();
        if (docs.isEmpty()) {
            throw new XFirException("The xFIR has no data files to sign");
        }

        XAdESSignatureParameters p = new XAdESSignatureParameters();
        p.setSignatureLevel(SignatureLevel.XAdES_BASELINE_B);
        p.setSignaturePackaging(SignaturePackaging.DETACHED);
        p.setDigestAlgorithm(DigestAlgorithm.SHA256);
        p.setSigningCertificate(signingCertificate);
        List<CertificateToken> chain = new ArrayList<>();
        if (certificateChain != null) {
            certificateChain.stream().filter(c -> !c.equals(signingCertificate)).forEach(chain::add);
        }
        p.setCertificateChain(chain);
        p.bLevel().setSigningDate(new Date());
        p.setSignKeyInfo(true);
        p.setSignedInfoCanonicalizationMethod(CanonicalizationMethod.EXCLUSIVE);
        p.setSignedPropertiesCanonicalizationMethod(CanonicalizationMethod.EXCLUSIVE);
        p.setKeyInfoCanonicalizationMethod(CanonicalizationMethod.EXCLUSIVE);
        if (customizer != null) {
            customizer.accept(p);
        }
        if (p.getSignaturePackaging() != SignaturePackaging.DETACHED) {
            throw new XFirException("xFIR signatures must be DETACHED");
        }
        XAdESService service = new XAdESService(new CommonCertificateVerifier());
        return new XFirSignatureRequest(this, name, docs, p, service);
    }

    /**
     * Completes a signature prepared with {@link #prepareSignature} and adds it to the container.
     * The signature value is verified before adding the signature file.
     *
     * @return the signature file name
     */
    public String addSignature(XFirSignatureRequest request, SignatureValue signatureValue) {
        Objects.requireNonNull(request, "request");
        Objects.requireNonNull(signatureValue, "signatureValue");
        if (request.container() != this) {
            throw new XFirException("The signature request belongs to another xFIR");
        }
        String entryName = XFirNames.signatureEntry(request.getSignatureFileName());
        if (entries.containsKey(entryName)) {
            throw new XFirException("Signature file already present: " + request.getSignatureFileName());
        }
        if (!getDataFileNames().equals(request.getCoveredFileNames())) {
            throw new XFirException("The xFIR data files changed after the signature was prepared");
        }
        request.getDataToSign();
        XAdESSignatureParameters p = request.parameters();
        p.setRootDocument(newSignaturesRoot());
        DSSDocument signed = request.service().signDocument(request.coveredDocuments(), p, signatureValue);
        byte[] bytes = DSSUtils.toByteArray(signed);
        verifySignature(request.getSignatureFileName(), bytes, request.coveredDocuments());
        entries.put(entryName, new XFirZip.Entry(entryName, bytes, System.currentTimeMillis()));
        return request.getSignatureFileName();
    }

    private List<DSSDocument> coveredDocuments() {
        List<DSSDocument> docs = new ArrayList<>();
        for (String n : getDataFileNames()) {
            docs.add(new InMemoryDocument(entries.get(n).data(), n, MimeTypeEnum.XML));
        }
        return docs;
    }

    private static void verifySignature(String name, byte[] signature, List<DSSDocument> detached) {
        SignedDocumentValidator v = SignedDocumentValidator.fromDocument(new InMemoryDocument(signature, name, MimeTypeEnum.XML));
        v.setCertificateVerifier(new CommonCertificateVerifier());
        v.setDetachedContents(detached);
        Reports r = v.validateDocument();
        List<SignatureWrapper> sigs = r.getDiagnosticData().getSignatures();
        if (sigs.size() != 1 || !sigs.get(0).isSignatureIntact() || !sigs.get(0).isSignatureValid()) {
            throw new XFirException("The produced signature is not valid (wrong signature value or key?)");
        }
    }

    /** Builds the empty {@code asic:XAdESSignatures} document that will host a signature. */
    static Document newSignaturesRoot() {
        Document doc = DomUtils.buildDOM();
        doc.appendChild(DomUtils.createElementNS(doc, ASiCManifestNamespace.NS, ASiCManifestElement.XADES_SIGNATURES));
        return doc;
    }

    /** The URIs of the ds:Reference elements of a signature file that point to files (not to same-document fragments). */
    static List<String> signatureReferences(byte[] signatureXml) {
        Document doc = XFirXml.parse(signatureXml);
        List<String> refs = new ArrayList<>();
        NodeList nl = doc.getElementsByTagNameNS(DS_NAMESPACE, "Reference");
        for (int i = 0; i < nl.getLength(); i++) {
            Element ref = (Element) nl.item(i);
            Node parent = ref.getParentNode();
            if (parent == null || !"SignedInfo".equals(parent.getLocalName())) {
                continue;
            }
            String uri = ref.getAttribute("URI");
            if (uri.isEmpty() || uri.startsWith("#")) {
                continue;
            }
            refs.add(URLDecoder.decode(uri.replace("+", "%2B"), StandardCharsets.UTF_8));
        }
        return refs;
    }

    // ------------------------------------------------------------------------------------------------ output

    /** Builds the ODF {@code META-INF/manifest.xml} listing all the root files. */
    public byte[] buildManifest() {
        StringBuilder sb = new StringBuilder();
        sb.append("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n");
        sb.append("<manifest:manifest xmlns:manifest=\"urn:oasis:names:tc:opendocument:xmlns:manifest:1.0\" manifest:version=\"1.2\">\n");
        appendManifestEntry(sb, "/", XFirNames.MIMETYPE_ASIC_E);
        for (String n : orderedRootFiles()) {
            appendManifestEntry(sb, n, mediaType(n));
        }
        sb.append("</manifest:manifest>\n");
        return sb.toString().getBytes(StandardCharsets.UTF_8);
    }

    private List<String> orderedRootFiles() {
        List<String> ordered = new ArrayList<>();
        if (numeroFir != null) {
            addIfPresent(ordered, getVidimazioneFileName());
            addIfPresent(ordered, getQrCodeFileName());
        }
        addIfPresent(ordered, XFirNames.METADATI);
        for (String n : entries.keySet()) {
            if (!n.contains("/") && !ordered.contains(n)) {
                ordered.add(n);
            }
        }
        return ordered;
    }

    private void addIfPresent(List<String> l, String n) {
        if (entries.containsKey(n)) {
            l.add(n);
        }
    }

    private static void appendManifestEntry(StringBuilder sb, String path, String mediaType) {
        sb.append("  <manifest:file-entry manifest:full-path=\"").append(escape(path))
                .append("\" manifest:media-type=\"").append(escape(mediaType)).append("\"/>\n");
    }

    /** Media type of a root file, by extension. */
    public static String mediaType(String name) {
        String n = name.toLowerCase();
        if (n.endsWith(".xml")) {
            return XFirNames.MEDIA_TYPE_XML;
        }
        if (n.endsWith(".cbor")) {
            return XFirNames.MEDIA_TYPE_CBOR;
        }
        if (n.endsWith(".pdf")) {
            return XFirNames.MEDIA_TYPE_PDF;
        }
        return "application/octet-stream";
    }

    private static String escape(String s) {
        return s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").replace("\"", "&quot;");
    }

    /**
     * Serializes the xFIR (mimetype first and STORED, manifest regenerated if root files changed).
     *
     * @throws XFirException if the result exceeds 3 MB
     */
    public byte[] toByteArray() {
        if (manifestDirty || !entries.containsKey(XFirNames.MANIFEST)) {
            entries.put(XFirNames.MANIFEST, new XFirZip.Entry(XFirNames.MANIFEST, buildManifest(), System.currentTimeMillis()));
            manifestDirty = false;
        }
        List<XFirZip.Entry> ordered = new ArrayList<>();
        for (String n : orderedRootFiles()) {
            ordered.add(entries.get(n));
        }
        ordered.add(entries.get(XFirNames.MANIFEST));
        for (XFirZip.Entry e : entries.values()) {
            if (e.name().contains("/") && !XFirNames.MANIFEST.equals(e.name())) {
                ordered.add(e);
            }
        }
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        try {
            XFirZip.write(ordered, out);
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
        if (out.size() > XFirNames.MAX_XFIR_SIZE) {
            throw new XFirException("The xFIR exceeds the maximum size of 3 MB (" + out.size() + " bytes)");
        }
        return out.toByteArray();
    }

    /** Writes the xFIR to a stream. */
    public void save(OutputStream out) throws IOException {
        out.write(toByteArray());
    }

    /** Writes the xFIR to a file (conventionally with {@code .xfir} extension). */
    public void save(Path path) throws IOException {
        Files.write(path, toByteArray());
    }

    /** Suggested file name: {@code {NumeroFIR}.xfir}. */
    public String suggestedFileName() {
        return (numeroFir == null ? "fir" : numeroFir) + XFirNames.FILE_EXTENSION;
    }
}
