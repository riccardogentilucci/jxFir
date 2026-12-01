package org.jxfir;

/**
 * Well known names and media types used inside an xFIR container.
 */
public final class XFirNames {

    /** ASiC-E mime type, content of the {@code mimetype} entry. */
    public static final String MIMETYPE_ASIC_E = "application/vnd.etsi.asic-e+zip";
    public static final String MIMETYPE_ENTRY = "mimetype";
    public static final String META_INF = "META-INF/";
    public static final String MANIFEST = "META-INF/manifest.xml";
    public static final String METADATI = "metadati.xml";
    public static final String SIGNATURE_PREFIX = "signatures-";
    public static final String FILE_EXTENSION = ".xfir";

    public static final String MEDIA_TYPE_XML = "text/xml";
    public static final String MEDIA_TYPE_CBOR = "application/cbor";
    public static final String MEDIA_TYPE_PDF = "application/pdf";

    /** Signature by the producer (covers partenza.xml and trasporto001.xml). */
    public static final String SIGNATURE_PRODUTTORE = "signatures-produttore.xml";
    /** Signature by the producer who is also the first transporter. */
    public static final String SIGNATURE_PRODUTTORE_TRASPORTATORE = "signatures-produttore-trasportatore.xml";
    public static final String SIGNATURE_ACCETTAZIONE = "signatures-accettazione.xml";

    /** Max size of a single PDF attachment (1 MB). */
    public static final long MAX_ATTACHMENT_SIZE = 1024L * 1024L;
    /** Max size of the whole xFIR (3 MB). */
    public static final long MAX_XFIR_SIZE = 3L * 1024L * 1024L;

    private XFirNames() {
    }

    /** {@code signatures-trasportoNNN.xml}: signature of the NNN-th transporter. */
    public static String signatureTrasporto(int number) {
        return SIGNATURE_PREFIX + XFirFileType.TRASPORTO.fileName(number);
    }

    /** Signature file name associated to a data file name, according to the specification table. */
    public static String signatureFor(String dataFileName) {
        return XFirFileType.fromFileName(dataFileName)
                .map(t -> t.defaultSignatureFileName(dataFileName))
                .orElseThrow(() -> new IllegalArgumentException("Not an xFIR data file name: " + dataFileName));
    }

    /** Full zip entry path of a signature file name. */
    public static String signatureEntry(String signatureFileName) {
        return signatureFileName.startsWith(META_INF) ? signatureFileName : META_INF + signatureFileName;
    }

    /** Whether the zip entry name is an XAdES signature file inside META-INF. */
    public static boolean isSignatureEntry(String entryName) {
        if (!entryName.startsWith(META_INF)) {
            return false;
        }
        String n = entryName.substring(META_INF.length());
        return !n.contains("/") && n.contains("signatures") && n.endsWith(".xml");
    }

    /** Validates a signature file name ({@code signatures-*.xml}, no path) and returns it without the META-INF prefix. */
    public static String checkSignatureFileName(String signatureFileName) {
        String n = signatureFileName.startsWith(META_INF) ? signatureFileName.substring(META_INF.length()) : signatureFileName;
        if (!n.startsWith(SIGNATURE_PREFIX) || !n.endsWith(".xml") || n.contains("/") || n.contains("\\")
                || n.length() <= SIGNATURE_PREFIX.length() + 4) {
            throw new IllegalArgumentException("Invalid signature file name (expected signatures-*.xml): " + signatureFileName);
        }
        return n;
    }
}
