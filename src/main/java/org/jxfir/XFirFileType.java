package org.jxfir;

import java.util.Optional;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * The data XML files ("file dati") that can be added to an xFIR during its life cycle,
 * as defined by the RENTRI "Guida tecnica - Struttura FIR digitale" (par. 8.4 and 11.1).
 */
public enum XFirFileType {

    /** F1. Partenza. */
    PARTENZA("partenza", false, "DatiPartenza", "signatures-produttore.xml"),
    /** F2. Trasporto. */
    TRASPORTO("trasporto", true, "Trasporto", null),
    /** F3. Accettazione. */
    ACCETTAZIONE("accettazione", false, "Accettazione", null),
    /** E1. Sosta tecnica. */
    SOSTA_TECNICA("sosta-tecnica", true, "SostaTecnica", null),
    /** E2. Trasbordo parziale. */
    TRASBORDO_PARZIALE("trasbordo-parziale", true, "TrasbordoParziale", null),
    /** E3. Annotazione. */
    ANNOTAZIONE("annotazione", true, "Annotazione", null),
    /** E4. Destinatario successivo. */
    DESTINATARIO_SUCCESSIVO("destinatario-successivo", true, "Destinatario", null),
    /** E5. Accettazione successiva. */
    ACCETTAZIONE_SUCCESSIVA("accettazione-successiva", true, "Accettazione", null),
    /** E6. Trasbordo totale. */
    TRASBORDO_TOTALE("trasbordo-totale", false, "TrasbordoTotale", null),
    /** Note di annullamento. */
    ANNULLAMENTO("annullamento", false, "Annullamento", null);

    /** Namespace of the RENTRI formulario data files. */
    public static final String NAMESPACE = "urn:it:rentri:formulari:1.0";

    private final String baseName;
    private final boolean numbered;
    private final String rootElement;
    private final String signatureFileName;
    private final Pattern pattern;

    XFirFileType(String baseName, boolean numbered, String rootElement, String signatureFileName) {
        this.baseName = baseName;
        this.numbered = numbered;
        this.rootElement = rootElement;
        this.signatureFileName = signatureFileName;
        this.pattern = Pattern.compile(Pattern.quote(baseName) + (numbered ? "(\\d{3})" : "") + "\\.xml");
    }

    /** The file name prefix, e.g. {@code trasporto}. */
    public String getBaseName() {
        return baseName;
    }

    /** Whether multiple files of this type are allowed, named with a 3-digit sequence number. */
    public boolean isNumbered() {
        return numbered;
    }

    /** Local name of the XML root element (namespace {@value #NAMESPACE}). */
    public String getRootElement() {
        return rootElement;
    }

    /**
     * File name of a data file of this type.
     *
     * @param number sequence number (1..999) for numbered types, ignored otherwise
     */
    public String fileName(int number) {
        if (!numbered) {
            return baseName + ".xml";
        }
        if (number < 1 || number > 999) {
            throw new IllegalArgumentException("Sequence number must be in 1..999: " + number);
        }
        return String.format("%s%03d.xml", baseName, number);
    }

    /** File name of a non-numbered data file. */
    public String fileName() {
        if (numbered) {
            throw new IllegalStateException(this + " requires a sequence number");
        }
        return fileName(0);
    }

    /**
     * The default signature file name (in META-INF/) for the given data file name of this type,
     * as listed in table "Figura 52" of the specification.
     */
    public String defaultSignatureFileName(String dataFileName) {
        if (signatureFileName != null) {
            return signatureFileName;
        }
        return XFirNames.SIGNATURE_PREFIX + dataFileName;
    }

    /** Sequence number of the given file name, or 0 for non-numbered types. */
    public int numberOf(String fileName) {
        Matcher m = pattern.matcher(fileName);
        if (!m.matches()) {
            throw new IllegalArgumentException(fileName + " is not a " + this + " file name");
        }
        return numbered ? Integer.parseInt(m.group(1)) : 0;
    }

    /** Whether the given name is a valid file name for this type. */
    public boolean matches(String fileName) {
        return pattern.matcher(fileName).matches();
    }

    /** Detects the data file type from its file name. */
    public static Optional<XFirFileType> fromFileName(String fileName) {
        for (XFirFileType t : values()) {
            if (t.matches(fileName)) {
                return Optional.of(t);
            }
        }
        return Optional.empty();
    }
}
