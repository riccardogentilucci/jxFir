package org.jxfir;

import eu.europa.esig.dss.validation.reports.Reports;

import java.util.List;
import java.util.Optional;

/**
 * Result of {@link XFirValidator#validate(byte[])}: structural checks of the xFIR container (as required by the
 * RENTRI specification and by ASiC-E) and the verification of each XAdES signature.
 */
public final class XFirValidationReport {

    private final List<String> errors;
    private final List<String> warnings;
    private final List<XFirSignatureInfo> signatures;
    private final Reports dssReports;

    XFirValidationReport(List<String> errors, List<String> warnings, List<XFirSignatureInfo> signatures, Reports dssReports) {
        this.errors = List.copyOf(errors);
        this.warnings = List.copyOf(warnings);
        this.signatures = List.copyOf(signatures);
        this.dssReports = dssReports;
    }

    /** Structural / content errors (any error makes the xFIR invalid). */
    public List<String> getErrors() {
        return errors;
    }

    /** Non blocking anomalies. */
    public List<String> getWarnings() {
        return warnings;
    }

    /** Signature verification results, one per signature file. */
    public List<XFirSignatureInfo> getSignatures() {
        return signatures;
    }

    /** Signature result by signature file name. */
    public Optional<XFirSignatureInfo> getSignature(String fileName) {
        return signatures.stream().filter(s -> s.fileName().equals(fileName)).findFirst();
    }

    /** The full DSS reports (diagnostic data, simple, detailed and ETSI reports), null if DSS validation was not run. */
    public Reports getDssReports() {
        return dssReports;
    }

    /**
     * Whether the xFIR is structurally valid and all the signatures are intact and cryptographically valid.
     * The trust of the signer certificates is not required (see {@link #isValid(boolean)}).
     */
    public boolean isValid() {
        return isValid(false);
    }

    /**
     * Whether the xFIR is structurally valid and all the signatures are intact and cryptographically valid.
     *
     * @param requireTrustedChain also require each signer certificate chain to reach a trusted certificate
     */
    public boolean isValid(boolean requireTrustedChain) {
        return errors.isEmpty() && signatures.stream()
                .allMatch(s -> s.isCryptographicallyValid() && (!requireTrustedChain || s.trustedChain()));
    }

    @Override
    public String toString() {
        StringBuilder sb = new StringBuilder("XFirValidationReport{valid=").append(isValid());
        errors.forEach(e -> sb.append("\n  ERROR: ").append(e));
        warnings.forEach(w -> sb.append("\n  WARNING: ").append(w));
        signatures.forEach(s -> sb.append("\n  SIGNATURE ").append(s.fileName()).append(" by ").append(s.signedBy())
                .append(": intact=").append(s.intact()).append(", valid=").append(s.valid())
                .append(", trustedChain=").append(s.trustedChain()).append(", ").append(s.indication())
                .append(s.subIndication() == null ? "" : "/" + s.subIndication())
                .append(", covers ").append(s.coveredFiles()));
        return sb.append("\n}").toString();
    }
}
