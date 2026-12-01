package org.jxfir;

import java.util.List;
import java.util.Locale;
import java.util.Optional;
import java.util.function.Predicate;

/**
 * Result of the RENTRI online validation of an xFIR ({@code POST /formulari/v1.0/xfir/valida}),
 * see {@link XFirOnlineValidator}.
 *
 * <p>The checks are grouped by {@link Category}, as described in
 * <a href="https://demoapi.rentri.gov.it/docs?page=controlli-validazione-xfir">Controlli di validazione del file xFIR</a>.</p>
 */
public final class XFirOnlineValidationReport {

    /** Check on the validity of the signing certificate (fails for certificates not recognized by RENTRI). */
    public static final String CHECK_SIGNING_CERTIFICATE = "asicCertificatoFirma";

    /** Group of a check. */
    public enum Category {
        /** ZIP / ASiC-E format ({@code formato}). */
        FORMATO,
        /** XML data files ({@code schema}). */
        SCHEMA,
        /** Digital signatures ({@code firme}). */
        FIRME,
        /** Virtual stamp of the FIR number ({@code vidimazione}). */
        VIDIMAZIONE
    }

    /** Outcome of a check. */
    public enum Outcome {
        OK, AVVISO, ERRORE;

        static Outcome parse(String value) {
            return value == null ? null : Outcome.valueOf(value.toUpperCase(Locale.ROOT));
        }
    }

    /**
     * A single check performed by RENTRI.
     *
     * @param category group of the check
     * @param code     check code, e.g. {@code asicFirmaFile}
     * @param outcome  outcome of the check
     * @param detail   optional detail
     * @param fileName optional name of the file the check refers to
     */
    public record Check(Category category, String code, Outcome outcome, String detail, String fileName) {

        public boolean isError() {
            return outcome == Outcome.ERRORE;
        }

        /** Whether this is the given check; RENTRI codes may be qualified, e.g. {@code fir.checkXfir.asicFirmaFile}. */
        public boolean is(String checkName) {
            return code != null && (code.equals(checkName) || code.endsWith("." + checkName));
        }

        @Override
        public String toString() {
            return category + "/" + code + "=" + outcome + (fileName == null ? "" : " [" + fileName + "]")
                    + (detail == null || detail.isEmpty() ? "" : ": " + detail);
        }
    }

    /**
     * A message of the asynchronous transaction (e.g. a request rejected before the validation).
     *
     * @param type       {@code Errore} or {@code Avvertimento}
     * @param code       message code
     * @param field      input field the message refers to
     * @param parameters message parameters
     */
    public record Message(String type, String code, String field, List<String> parameters) {

        public boolean isError() {
            return "Errore".equalsIgnoreCase(type);
        }
    }

    private final String transactionId;
    private final boolean transactionError;
    private final Boolean valid;
    private final Boolean presentInRentri;
    private final Boolean updatedInRentri;
    private final List<Check> checks;
    private final List<Message> messages;
    private final String rawJson;

    XFirOnlineValidationReport(String transactionId, boolean transactionError, Boolean valid, Boolean presentInRentri,
                               Boolean updatedInRentri, List<Check> checks, List<Message> messages, String rawJson) {
        this.transactionId = transactionId;
        this.transactionError = transactionError;
        this.valid = valid;
        this.presentInRentri = presentInRentri;
        this.updatedInRentri = updatedInRentri;
        this.checks = List.copyOf(checks);
        this.messages = List.copyOf(messages);
        this.rawJson = rawJson;
    }

    /** Identifier of the RENTRI asynchronous transaction. */
    public String getTransactionId() {
        return transactionId;
    }

    /** Whether the RENTRI transaction ended with an error ({@code errore}), see {@link #getMessages()}. */
    public boolean isTransactionError() {
        return transactionError;
    }

    /** The overall RENTRI outcome ({@code valido}): no check reported a blocking error. */
    public boolean isValid() {
        return !transactionError && Boolean.TRUE.equals(valid) && messages.stream().noneMatch(Message::isError);
    }

    /**
     * Whether the xFIR is valid when the failed checks matching {@code ignored} are not considered.
     * E.g. {@code isValidIgnoring(c -> c.is(CHECK_SIGNING_CERTIFICATE))} accepts signatures made with
     * certificates not recognized by RENTRI.
     */
    public boolean isValidIgnoring(Predicate<Check> ignored) {
        return !transactionError && messages.stream().noneMatch(Message::isError)
                && !checks.isEmpty() && getErrors().stream().allMatch(ignored);
    }

    /** {@code formulario_presente_in_rentri}: a FIR with the same number exists in the RENTRI exchange area. */
    public Optional<Boolean> getPresentInRentri() {
        return Optional.ofNullable(presentInRentri);
    }

    /** {@code formulario_aggiornato_in_rentri}: the RENTRI copy has the same progress state as the validated file. */
    public Optional<Boolean> getUpdatedInRentri() {
        return Optional.ofNullable(updatedInRentri);
    }

    /** All the checks performed. */
    public List<Check> getChecks() {
        return checks;
    }

    /** The checks of a category. */
    public List<Check> getChecks(Category category) {
        return checks.stream().filter(c -> c.category() == category).toList();
    }

    /** The checks with outcome {@link Outcome#ERRORE}. */
    public List<Check> getErrors() {
        return checks.stream().filter(Check::isError).toList();
    }

    /** The checks with outcome {@link Outcome#AVVISO}. */
    public List<Check> getWarnings() {
        return checks.stream().filter(c -> c.outcome() == Outcome.AVVISO).toList();
    }

    /** Transaction messages ({@code validazione}). */
    public List<Message> getMessages() {
        return messages;
    }

    /** The JSON returned by RENTRI. */
    public String getRawJson() {
        return rawJson;
    }

    @Override
    public String toString() {
        StringBuilder sb = new StringBuilder("XFirOnlineValidationReport{transaction=").append(transactionId)
                .append(", valid=").append(valid).append(", transactionError=").append(transactionError);
        messages.forEach(m -> sb.append("\n  MESSAGE ").append(m));
        checks.stream().filter(c -> c.outcome() != Outcome.OK).forEach(c -> sb.append("\n  ").append(c));
        return sb.append("\n}").toString();
    }
}
