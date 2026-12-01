package org.jxfir;

/**
 * Unchecked exception raised for any error while building, reading, signing or validating an xFIR.
 */
public class XFirException extends RuntimeException {

    public XFirException(String message) {
        super(message);
    }

    public XFirException(String message, Throwable cause) {
        super(message, cause);
    }
}
