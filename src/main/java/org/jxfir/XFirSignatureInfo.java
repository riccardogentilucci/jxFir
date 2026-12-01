package org.jxfir;

import java.util.Date;
import java.util.List;

/**
 * Result of the verification of one signature file of an xFIR.
 *
 * @param fileName         signature file name (without META-INF/)
 * @param signatureId      ds:Signature Id
 * @param signedBy         signer name as reported by DSS (usually the certificate CN)
 * @param signerSubject    signer certificate subject DN
 * @param signingTime      claimed signing time (XAdES SigningTime)
 * @param coveredFiles     files referenced by the signature
 * @param format           signature format detected by DSS (expected XAdES-BASELINE-B)
 * @param intact           all referenced files found and digests matching
 * @param valid            signature value cryptographically valid
 * @param trustedChain     the signer certificate chain reaches a trusted anchor
 * @param indication       DSS indication (TOTAL_PASSED, INDETERMINATE, TOTAL_FAILED...)
 * @param subIndication    DSS sub-indication, may be null
 */
public record XFirSignatureInfo(String fileName, String signatureId, String signedBy, String signerSubject,
                                Date signingTime, List<String> coveredFiles, String format, boolean intact,
                                boolean valid, boolean trustedChain, String indication, String subIndication) {

    /** Whether the signature is intact and cryptographically valid (certificate trust not considered). */
    public boolean isCryptographicallyValid() {
        return intact && valid;
    }
}
