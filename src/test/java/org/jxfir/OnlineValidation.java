package org.jxfir;

import java.io.IOException;
import java.io.InputStream;
import java.io.UncheckedIOException;
import java.net.URI;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Base64;
import java.util.Map;
import java.util.Properties;
import java.util.concurrent.ConcurrentHashMap;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * RENTRI online validation for the tests, configured by {@code rentri.properties} (test resources),
 * whose entries can be overridden by JVM system properties.
 */
final class OnlineValidation {

    private static final String CONFIG = "/rentri.properties";
    private static final URI DEMO_VIDIMAZIONE_URI = URI.create("https://demoapi.rentri.gov.it/vidimazione-formulari/v1.0/");
    private static final Pattern NUMERO_FIR = Pattern.compile("^\\s*([A-Za-z]+)\\W*(\\d+)");
    private static Properties config;
    private static XFirOnlineValidator validator;
    private static final Map<String, byte[]> VIDIMAZIONI = new ConcurrentHashMap<>();

    private OnlineValidation() {
    }

    /** The configuration entry, from the system properties or {@code rentri.properties}. */
    static synchronized String required(String key) {
        if (config == null) {
            Properties p = new Properties();
            try (InputStream in = OnlineValidation.class.getResourceAsStream(CONFIG)) {
                if (in != null) {
                    p.load(in);
                }
            } catch (IOException e) {
                throw new UncheckedIOException(e);
            }
            p.putAll(System.getProperties());
            config = p;
        }
        return required(config, key);
    }

    /**
     * The signed vidimazione XML of the FIR, downloaded from the RENTRI API
     * {@code GET /vidimazione-formulari/v1.0/{codice_blocco}/{progressivo}?xml=true}: the block code is the first
     * alphabetic token of the FIR number and the progressive its following numeric token
     * (e.g. {@code RRTPC 000068 YP} -> {@code RRTPC/68}).
     */
    static byte[] vidimazione(String numeroFir) {
        return VIDIMAZIONI.computeIfAbsent(numeroFir, OnlineValidation::downloadVidimazione).clone();
    }

    private static byte[] downloadVidimazione(String numeroFir) {
        Matcher m = NUMERO_FIR.matcher(numeroFir);
        if (!m.find()) {
            throw new IllegalArgumentException("Invalid FIR number: " + numeroFir);
        }
        XFirOnlineValidator v = validator();
        String configured = config.getProperty("rentri.vidimazione-uri");
        URI base = configured != null ? URI.create(configured) : DEMO_VIDIMAZIONE_URI;
        String path = URLEncoder.encode(m.group(1).toUpperCase(), StandardCharsets.UTF_8) + "/"
                + Long.parseLong(m.group(2)) + "?xml=true";
        URI uri = (base.toString().endsWith("/") ? base : URI.create(base + "/")).resolve(path);
        try {
            JsonNode xml = new ObjectMapper().readTree(v.getJson(uri)).path("xml");
            if (!xml.isTextual() || xml.asText().isBlank()) {
                throw new IllegalStateException("No vidimazione XML for " + numeroFir + " from " + uri);
            }
            String s = xml.asText().strip();
            return s.startsWith("<") ? s.getBytes(StandardCharsets.UTF_8) : Base64.getMimeDecoder().decode(s);
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
    }

    static synchronized XFirOnlineValidator validator() {
        if (validator == null) {
            String p12 = required("rentri.p12");
            Properties p = config;
            char[] password = required(p, "rentri.p12.password").toCharArray();
            try (InputStream in = open(p12)) {
                XFirOnlineValidator.Builder b = XFirOnlineValidator.fromPkcs12(in, password);
                if (p.getProperty("rentri.base-uri") != null) {
                    b.baseUri(URI.create(p.getProperty("rentri.base-uri")));
                }
                if (p.getProperty("rentri.audience") != null) {
                    b.audience(p.getProperty("rentri.audience"));
                }
                if (p.getProperty("rentri.issuer") != null) {
                    b.issuer(p.getProperty("rentri.issuer"));
                }
                validator = b.build();
            } catch (IOException e) {
                throw new UncheckedIOException(e);
            }
        }
        return validator;
    }

    /**
     * Validates the xFIR with RENTRI and asserts that it is fully valid, except for the signing certificates
     * (issued by the self-signed test CA, hence not recognized by RENTRI).
     */
    static XFirOnlineValidationReport assertValidExceptCertificates(byte[] xfir) {
        XFirOnlineValidationReport r = validator().validate(xfir);
        assertFalse(r.getChecks().isEmpty(), r::getRawJson);
        assertTrue(r.isValidIgnoring(OnlineValidation::isUntrustedCertificate), r::toString);
        return r;
    }

    static boolean isUntrustedCertificate(XFirOnlineValidationReport.Check c) {
        return c.category() == XFirOnlineValidationReport.Category.FIRME
                && c.is(XFirOnlineValidationReport.CHECK_SIGNING_CERTIFICATE);
    }

    private static String required(Properties p, String key) {
        String v = p.getProperty(key);
        if (v == null || v.isBlank()) {
            throw new IllegalStateException("Missing '" + key + "' in " + CONFIG + " or system properties");
        }
        return v;
    }

    private static InputStream open(String location) throws IOException {
        InputStream in = OnlineValidation.class.getResourceAsStream(location.startsWith("/") ? location : "/" + location);
        return in != null ? in : Files.newInputStream(Path.of(location));
    }
}
