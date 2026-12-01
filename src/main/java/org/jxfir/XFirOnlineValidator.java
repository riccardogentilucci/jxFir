package org.jxfir;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.ObjectNode;

import javax.security.auth.x500.X500Principal;
import java.io.IOException;
import java.io.InputStream;
import java.io.UncheckedIOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.KeyStore;
import java.security.MessageDigest;
import java.security.PrivateKey;
import java.security.Signature;
import java.security.cert.X509Certificate;
import java.security.interfaces.ECPrivateKey;
import java.security.interfaces.RSAPrivateKey;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Base64;
import java.util.Collections;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.UUID;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Online validation of xFIR files with the RENTRI API
 * <a href="https://demoapi.rentri.gov.it/docs?api=formulari&v=v1.0#/paths/xfir-valida/post">
 * {@code POST /formulari/v1.0/xfir/valida}</a>.
 *
 * <p>The request is authenticated with the AgID patterns ID_AUTH_REST_02 ({@code Authorization: Bearer} JWT) and
 * INTEGRITY_REST_01 ({@code Agid-JWT-Signature} JWT with the body digest), signed with a certificate recognized by
 * RENTRI (e.g. the "certificato di dominio RENTRI" PKCS#12). The validation is asynchronous: {@link #validate(byte[])}
 * submits the file and polls the transaction status until the result is available.</p>
 *
 * <pre>{@code
 * XFirOnlineValidator v = XFirOnlineValidator.fromPkcs12(Path.of("interop.p12"), password).build(); // demo env.
 * XFirOnlineValidationReport r = v.validate(fir.toByteArray());
 * }</pre>
 */
public final class XFirOnlineValidator {

    public static final URI DEMO_BASE_URI = URI.create("https://demoapi.rentri.gov.it/formulari/v1.0/");
    public static final URI PRODUCTION_BASE_URI = URI.create("https://api.rentri.gov.it/formulari/v1.0/");
    public static final String DEMO_AUDIENCE = "rentrigov.demo.api";
    public static final String PRODUCTION_AUDIENCE = "rentrigov.api";

    private static final String CONTENT_TYPE = "application/json";
    private static final ObjectMapper JSON = new ObjectMapper();
    private static final Base64.Encoder B64URL = Base64.getUrlEncoder().withoutPadding();
    private static final Pattern ISSUER_ID = Pattern.compile("^(?:[A-Z]{2,3}:)?(?:[A-Z]{2,5}-)?(.+)$");

    private final URI baseUri;
    private final String audience;
    private final String issuer;
    private final PrivateKey key;
    private final X509Certificate certificate;
    private final HttpClient http;
    private final Duration pollInterval;
    private final Duration timeout;
    private final Duration tokenValidity;

    private XFirOnlineValidator(Builder b) {
        this.baseUri = b.baseUri.toString().endsWith("/") ? b.baseUri : URI.create(b.baseUri + "/");
        this.audience = b.audience;
        this.key = b.key;
        this.certificate = b.certificate;
        this.issuer = b.issuer != null ? b.issuer : issuerOf(b.certificate);
        this.http = b.httpClient != null ? b.httpClient
                : HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(30)).followRedirects(HttpClient.Redirect.NEVER).build();
        this.pollInterval = b.pollInterval;
        this.timeout = b.timeout;
        this.tokenValidity = b.tokenValidity;
    }

    /** A builder using the given RENTRI-recognized key and certificate (demo environment by default). */
    public static Builder builder(PrivateKey key, X509Certificate certificate) {
        return new Builder(key, certificate);
    }

    /** A builder using the first key entry of a PKCS#12 file. */
    public static Builder fromPkcs12(Path p12, char[] password) throws IOException {
        try (InputStream in = Files.newInputStream(p12)) {
            return fromPkcs12(in, password);
        }
    }

    /** A builder using the first key entry of a PKCS#12 stream. */
    public static Builder fromPkcs12(InputStream p12, char[] password) throws IOException {
        try {
            KeyStore ks = KeyStore.getInstance("PKCS12");
            ks.load(p12, password);
            for (String alias : Collections.list(ks.aliases())) {
                if (ks.isKeyEntry(alias)) {
                    return builder((PrivateKey) ks.getKey(alias, password), (X509Certificate) ks.getCertificate(alias));
                }
            }
            throw new XFirException("No private key entry in the PKCS#12 file");
        } catch (GeneralSecurityException e) {
            throw new XFirException("Cannot read the PKCS#12 file: " + e.getMessage(), e);
        }
    }

    /** The JWT issuer ({@code iss}): the identifier the certificate is issued to. */
    public String getIssuer() {
        return issuer;
    }

    /** Validates an xFIR file. */
    public XFirOnlineValidationReport validate(Path xfir) throws IOException {
        return validate(Files.readAllBytes(xfir));
    }

    /** Validates an in-memory container. */
    public XFirOnlineValidationReport validate(XFirContainer container) {
        return validate(container.toByteArray());
    }

    /** Submits the xFIR and waits for the validation result (up to the configured timeout). */
    public XFirOnlineValidationReport validate(byte[] xfir) {
        String id = submit(xfir);
        Instant deadline = Instant.now().plus(timeout);
        while (true) {
            Optional<XFirOnlineValidationReport> r = getResult(id);
            if (r.isPresent()) {
                return r.get();
            }
            if (Instant.now().isAfter(deadline)) {
                throw new XFirException("Timeout waiting for the RENTRI validation result, transaction " + id);
            }
            try {
                Thread.sleep(pollInterval.toMillis());
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                throw new XFirException("Interrupted waiting for the RENTRI validation result", e);
            }
        }
    }

    /** Submits the xFIR for validation and returns the RENTRI transaction id ({@code transazione_id}). */
    public String submit(byte[] xfir) {
        Objects.requireNonNull(xfir, "xfir");
        if (xfir.length > XFirNames.MAX_XFIR_SIZE) {
            throw new XFirException("The xFIR exceeds the maximum size of 3 MB (" + xfir.length + " bytes)");
        }
        byte[] body = toJson(JSON.createObjectNode().put("xfir", Base64.getEncoder().encodeToString(xfir)));
        String digest = "SHA-256=" + Base64.getEncoder().encodeToString(sha256(body));
        ArrayNode signedHeaders = JSON.createArrayNode();
        signedHeaders.addObject().put("digest", digest);
        signedHeaders.addObject().put("content-type", CONTENT_TYPE);

        HttpRequest req = HttpRequest.newBuilder(baseUri.resolve("xfir/valida"))
                .timeout(Duration.ofMinutes(2))
                .header("Authorization", "Bearer " + jwt(null))
                .header("Agid-JWT-Signature", jwt(signedHeaders))
                .header("Digest", digest)
                .header("Content-Type", CONTENT_TYPE)
                .header("Accept", "application/json")
                .POST(HttpRequest.BodyPublishers.ofByteArray(body))
                .build();
        HttpResponse<String> res = send(req);
        if (res.statusCode() != 202) {
            throw httpError("xfir/valida", res);
        }
        String id = parse(res.body()).path("transazione_id").asText(null);
        if (id == null || id.isEmpty()) {
            throw new XFirException("RENTRI did not return a transaction id: " + res.body());
        }
        return id;
    }

    /** The result of a submitted validation, empty if RENTRI has not completed it yet. */
    public Optional<XFirOnlineValidationReport> getResult(String transactionId) {
        HttpResponse<String> status = send(get(transactionId + "/status"));
        if (status.statusCode() == 200) {
            return Optional.empty();
        }
        if (status.statusCode() != 303) {
            throw httpError(transactionId + "/status", status);
        }
        HttpResponse<String> res = send(get(transactionId + "/result"));
        if (res.statusCode() != 200) {
            throw httpError(transactionId + "/result", res);
        }
        return Optional.of(toReport(transactionId, res.body()));
    }

    static XFirOnlineValidationReport toReport(String transactionId, String json) {
        JsonNode root = parse(json);
        JsonNode esito = root.path("esito");
        JsonNode result = esito.has("result") ? esito.path("result") : esito;
        List<XFirOnlineValidationReport.Check> checks = new ArrayList<>();
        for (XFirOnlineValidationReport.Category c : XFirOnlineValidationReport.Category.values()) {
            String field = switch (c) {
                case FORMATO -> "formato";
                case SCHEMA -> "schema";
                case FIRME -> "firme";
                case VIDIMAZIONE -> "vidimazione";
            };
            for (JsonNode n : result.path(field)) {
                checks.add(new XFirOnlineValidationReport.Check(c, text(n, "codice"),
                        XFirOnlineValidationReport.Outcome.parse(text(n, "esito")), text(n, "dettaglio"), text(n, "nome_file")));
            }
        }
        List<XFirOnlineValidationReport.Message> messages = new ArrayList<>();
        for (JsonNode n : root.path("validazione")) {
            List<String> params = new ArrayList<>();
            n.path("parametri").forEach(p -> params.add(p.isValueNode() ? p.asText() : p.toString()));
            messages.add(new XFirOnlineValidationReport.Message(text(n, "tipo"), text(n, "codice_messaggio"),
                    text(n, "campo"), params));
        }
        return new XFirOnlineValidationReport(
                Optional.ofNullable(text(root, "transazione_id")).orElse(transactionId),
                root.path("errore").asBoolean(false), bool(result, "valido"),
                bool(result, "formulario_presente_in_rentri"), bool(result, "formulario_aggiornato_in_rentri"),
                checks, messages, json);
    }

    // ---- HTTP

    /** An authenticated GET of any RENTRI API resource (same certificate and audience), returning the JSON body. */
    String getJson(URI uri) {
        HttpResponse<String> res = send(get(uri));
        if (res.statusCode() != 200) {
            throw httpError("GET " + uri, res);
        }
        return res.body();
    }

    private HttpRequest get(String path) {
        return get(baseUri.resolve(path));
    }

    private HttpRequest get(URI uri) {
        return HttpRequest.newBuilder(uri)
                .timeout(Duration.ofMinutes(1))
                .header("Authorization", "Bearer " + jwt(null))
                .header("Accept", "application/json")
                .GET().build();
    }

    private HttpResponse<String> send(HttpRequest req) {
        try {
            return http.send(req, HttpResponse.BodyHandlers.ofString(StandardCharsets.UTF_8));
        } catch (IOException e) {
            throw new XFirException("RENTRI request failed: " + req.uri() + ": " + e.getMessage(), e);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new XFirException("Interrupted RENTRI request: " + req.uri(), e);
        }
    }

    private static XFirException httpError(String operation, HttpResponse<String> res) {
        return new XFirException("RENTRI " + operation + " failed with HTTP " + res.statusCode()
                + (res.body() == null || res.body().isEmpty() ? "" : ": " + res.body()));
    }

    // ---- JWT (ID_AUTH_REST_02 / INTEGRITY_REST_01)

    private String jwt(ArrayNode signedHeaders) {
        try {
            boolean ec = key instanceof ECPrivateKey || "EC".equals(key.getAlgorithm());
            String alg = ec ? "ES256" : "RS256";
            ObjectNode header = JSON.createObjectNode().put("alg", alg).put("typ", "JWT");
            header.putArray("x5c").add(Base64.getEncoder().encodeToString(certificate.getEncoded()));
            long now = Instant.now().getEpochSecond();
            ObjectNode payload = JSON.createObjectNode()
                    .put("jti", UUID.randomUUID().toString())
                    .put("aud", audience)
                    .put("iss", issuer)
                    .put("iat", now)
                    .put("nbf", now)
                    .put("exp", now + tokenValidity.toSeconds());
            if (signedHeaders != null) {
                payload.set("signed_headers", signedHeaders);
            }
            String signingInput = B64URL.encodeToString(toJson(header)) + "." + B64URL.encodeToString(toJson(payload));
            Signature s = Signature.getInstance(ec ? "SHA256withECDSAinP1363Format" : "SHA256withRSA");
            s.initSign(key);
            s.update(signingInput.getBytes(StandardCharsets.US_ASCII));
            return signingInput + "." + B64URL.encodeToString(s.sign());
        } catch (GeneralSecurityException e) {
            throw new XFirException("Cannot sign the RENTRI JWT: " + e.getMessage(), e);
        }
    }

    /**
     * The identifier the certificate is issued to: organizationIdentifier (e.g. {@code CF:IT-03991350376}),
     * serialNumber (e.g. {@code TINIT-RSSMRA80A01H501U}) or, as a fallback, the common name.
     */
    static String issuerOf(X509Certificate cert) {
        String dn = cert.getSubjectX500Principal().getName(X500Principal.RFC2253,
                Map.of("2.5.4.97", "ORGID", "2.5.4.5", "SERIALNUMBER"));
        for (String attr : List.of("ORGID", "SERIALNUMBER", "CN")) {
            String v = rdnValue(dn, attr);
            if (v != null && !v.isEmpty()) {
                Matcher m = ISSUER_ID.matcher(v);
                return attr.equals("CN") || !m.matches() ? v : m.group(1);
            }
        }
        throw new XFirException("Cannot determine the JWT issuer from " + dn + ", set it explicitly");
    }

    private static String rdnValue(String dn, String attr) {
        try {
            for (javax.naming.ldap.Rdn rdn : new javax.naming.ldap.LdapName(dn).getRdns()) {
                if (rdn.getType().equalsIgnoreCase(attr)) {
                    Object v = rdn.getValue();
                    return v instanceof byte[] b ? derString(b) : String.valueOf(v);
                }
            }
            return null;
        } catch (javax.naming.InvalidNameException e) {
            return null;
        }
    }

    /** Decodes a DER string (short or long form length). */
    private static String derString(byte[] der) {
        int i = 1;
        int len = der[i++] & 0xff;
        if (len > 0x7f) {
            int n = len & 0x7f;
            len = 0;
            for (int k = 0; k < n; k++) {
                len = (len << 8) | (der[i++] & 0xff);
            }
        }
        return new String(der, i, len, StandardCharsets.UTF_8);
    }

    // ---- utils

    private static byte[] toJson(JsonNode n) {
        try {
            return JSON.writeValueAsBytes(n);
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
    }

    private static JsonNode parse(String json) {
        try {
            return JSON.readTree(json == null ? "{}" : json);
        } catch (IOException e) {
            throw new XFirException("Invalid JSON from RENTRI: " + json, e);
        }
    }

    private static String text(JsonNode n, String field) {
        JsonNode v = n.get(field);
        return v == null || v.isNull() ? null : v.asText();
    }

    private static Boolean bool(JsonNode n, String field) {
        JsonNode v = n.get(field);
        return v == null || v.isNull() ? null : v.asBoolean();
    }

    private static byte[] sha256(byte[] data) {
        try {
            return MessageDigest.getInstance("SHA-256").digest(data);
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException(e);
        }
    }

    /** Configures an {@link XFirOnlineValidator}. */
    public static final class Builder {
        private final PrivateKey key;
        private final X509Certificate certificate;
        private URI baseUri = DEMO_BASE_URI;
        private String audience = DEMO_AUDIENCE;
        private String issuer;
        private HttpClient httpClient;
        private Duration pollInterval = Duration.ofSeconds(1);
        private Duration timeout = Duration.ofMinutes(2);
        private Duration tokenValidity = Duration.ofMinutes(5);

        private Builder(PrivateKey key, X509Certificate certificate) {
            this.key = Objects.requireNonNull(key, "key");
            this.certificate = Objects.requireNonNull(certificate, "certificate");
            if (!(key instanceof ECPrivateKey || key instanceof RSAPrivateKey
                    || "EC".equals(key.getAlgorithm()) || "RSA".equals(key.getAlgorithm()))) {
                throw new IllegalArgumentException("Only EC (ES256) and RSA (RS256) keys are supported");
            }
        }

        /** Uses the RENTRI production environment. */
        public Builder production() {
            this.baseUri = PRODUCTION_BASE_URI;
            this.audience = PRODUCTION_AUDIENCE;
            return this;
        }

        /** Base URI of the formulari API, e.g. {@link #DEMO_BASE_URI}. */
        public Builder baseUri(URI baseUri) {
            this.baseUri = Objects.requireNonNull(baseUri);
            return this;
        }

        /** JWT audience ({@code aud}), e.g. {@link #DEMO_AUDIENCE}. */
        public Builder audience(String audience) {
            this.audience = Objects.requireNonNull(audience);
            return this;
        }

        /** JWT issuer ({@code iss}); by default derived from the certificate subject. */
        public Builder issuer(String issuer) {
            this.issuer = issuer;
            return this;
        }

        public Builder httpClient(HttpClient httpClient) {
            this.httpClient = httpClient;
            return this;
        }

        /** Delay between two status requests (default 1 s). */
        public Builder pollInterval(Duration pollInterval) {
            this.pollInterval = Objects.requireNonNull(pollInterval);
            return this;
        }

        /** Maximum time to wait for the validation result (default 2 min). */
        public Builder timeout(Duration timeout) {
            this.timeout = Objects.requireNonNull(timeout);
            return this;
        }

        /** Validity of the JWTs (default 5 min). */
        public Builder tokenValidity(Duration tokenValidity) {
            this.tokenValidity = Objects.requireNonNull(tokenValidity);
            return this;
        }

        public XFirOnlineValidator build() {
            return new XFirOnlineValidator(this);
        }
    }

    @Override
    public String toString() {
        return "XFirOnlineValidator{" + baseUri + ", iss=" + issuer + ", cert serial="
                + HexFormat.of().formatHex(certificate.getSerialNumber().toByteArray()) + "}";
    }
}
