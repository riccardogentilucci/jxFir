# jxFir – Java library for RENTRI xFIR containers

A Java 17+ library to create, fill, sign and validate **xFIR** files: the digital waste identification
forms (*FIR digitale*) defined by RENTRI. See
[Guida tecnica – struttura FIR digitale](https://demoapi.rentri.gov.it/docs?page=guida-tecnica-struttura-fir-digitale)
and the [XSD schemas](https://demoapi.rentri.gov.it/docs?page=schemi-xsd).

An xFIR file is an **ASiC-E** container (ETSI EN 319 162) with detached **XAdES Baseline-B** signatures.
The library builds the container itself and uses [EU DSS](https://github.com/esig/dss) 6.x for signing
and for AdES validation.

## Build

```
mvn package
```

JAXB classes are generated from the RENTRI XSDs in `src/main/resources/org/jxfir/xsd` into the
`org.jxfir.model` package.

## Usage

### Create a container and add data files

```java
byte[] vidimazione = ...; // {NumeroFir}.xml returned by RENTRI (vidimazione)
byte[] qrCode      = ...; // {NumeroFir}.cbor

XFirContainer fir = XFirContainer.create(vidimazione, qrCode, "MY-SOFTWARE-ID", "1.0");

DatiPartenza partenza = ...;              // JAXB model (org.jxfir.model)
fir.addPartenza(partenza);                // -> "partenza.xml" (XSD-validated)
fir.addAttachment("analisi.pdf", pdfBytes);
```

Each data file is checked when it is added:

- it is validated against its XSD;
- its `NumeroFIR` must match the vidimazione;
- `partenza.xml` must already exist, except for partenza and annullamento;
- trasporto `idRef` values must point to a declared Trasportatore.

Repeatable files are numbered automatically, e.g. `trasporto001.xml`. You can also add raw XML with
`addDataFile(XFirFileType, byte[])`.

### Sign with a local token (PKCS#12, PKCS#11, MS CAPI…)

```java
try (Pkcs12SignatureToken token = new Pkcs12SignatureToken(p12, new KeyStore.PasswordProtection(pwd))) {
    DSSPrivateKeyEntry key = token.getKeys().get(0);
    fir.signAsProduttore(token, key);              // META-INF/signatures-produttore.xml
}
fir.addTrasporto(trasporto);
fir.signAsTrasportatore(1, token, key);            // META-INF/signatures-trasporto001.xml
fir.addAccettazione(accettazione);
fir.signFor("accettazione.xml", token, key);       // META-INF/signatures-accettazione.xml
fir.save(Path.of(fir.suggestedFileName()));        // "<NumeroFir>.xfir"
```

### Sign remotely (two steps)

Use this flow for remote signing services and HSMs:

```java
XFirSignatureRequest req = fir.prepareSignature("signatures-produttore.xml", signerCert, chain);
ToBeSigned tbs = req.getDataToSign();
SignatureValue value = remoteService.sign(tbs, req.getSignatureAlgorithm());
fir.addSignature(req, value);
```

`addSignature` cryptographically verifies the result before adding it. It rejects requests that went
stale because data files were added after `prepareSignature`.

### Open and validate

```java
XFirContainer fir = XFirContainer.open(Path.of("RRTPC000068YP.xfir"));
XFirValidationReport report = new XFirValidator()
        .withTrustedCertificates(trustedRoots)   // optional
        .validate(fir.toByteArray());
report.isValid();      // structure + XSD + signature integrity (certificate trust not required)
report.isValid(true);  // additionally requires a trusted certificate chain
report.getErrors(); report.getWarnings(); report.getSignatures(); report.getDssReports();
```

The validator works offline: AIA, OCSP and CRL fetching are disabled. To enable them, pass your own
DSS `CertificateVerifier` with `withCertificateVerifier`.

### Validate online with RENTRI

`XFirOnlineValidator` sends the xFIR to the RENTRI API
[`POST /formulari/v1.0/xfir/valida`](https://demoapi.rentri.gov.it/docs?api=formulari&v=v1.0#/paths/xfir-valida/post)
and polls the asynchronous transaction until the result is available. Requests are authenticated with the AgID
patterns ID_AUTH_REST_02 and INTEGRITY_REST_01 (`Authorization` and `Agid-JWT-Signature` JWTs). Sign them with a
certificate recognized by RENTRI, such as the *certificato di dominio RENTRI* (`.p12`). The demo environment is
used by default; call `.production()` on the builder for production.

```java
XFirOnlineValidator online = XFirOnlineValidator.fromPkcs12(Path.of("interop.p12"), password).build();
XFirOnlineValidationReport r = online.validate(fir.toByteArray());
r.isValid();                       // RENTRI "valido"
r.getErrors(); r.getWarnings();    // failed checks (formato, schema, firme, vidimazione)
r.isValidIgnoring(c -> c.is(XFirOnlineValidationReport.CHECK_SIGNING_CERTIFICATE)); // ignore unrecognized certificates
```

The JWT issuer (`iss`) comes from the certificate subject (organizationIdentifier, serialNumber or CN).
Use `.issuer(...)` to set it explicitly.

## Specification rules implemented

**Container layout**
- ZIP with extension `.xfir`, at most 3 MB.
- The first entry is `mimetype`: STORED, no extra field, content `application/vnd.etsi.asic-e+zip`.
- `META-INF/manifest.xml` is an ODF manifest 1.2:
  - the `/` entry comes first;
  - every root file is listed with its media type (`text/xml`, `application/cbor`, `application/pdf`);
  - signature files are not listed.

**Root files**
- `{NumeroFir}.xml` (vidimazione), `{NumeroFir}.cbor` (QR code) and `metadati.xml`
  (`Versione`, `DataCreazione`, `Autore`). None of these is ever signed.
- Data files follow the names defined by the specification. Every data file is XSD-valid.
- PDF attachments are at most 1 MB each and are never signed.

**Signature files**
- Named `signatures-produttore.xml`, `signatures-trasportoNNN.xml`,
  `signatures-produttore-trasportatore.xml`, or `signatures-{datafile}`.
- Each one is an `asic:XAdESSignatures` containing exactly one `ds:Signature`, XAdES Baseline-B, detached.

**References in each signature**
- one per data file, using the file name as URI, SHA-256, no transforms;
- the signed `KeyInfo`;
- exclusive c14n.

**Signature coverage**
- Each new signature covers **all** data XML files present when it is created.
- Existing entries are never modified.

## Dependencies

- `eu.europa.ec.joinup.sd-dss`: `dss-xades`, `dss-asic-xades`, `dss-validation`, `dss-policy-jaxb`, `dss-token` (LGPL 2.1)
- Jakarta XML Binding / GlassFish JAXB runtime
- Jackson databind (RENTRI online validation API)
- Test: JUnit 5, BouncyCastle (test PKI)

## Tests

The tests also validate the produced xFIR files online with the RENTRI demo API. They expect every check to pass
except `asicCertificatoFirma`, because the test signing certificates come from a self-signed test CA.
`src/test/resources/rentri.properties` configures the RENTRI certificate:

- `rentri.p12`: a classpath resource or file path;
- `rentri.p12.password`: its password;
- `rentri.numero-fir`: the FIR number of the test samples (e.g. `RRTPC 000068 YP`), vidimated for the operator
  `03991350376`. Its signed vidimazione XML is downloaded from the RENTRI API
  `GET /vidimazione-formulari/v1.0/{codice_blocco}/{progressivo}?xml=true`, where `codice_blocco` is the first
  alphabetic token of the number and `progressivo` the following numeric token (`RRTPC/68`);
- optional overrides: `rentri.base-uri`, `rentri.audience`, `rentri.issuer` and `rentri.vidimazione-uri`
  (default `https://demoapi.rentri.gov.it/vidimazione-formulari/v1.0/`).

You can override each key with a JVM system property, e.g. `mvn test -Drentri.p12=/path/cert.p12`.
