package org.jxfir;

import eu.europa.esig.dss.model.SignatureValue;
import eu.europa.esig.dss.model.x509.CertificateToken;
import org.jxfir.model.Accettazione;
import org.jxfir.model.AnnotazioneAggiuntiva;
import org.jxfir.model.DatiPartenza;
import org.jxfir.model.enums.TipoAccettazione;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.w3c.dom.Document;
import org.w3c.dom.Element;
import org.w3c.dom.NodeList;

import javax.xml.datatype.DatatypeFactory;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.Signature;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.zip.ZipEntry;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class XFirContainerTest {

    static TestPki pki;
    static TestPki.Signer produttore;
    static TestPki.Signer trasportatore;
    static TestPki.Signer destinatario;

    @BeforeAll
    static void setUp() throws Exception {
        pki = new TestPki();
        produttore = pki.signer("Produttore", "PRDMRA80A01H501U", false);
        trasportatore = pki.signer("Trasportatore", "TRSMRA80A01H501U", true);
        destinatario = pki.signer("Destinatario", "DSTMRA80A01H501U", false);
    }

    private static XFirContainer newFir() {
        return XFirContainer.create(Samples.vidimazione(), Samples.qrCode(), "jxFir", "1.0");
    }

    private static XFirValidator validator() {
        return new XFirValidator().withTrustedCertificates(List.of(pki.caToken()));
    }

    @Test
    void fullLifecycle() throws Exception {
        // 1. producer: partenza + first transport, signed by producer and transporter
        XFirContainer fir = newFir();
        assertEquals(Samples.NUMERO_FIR, fir.getNumeroFir());
        assertEquals("partenza.xml", fir.addDataFile(XFirFileType.PARTENZA, Samples.partenza()));
        assertEquals("trasporto001.xml", fir.addDataFile(XFirFileType.TRASPORTO, Samples.trasporto(1)));
        fir.addAttachment("analisi.pdf", Samples.pdf(2000));
        fir.signAsProduttore(produttore.token(), produttore.key());
        byte[] step1 = fir.toByteArray();

        XFirContainer t = XFirContainer.open(step1);
        t.signAsTrasportatore(1, trasportatore.token(), trasportatore.key());
        byte[] step2 = t.toByteArray();

        XFirValidationReport r2 = validator().validate(step2);
        assertTrue(r2.isValid(true), r2::toString);
        assertTrue(r2.getWarnings().isEmpty(), r2::toString);
        assertEquals(2, r2.getSignatures().size());
        OnlineValidation.assertValidExceptCertificates(step2);

        // 2. an annotation added during transport
        XFirContainer a = XFirContainer.open(step2);
        AnnotazioneAggiuntiva ann = new AnnotazioneAggiuntiva();
        ann.setCodiceFiscaleDitta("11111111111");
        ann.setAnnotazione("Sosta per traffico");
        String annName = a.addAnnotazione(ann);
        assertEquals("annotazione001.xml", annName);
        assertEquals(List.of(annName), a.getUnsignedDataFileNames());
        assertEquals("signatures-annotazione001.xml", a.signFor(annName, trasportatore.token(), trasportatore.key()));
        byte[] step3 = a.toByteArray();

        // 3. acceptance by the destination plant
        XFirContainer d = XFirContainer.open(step3);
        Accettazione acc = new Accettazione();
        acc.setTipoAccettazione(TipoAccettazione.A);
        acc.setDataOraArrivo(DatatypeFactory.newInstance().newXMLGregorianCalendar("2025-01-16T15:00:00Z"));
        String accName = d.addAccettazione(acc);
        d.signFor(accName, destinatario.token(), destinatario.key());
        Path file = Files.createTempFile("fir", XFirNames.FILE_EXTENSION);
        try {
            d.save(file);
            XFirValidationReport report = validator().validate(file);
            assertTrue(report.isValid(true), report::toString);
            assertTrue(report.getWarnings().isEmpty(), report::toString);
            assertEquals(4, report.getSignatures().size());
            for (XFirSignatureInfo s : report.getSignatures()) {
                assertTrue(s.intact() && s.valid() && s.trustedChain(), s.toString());
                assertEquals("XAdES-BASELINE-B", s.format());
            }
            assertEquals(List.of("partenza.xml", "trasporto001.xml"),
                    report.getSignature(XFirNames.SIGNATURE_PRODUTTORE).orElseThrow().coveredFiles());
            assertEquals(List.of("partenza.xml", "trasporto001.xml", "annotazione001.xml", "accettazione.xml"),
                    report.getSignature("signatures-accettazione.xml").orElseThrow().coveredFiles());
            assertEquals("Destinatario", report.getSignature("signatures-accettazione.xml").orElseThrow().signedBy());
            OnlineValidation.assertValidExceptCertificates(Files.readAllBytes(file));

            // the original entries and signatures are untouched
            XFirContainer reopened = XFirContainer.open(file);
            XFirContainer first = XFirContainer.open(step2);
            for (String n : first.getEntryNames()) {
                if (!n.equals(XFirNames.MANIFEST)) {
                    assertArrayEquals(first.getEntry(n), reopened.getEntry(n), n);
                }
            }
            DatiPartenza p = reopened.getPartenza().orElseThrow();
            assertEquals(Samples.NUMERO_FIR, p.getNumeroFIR());
            assertEquals("jxFir", reopened.getMetadati().getAutore().getIdSoftware());
            assertEquals(List.of("analisi.pdf"), reopened.getAttachmentNames());
        } finally {
            Files.deleteIfExists(file);
        }
    }

    @Test
    void containerStructure() {
        XFirContainer fir = newFir();
        fir.addDataFile(XFirFileType.PARTENZA, Samples.partenza());
        fir.signAsProduttore(produttore.token(), produttore.key());
        byte[] zip = fir.toByteArray();

        XFirZip.FirstEntryInfo first = XFirZip.firstEntry(zip);
        assertTrue(first.startsWithPk34());
        assertEquals("mimetype", first.name());
        assertEquals(ZipEntry.STORED, first.method());
        assertEquals(0, first.extraLength());

        Map<String, XFirZip.Entry> entries = XFirZip.read(zip);
        assertEquals(List.of("mimetype", "RRTPC 000068 YP.xml", "RRTPC 000068 YP.cbor", "metadati.xml", "partenza.xml",
                "META-INF/manifest.xml", "META-INF/signatures-produttore.xml"), new ArrayList<>(entries.keySet()));
        assertEquals(XFirNames.MIMETYPE_ASIC_E, new String(entries.get("mimetype").data(), StandardCharsets.US_ASCII));

        Document manifest = XFirXml.parse(entries.get(XFirNames.MANIFEST).data());
        NodeList fe = manifest.getElementsByTagNameNS("urn:oasis:names:tc:opendocument:xmlns:manifest:1.0", "file-entry");
        Map<String, String> listed = new LinkedHashMap<>();
        for (int i = 0; i < fe.getLength(); i++) {
            Element e = (Element) fe.item(i);
            listed.put(e.getAttribute("manifest:full-path"), e.getAttribute("manifest:media-type"));
        }
        assertEquals(Map.of("/", XFirNames.MIMETYPE_ASIC_E, "RRTPC 000068 YP.xml", "text/xml",
                "RRTPC 000068 YP.cbor", "application/cbor", "metadati.xml", "text/xml", "partenza.xml", "text/xml"), listed);

        // signature file layout required by the specification
        Document sig = XFirXml.parse(entries.get("META-INF/signatures-produttore.xml").data());
        Element root = sig.getDocumentElement();
        assertEquals("http://uri.etsi.org/02918/v1.2.1#", root.getNamespaceURI());
        assertEquals("XAdESSignatures", root.getLocalName());
        assertEquals(1, sig.getElementsByTagNameNS(XFirContainer.DS_NAMESPACE, "Signature").getLength());
        Element ref = (Element) sig.getElementsByTagNameNS(XFirContainer.DS_NAMESPACE, "Reference").item(0);
        assertEquals("partenza.xml", ref.getAttribute("URI"));
        assertEquals(0, ref.getElementsByTagNameNS(XFirContainer.DS_NAMESPACE, "Transforms").getLength());
        Element c14n = (Element) sig.getElementsByTagNameNS(XFirContainer.DS_NAMESPACE, "CanonicalizationMethod").item(0);
        assertEquals("http://www.w3.org/2001/10/xml-exc-c14n#", c14n.getAttribute("Algorithm"));
        Element sm = (Element) sig.getElementsByTagNameNS(XFirContainer.DS_NAMESPACE, "SignatureMethod").item(0);
        assertEquals("http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256", sm.getAttribute("Algorithm"));
        String sigText = new String(entries.get("META-INF/signatures-produttore.xml").data(), StandardCharsets.UTF_8);
        assertTrue(sigText.matches("(?s).*<ds:KeyInfo Id=\"([^\"]+)\".*")
                && sigText.contains("URI=\"#" + sigText.replaceFirst("(?s).*<ds:KeyInfo Id=\"([^\"]+)\".*", "$1") + "\""),
                "KeyInfo must be signed");
        OnlineValidation.assertValidExceptCertificates(zip);
    }

    @Test
    void twoStepExternalSigning() throws Exception {
        XFirContainer fir = newFir();
        fir.addDataFile(XFirFileType.PARTENZA, Samples.partenza());
        fir.addDataFile(XFirFileType.TRASPORTO, Samples.trasporto(1));

        List<CertificateToken> chain = List.of(trasportatore.key().getCertificateChain());
        XFirSignatureRequest req = fir.prepareSignature(XFirNames.SIGNATURE_PRODUTTORE_TRASPORTATORE,
                trasportatore.key().getCertificate(), chain);
        assertEquals(List.of("partenza.xml", "trasporto001.xml"), req.getCoveredFileNames());

        // external signer (e.g. remote signature service): plain JCA here
        Signature jca = Signature.getInstance(req.getSignatureAlgorithm().getJCEId());
        jca.initSign(trasportatore.privateKey());
        jca.update(req.getDataToSign().getBytes());
        fir.addSignature(req, new SignatureValue(req.getSignatureAlgorithm(), jca.sign()));

        XFirValidationReport report = validator().validate(fir);
        assertTrue(report.isValid(true), report::toString);
        assertEquals(XFirNames.SIGNATURE_PRODUTTORE_TRASPORTATORE, report.getSignatures().get(0).fileName());
        OnlineValidation.assertValidExceptCertificates(fir.toByteArray());
    }

    @Test
    void wrongSignatureValueIsRejected() throws Exception {
        XFirContainer fir = newFir();
        fir.addDataFile(XFirFileType.PARTENZA, Samples.partenza());
        XFirSignatureRequest req = fir.prepareSignature(XFirNames.SIGNATURE_PRODUTTORE,
                produttore.key().getCertificate(), List.of());
        // signed with another key
        SignatureValue wrong = destinatario.token().sign(req.getDataToSign(), req.getSignatureAlgorithm(), destinatario.key());
        assertThrows(XFirException.class, () -> fir.addSignature(req, wrong));
        assertTrue(fir.getSignatureFileNames().isEmpty());
    }

    @Test
    void preparedSignatureBecomesStaleWhenDataFilesChange() {
        XFirContainer fir = newFir();
        fir.addDataFile(XFirFileType.PARTENZA, Samples.partenza());
        XFirSignatureRequest req = fir.prepareSignature(XFirNames.SIGNATURE_PRODUTTORE,
                produttore.key().getCertificate(), List.of());
        SignatureValue v = produttore.token().sign(req.getDataToSign(), req.getSignatureAlgorithm(), produttore.key());
        fir.addDataFile(XFirFileType.TRASPORTO, Samples.trasporto(1));
        assertThrows(XFirException.class, () -> fir.addSignature(req, v));
    }

    @Test
    void invalidDataIsRejected() {
        XFirContainer fir = newFir();
        // not XSD-valid
        assertThrows(XFirException.class, () -> fir.addDataFile(XFirFileType.PARTENZA,
                "<fir:DatiPartenza xmlns:fir=\"urn:it:rentri:formulari:1.0\"/>".getBytes(StandardCharsets.UTF_8)));
        // wrong root element for the file type
        assertThrows(XFirException.class, () -> fir.addDataFile("partenza.xml", Samples.trasporto(1)));
        // partenza needed first
        assertThrows(XFirException.class, () -> fir.addDataFile(XFirFileType.TRASPORTO, Samples.trasporto(1)));
        // NumeroFIR different from the vidimazione
        assertThrows(XFirException.class, () -> fir.addDataFile(XFirFileType.PARTENZA, Samples.partenza("BBBBC 000001 XX")));
        // same number with different separators is accepted
        fir.addDataFile(XFirFileType.PARTENZA, Samples.partenza("RRTPC-000068-YP"));
        // duplicate single-instance file
        assertThrows(XFirException.class, () -> fir.addDataFile(XFirFileType.PARTENZA, Samples.partenza()));
        // unknown transporter
        assertThrows(XFirException.class, () -> fir.addDataFile(XFirFileType.TRASPORTO, Samples.trasporto(7)));
        // bad file name
        assertThrows(IllegalArgumentException.class, () -> fir.addDataFile("trasporto1.xml", Samples.trasporto(1)));
    }

    @Test
    void signatureRules() {
        XFirContainer fir = newFir();
        assertThrows(XFirException.class, () -> fir.signAsProduttore(produttore.token(), produttore.key()), "nothing to sign");
        fir.addDataFile(XFirFileType.PARTENZA, Samples.partenza());
        assertThrows(IllegalArgumentException.class, () -> fir.sign("firma.xml", produttore.token(), produttore.key()));
        fir.signAsProduttore(produttore.token(), produttore.key());
        assertThrows(XFirException.class, () -> fir.signAsProduttore(produttore.token(), produttore.key()), "duplicate");
        assertThrows(XFirException.class, () -> fir.removeUnsignedDataFile("partenza.xml"));
        fir.addDataFile(XFirFileType.TRASPORTO, Samples.trasporto(1));
        fir.removeUnsignedDataFile("trasporto001.xml");
        assertEquals(List.of("partenza.xml"), fir.getDataFileNames());
    }

    @Test
    void attachmentRules() {
        XFirContainer fir = newFir();
        assertThrows(XFirException.class, () -> fir.addAttachment("big.pdf", Samples.pdf((int) XFirNames.MAX_ATTACHMENT_SIZE + 1)));
        assertThrows(XFirException.class, () -> fir.addAttachment("fake.pdf", new byte[]{1, 2, 3, 4, 5, 6}));
        assertThrows(IllegalArgumentException.class, () -> fir.addAttachment("doc.txt", Samples.pdf(100)));
        assertThrows(IllegalArgumentException.class, () -> fir.addAttachment("../doc.pdf", Samples.pdf(100)));
        fir.addAttachment("a.pdf", Samples.pdf((int) XFirNames.MAX_ATTACHMENT_SIZE));
        fir.addAttachment("b.pdf", Samples.pdf((int) XFirNames.MAX_ATTACHMENT_SIZE));
        fir.addAttachment("c.pdf", Samples.pdf((int) XFirNames.MAX_ATTACHMENT_SIZE));
        assertThrows(XFirException.class, fir::toByteArray, "total size over 3 MB");
        fir.removeAttachment("c.pdf");
        assertNotNull(fir.toByteArray());
    }

    @Test
    void tamperingIsDetected() {
        XFirContainer fir = newFir();
        fir.addDataFile(XFirFileType.PARTENZA, Samples.partenza());
        fir.signAsProduttore(produttore.token(), produttore.key());
        Map<String, XFirZip.Entry> entries = XFirZip.read(fir.toByteArray());
        byte[] partenza = new String(entries.get("partenza.xml").data(), StandardCharsets.UTF_8)
                .replace("1250.5", "125.5").getBytes(StandardCharsets.UTF_8);
        entries.put("partenza.xml", new XFirZip.Entry("partenza.xml", partenza, 0));
        java.io.ByteArrayOutputStream out = new java.io.ByteArrayOutputStream();
        try {
            XFirZip.write(entries.values(), out);
        } catch (java.io.IOException e) {
            throw new java.io.UncheckedIOException(e);
        }
        XFirValidationReport report = validator().validate(out.toByteArray());
        assertFalse(report.isValid(), report::toString);
        assertFalse(report.getSignatures().get(0).intact());

        XFirOnlineValidationReport online = OnlineValidation.validator().validate(out.toByteArray());
        assertFalse(online.isValidIgnoring(OnlineValidation::isUntrustedCertificate), online::toString);
        assertTrue(online.getErrors().stream().anyMatch(c -> c.is("asicFirmaFile")), online::toString);
    }

    @Test
    void untrustedChainIsReportedButSignaturesAreValid() {
        XFirContainer fir = newFir();
        fir.addDataFile(XFirFileType.PARTENZA, Samples.partenza());
        fir.signAsProduttore(produttore.token(), produttore.key());
        XFirValidationReport report = new XFirValidator().validate(fir);
        assertTrue(report.isValid(), report::toString);
        assertFalse(report.isValid(true));
        assertFalse(report.getSignatures().get(0).trustedChain());
        OnlineValidation.assertValidExceptCertificates(fir.toByteArray());
    }

    @Test
    void structuralErrorsAreReported() {
        XFirValidationReport notZip = new XFirValidator().validate("hello".getBytes(StandardCharsets.UTF_8));
        assertFalse(notZip.isValid());

        XFirContainer fir = newFir();
        fir.addDataFile(XFirFileType.PARTENZA, Samples.partenza());
        XFirValidationReport unsigned = new XFirValidator().validate(fir);
        assertTrue(unsigned.isValid(), unsigned::toString);
        assertTrue(unsigned.getWarnings().stream().anyMatch(w -> w.contains("not covered")), unsigned::toString);
    }
}
