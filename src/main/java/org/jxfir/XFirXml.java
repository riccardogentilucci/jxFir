package org.jxfir;

import jakarta.xml.bind.JAXBContext;
import jakarta.xml.bind.JAXBElement;
import jakarta.xml.bind.JAXBException;
import jakarta.xml.bind.Marshaller;
import jakarta.xml.bind.Unmarshaller;
import org.jxfir.model.AnnotazioneAggiuntiva;
import org.jxfir.model.Annullamento;
import org.jxfir.model.Accettazione;
import org.jxfir.model.DatiPartenza;
import org.jxfir.model.DestinatarioSuccessivo;
import org.jxfir.model.Metadati;
import org.jxfir.model.SostaTecnica;
import org.jxfir.model.TrasbordoParziale;
import org.jxfir.model.TrasbordoTotale;
import org.jxfir.model.Trasporto;
import org.w3c.dom.Document;
import org.xml.sax.ErrorHandler;
import org.xml.sax.SAXException;
import org.xml.sax.SAXParseException;

import javax.xml.XMLConstants;
import javax.xml.namespace.QName;
import javax.xml.parsers.DocumentBuilder;
import javax.xml.parsers.DocumentBuilderFactory;
import javax.xml.parsers.ParserConfigurationException;
import javax.xml.transform.stream.StreamSource;
import javax.xml.validation.Schema;
import javax.xml.validation.SchemaFactory;
import javax.xml.validation.Validator;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.net.URL;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;

/**
 * XML utilities: JAXB (un)marshalling of the RENTRI formulario model and validation against the RENTRI XSD.
 */
public final class XFirXml {

    /** Classpath location of the main RENTRI formulario schema (imports enum and common schemas). */
    public static final String SCHEMA_RESOURCE = "/org/jxfir/xsd/rentri-formulario-1.0.xsd";

    private static final String NS_ENUM = "urn:it:rentri:enum:1.0";
    private static final String NS_COMMON = "urn:it:rentri:common:1.0";

    private static volatile JAXBContext context;
    private static volatile Schema schema;

    private XFirXml() {
    }

    /** Java model class used for the given data file type. */
    public static Class<?> modelClass(XFirFileType type) {
        return switch (type) {
            case PARTENZA -> DatiPartenza.class;
            case TRASPORTO -> Trasporto.class;
            case ACCETTAZIONE, ACCETTAZIONE_SUCCESSIVA -> Accettazione.class;
            case SOSTA_TECNICA -> SostaTecnica.class;
            case TRASBORDO_PARZIALE -> TrasbordoParziale.class;
            case ANNOTAZIONE -> AnnotazioneAggiuntiva.class;
            case DESTINATARIO_SUCCESSIVO -> DestinatarioSuccessivo.class;
            case TRASBORDO_TOTALE -> TrasbordoTotale.class;
            case ANNULLAMENTO -> Annullamento.class;
        };
    }

    /** Shared JAXB context of the {@code org.jxfir.model} package. */
    public static JAXBContext context() {
        JAXBContext c = context;
        if (c == null) {
            synchronized (XFirXml.class) {
                c = context;
                if (c == null) {
                    try {
                        c = JAXBContext.newInstance(org.jxfir.model.ObjectFactory.class);
                    } catch (JAXBException e) {
                        throw new XFirException("Cannot create JAXB context", e);
                    }
                    context = c;
                }
            }
        }
        return c;
    }

    /** Compiled RENTRI formulario schema (thread-safe). */
    public static Schema schema() {
        Schema s = schema;
        if (s == null) {
            synchronized (XFirXml.class) {
                s = schema;
                if (s == null) {
                    URL url = XFirXml.class.getResource(SCHEMA_RESOURCE);
                    if (url == null) {
                        throw new XFirException("Schema resource not found: " + SCHEMA_RESOURCE);
                    }
                    try {
                        SchemaFactory sf = SchemaFactory.newInstance(XMLConstants.W3C_XML_SCHEMA_NS_URI);
                        sf.setFeature(XMLConstants.FEATURE_SECURE_PROCESSING, true);
                        sf.setProperty(XMLConstants.ACCESS_EXTERNAL_DTD, "");
                        sf.setProperty(XMLConstants.ACCESS_EXTERNAL_SCHEMA, "file,jar,jrt");
                        s = sf.newSchema(url);
                    } catch (SAXException e) {
                        throw new XFirException("Cannot load RENTRI schema", e);
                    }
                    schema = s;
                }
            }
        }
        return s;
    }

    /**
     * Validates an XML document against the RENTRI formulario schema.
     *
     * @return the list of validation errors (empty if valid)
     */
    public static List<String> validate(byte[] xml) {
        List<String> errors = new ArrayList<>();
        Validator v = schema().newValidator();
        try {
            v.setProperty(XMLConstants.ACCESS_EXTERNAL_DTD, "");
            v.setProperty(XMLConstants.ACCESS_EXTERNAL_SCHEMA, "");
        } catch (SAXException ignored) {
            // property not supported by this implementation
        }
        v.setErrorHandler(new ErrorHandler() {
            @Override
            public void warning(SAXParseException e) {
            }

            @Override
            public void error(SAXParseException e) {
                errors.add(format(e));
            }

            @Override
            public void fatalError(SAXParseException e) {
                errors.add(format(e));
            }
        });
        try {
            v.validate(new StreamSource(new ByteArrayInputStream(xml)));
        } catch (SAXException e) {
            if (errors.isEmpty()) {
                errors.add(e.getMessage());
            }
        } catch (IOException e) {
            throw new XFirException("Cannot read XML", e);
        }
        return errors;
    }

    /**
     * Validates a data file: XSD validation plus the check of the expected root element.
     *
     * @return the list of errors (empty if valid)
     */
    public static List<String> validate(XFirFileType type, byte[] xml) {
        List<String> errors = new ArrayList<>(validate(xml));
        if (errors.isEmpty()) {
            Document doc = parse(xml);
            String ns = doc.getDocumentElement().getNamespaceURI();
            String local = doc.getDocumentElement().getLocalName();
            if (!XFirFileType.NAMESPACE.equals(ns) || !type.getRootElement().equals(local)) {
                errors.add("Unexpected root element {" + ns + "}" + local + " for " + type
                        + ", expected {" + XFirFileType.NAMESPACE + "}" + type.getRootElement());
            }
        }
        return errors;
    }

    /** Validates and throws {@link XFirException} if the document is not valid. */
    public static void requireValid(XFirFileType type, byte[] xml) {
        List<String> errors = validate(type, xml);
        if (!errors.isEmpty()) {
            throw new XFirException("Invalid " + type + " XML: " + String.join("; ", errors));
        }
    }

    /** Marshals a data object as UTF-8 XML with the root element required by the given type. */
    public static byte[] marshal(XFirFileType type, Object value) {
        Class<?> cls = modelClass(type);
        if (!cls.isInstance(value)) {
            throw new IllegalArgumentException(type + " requires a " + cls.getName() + " instance");
        }
        return marshal(new QName(XFirFileType.NAMESPACE, type.getRootElement()), cls, value);
    }

    /** Marshals {@code metadati.xml}. */
    public static byte[] marshal(Metadati metadati) {
        return marshal(new QName(XFirFileType.NAMESPACE, "Metadati"), Metadati.class, metadati);
    }

    @SuppressWarnings({"rawtypes", "unchecked"})
    private static byte[] marshal(QName name, Class cls, Object value) {
        try {
            Marshaller m = context().createMarshaller();
            m.setProperty(Marshaller.JAXB_ENCODING, "UTF-8");
            m.setProperty(Marshaller.JAXB_FORMATTED_OUTPUT, Boolean.TRUE);
            try {
                m.setProperty("org.glassfish.jaxb.namespacePrefixMapper", PrefixMapper.INSTANCE);
            } catch (Exception ignored) {
                // non-glassfish JAXB runtime: default prefixes
            }
            ByteArrayOutputStream out = new ByteArrayOutputStream();
            m.marshal(new JAXBElement(name, cls, value), out);
            return out.toByteArray();
        } catch (JAXBException e) {
            throw new XFirException("Cannot marshal " + name.getLocalPart(), e);
        }
    }

    /** Unmarshals a data file into its model class. */
    public static Object unmarshal(XFirFileType type, byte[] xml) {
        return unmarshal(xml, modelClass(type));
    }

    /** Unmarshals an XML document into the given model class (root element name is not checked). */
    public static <T> T unmarshal(byte[] xml, Class<T> cls) {
        try {
            Unmarshaller u = context().createUnmarshaller();
            return u.unmarshal(new StreamSource(new ByteArrayInputStream(xml)), cls).getValue();
        } catch (JAXBException e) {
            throw new XFirException("Cannot unmarshal " + cls.getSimpleName(), e);
        }
    }

    /** Securely parses an XML document (namespace aware, DTDs disabled). */
    public static Document parse(byte[] xml) {
        try {
            DocumentBuilderFactory f = DocumentBuilderFactory.newInstance();
            f.setNamespaceAware(true);
            f.setFeature(XMLConstants.FEATURE_SECURE_PROCESSING, true);
            f.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
            f.setFeature("http://xml.org/sax/features/external-general-entities", false);
            f.setFeature("http://xml.org/sax/features/external-parameter-entities", false);
            f.setXIncludeAware(false);
            f.setExpandEntityReferences(false);
            DocumentBuilder b = f.newDocumentBuilder();
            b.setErrorHandler(null);
            return b.parse(new ByteArrayInputStream(xml));
        } catch (ParserConfigurationException | SAXException | IOException e) {
            throw new XFirException("Cannot parse XML: " + e.getMessage(), e);
        }
    }

    private static String format(SAXParseException e) {
        return "line " + e.getLineNumber() + ", col " + e.getColumnNumber() + ": " + e.getMessage();
    }

    private static final class PrefixMapper extends org.glassfish.jaxb.runtime.marshaller.NamespacePrefixMapper {
        static final PrefixMapper INSTANCE = new PrefixMapper();
        private static final Map<String, String> PREFIXES = Map.of(
                XFirFileType.NAMESPACE, "fir", NS_ENUM, "enum", NS_COMMON, "com");

        @Override
        public String getPreferredPrefix(String namespaceUri, String suggestion, boolean requirePrefix) {
            return PREFIXES.getOrDefault(namespaceUri, suggestion);
        }

        @Override
        public String[] getPreDeclaredNamespaceUris() {
            return new String[]{XFirFileType.NAMESPACE};
        }
    }
}
