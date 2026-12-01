package org.jxfir;

import java.nio.charset.StandardCharsets;

/** Sample xFIR contents used by the tests. */
final class Samples {

    /** The FIR number of the samples ({@code rentri.numero-fir}), vidimated for the operator 03991350376. */
    static final String NUMERO_FIR = OnlineValidation.required("rentri.numero-fir");

    private Samples() {
    }

    /** The signed virtual stamp XML of {@link #NUMERO_FIR}, downloaded from the RENTRI demo API. */
    static byte[] vidimazione() {
        return OnlineValidation.vidimazione(NUMERO_FIR);
    }

    /** CBOR bytes of the QR code (a CBOR byte string, content irrelevant for the tests). */
    static byte[] qrCode() {
        return new byte[]{0x45, 'R', 'R', 'T', 'P', 'C'};
    }

    static byte[] partenza() {
        return partenza(NUMERO_FIR);
    }

    static byte[] partenza(String numeroFir) {
        return ("""
                <?xml version="1.0" encoding="UTF-8"?>
                <fir:DatiPartenza xmlns:fir="urn:it:rentri:formulari:1.0">
                  <fir:DataEmissione>2025-01-16</fir:DataEmissione>
                  <fir:NumeroFIR>%s</fir:NumeroFIR>
                  <fir:Produttore>
                    <fir:CodiceFiscale nazioneId="IT">03991350376</fir:CodiceFiscale>
                    <fir:Denominazione>Produttore Srl</fir:Denominazione>
                    <fir:NumIscrSito>OP2404BPA000004-BO0001</fir:NumIscrSito>
                    <fir:Indirizzo>
                      <fir:Citta><fir:Comune istat="037006">Bologna</fir:Comune></fir:Citta>
                      <fir:Indirizzo>Via Bologna</fir:Indirizzo>
                      <fir:Civico>1</fir:Civico>
                      <fir:CAP>40100</fir:CAP>
                    </fir:Indirizzo>
                  </fir:Produttore>
                  <fir:Destinatario>
                    <fir:CodiceFiscale nazioneId="IT">09876543210</fir:CodiceFiscale>
                    <fir:Denominazione>Impianto Spa</fir:Denominazione>
                    <fir:Indirizzo>
                      <fir:Citta><fir:Comune istat="015146">Milano</fir:Comune></fir:Citta>
                      <fir:Indirizzo>Via Milano</fir:Indirizzo>
                    </fir:Indirizzo>
                    <fir:Attivita>R13</fir:Attivita>
                  </fir:Destinatario>
                  <fir:Trasportatori>
                    <fir:Trasportatore id="1">
                      <fir:CodiceFiscale nazioneId="IT">11111111111</fir:CodiceFiscale>
                      <fir:Denominazione>Trasporti Srl</fir:Denominazione>
                      <fir:NumeroIscrizioneAlbo>RM12345</fir:NumeroIscrizioneAlbo>
                      <fir:TipoTrasporto>Terrestre</fir:TipoTrasporto>
                    </fir:Trasportatore>
                  </fir:Trasportatori>
                  <fir:Rifiuto>
                    <fir:CodiceEER>150101</fir:CodiceEER>
                    <fir:Descrizione>Imballaggi in carta e cartone</fir:Descrizione>
                    <fir:Provenienza>S</fir:Provenienza>
                    <fir:StatoFisico>S</fir:StatoFisico>
                    <fir:Quantita unitaMisura="kg">1250.5</fir:Quantita>
                  </fir:Rifiuto>
                </fir:DatiPartenza>
                """.formatted(numeroFir)).getBytes(StandardCharsets.UTF_8);
    }

    static byte[] trasporto(int idRef) {
        return ("""
                <?xml version="1.0" encoding="UTF-8"?>
                <fir:Trasporto xmlns:fir="urn:it:rentri:formulari:1.0" idRef="%d">
                  <fir:TrasportoTerrestre>
                    <fir:Conducente><fir:Nome>Mario</fir:Nome><fir:Cognome>Rossi</fir:Cognome></fir:Conducente>
                    <fir:TargaAutomezzo>AB123CD</fir:TargaAutomezzo>
                    <fir:DataOraInizioTrasporto>2025-01-16T11:00:00Z</fir:DataOraInizioTrasporto>
                  </fir:TrasportoTerrestre>
                </fir:Trasporto>
                """.formatted(idRef)).getBytes(StandardCharsets.UTF_8);
    }

    /** A PDF-like file of the given total size, padded with random (incompressible) bytes. */
    static byte[] pdf(int size) {
        byte[] head = "%PDF-1.4\n%".getBytes(StandardCharsets.US_ASCII);
        byte[] tail = "\n%%EOF".getBytes(StandardCharsets.US_ASCII);
        byte[] b = new byte[size];
        new java.util.Random(size).nextBytes(b);
        System.arraycopy(head, 0, b, 0, head.length);
        System.arraycopy(tail, 0, b, size - tail.length, tail.length);
        return b;
    }
}
