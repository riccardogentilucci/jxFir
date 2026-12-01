package org.jxfir;

import java.nio.charset.StandardCharsets;

/** Sample xFIR contents used by the tests. */
final class Samples {

    static final String NUMERO_FIR = "RRTPC 000068 YP";

    private Samples() {
    }

    /** A virtual stamp XML similar to the one returned by the RENTRI "vidimazione" API (signature omitted). */
    static byte[] vidimazione() {
        return ("""
                <?xml version="1.0" encoding="utf-8"?>
                <fd:eFIR xmlns:fd="urn:it:rentri:vidimazione-fir:1.0">
                  <fd:Progressivo>68</fd:Progressivo>
                  <fd:NumeroFir>%s</fd:NumeroFir>
                  <fd:CheckSum>YP</fd:CheckSum>
                  <fd:DataRichiesta>2024-11-05T10:00:00Z</fd:DataRichiesta>
                  <fd:CodiceFiscaleSoggetto>01234567890</fd:CodiceFiscaleSoggetto>
                  <fd:CodiceBlocco>RRTPC</fd:CodiceBlocco>
                  <fd:CCIAANome>ROMA</fd:CCIAANome>
                  <fd:NumIscrSito>OP1000000000001-RM0001</fd:NumIscrSito>
                </fd:eFIR>
                """.formatted(NUMERO_FIR)).getBytes(StandardCharsets.UTF_8);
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
                  <fir:DataEmissione>2024-11-05</fir:DataEmissione>
                  <fir:NumeroFIR>%s</fir:NumeroFIR>
                  <fir:Produttore>
                    <fir:CodiceFiscale nazioneId="IT">01234567890</fir:CodiceFiscale>
                    <fir:Denominazione>Produttore Srl</fir:Denominazione>
                    <fir:NumIscrSito>OP1000000000001-RM0001</fir:NumIscrSito>
                    <fir:Indirizzo>
                      <fir:Citta><fir:Comune istat="058091">Roma</fir:Comune></fir:Citta>
                      <fir:Indirizzo>Via Roma</fir:Indirizzo>
                      <fir:Civico>1</fir:Civico>
                      <fir:CAP>00100</fir:CAP>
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
                    <fir:DataOraInizioTrasporto>2024-11-05T11:00:00Z</fir:DataOraInizioTrasporto>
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
