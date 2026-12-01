package org.jxfir;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Enumeration;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.zip.CRC32;
import java.util.zip.ZipEntry;
import java.util.zip.ZipException;
import java.util.zip.ZipFile;
import java.util.zip.ZipInputStream;
import java.util.zip.ZipOutputStream;

/**
 * Low level ZIP reading/writing of xFIR (ASiC-E) containers.
 */
final class XFirZip {

    /** Defensive limit on the total uncompressed size of a container being read. */
    static final long MAX_UNCOMPRESSED = 64L * 1024L * 1024L;

    /** A zip entry kept in memory. Content bytes are never modified once read. */
    record Entry(String name, byte[] data, long time) {
    }

    private XFirZip() {
    }

    /** Reads all entries (in archive order), mimetype included. */
    static Map<String, Entry> read(byte[] zip) {
        try {
            return readStream(zip);
        } catch (IOException | RuntimeException e) {
            // ZipInputStream cannot handle some layouts (e.g. STORED entries with data descriptor): use the central directory
            try {
                return readCentralDirectory(zip);
            } catch (IOException e2) {
                e2.addSuppressed(e);
                throw new XFirException("Cannot read xFIR zip container: " + e2.getMessage(), e2);
            }
        }
    }

    private static Map<String, Entry> readStream(byte[] zip) throws IOException {
        Map<String, Entry> entries = new LinkedHashMap<>();
        long total = 0;
        try (ZipInputStream zin = new ZipInputStream(new java.io.ByteArrayInputStream(zip), StandardCharsets.UTF_8)) {
            ZipEntry ze;
            while ((ze = zin.getNextEntry()) != null) {
                if (ze.isDirectory()) {
                    continue;
                }
                byte[] data = readLimited(zin, MAX_UNCOMPRESSED - total);
                total += data.length;
                put(entries, new Entry(checkName(ze.getName()), data, ze.getTime()));
            }
        }
        if (entries.isEmpty()) {
            throw new ZipException("empty or not a zip file");
        }
        return entries;
    }

    private static Map<String, Entry> readCentralDirectory(byte[] zip) throws IOException {
        Path tmp = Files.createTempFile("xfir", ".zip");
        try {
            Files.write(tmp, zip);
            Map<String, Entry> entries = new LinkedHashMap<>();
            long total = 0;
            try (ZipFile zf = new ZipFile(tmp.toFile(), StandardCharsets.UTF_8)) {
                Enumeration<? extends ZipEntry> en = zf.entries();
                while (en.hasMoreElements()) {
                    ZipEntry ze = en.nextElement();
                    if (ze.isDirectory()) {
                        continue;
                    }
                    try (InputStream in = zf.getInputStream(ze)) {
                        byte[] data = readLimited(in, MAX_UNCOMPRESSED - total);
                        total += data.length;
                        put(entries, new Entry(checkName(ze.getName()), data, ze.getTime()));
                    }
                }
            }
            return entries;
        } finally {
            Files.deleteIfExists(tmp);
        }
    }

    private static void put(Map<String, Entry> entries, Entry e) throws ZipException {
        if (entries.putIfAbsent(e.name(), e) != null) {
            throw new ZipException("duplicated zip entry: " + e.name());
        }
    }

    private static String checkName(String name) throws ZipException {
        if (name.isEmpty() || name.startsWith("/") || name.contains("\\") || name.contains("../")
                || name.equals("..") || name.contains(":")) {
            throw new ZipException("invalid zip entry name: " + name);
        }
        return name;
    }

    private static byte[] readLimited(InputStream in, long max) throws IOException {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        byte[] buf = new byte[8192];
        int n;
        long count = 0;
        while ((n = in.read(buf)) > 0) {
            count += n;
            if (count > max) {
                throw new ZipException("uncompressed content exceeds " + MAX_UNCOMPRESSED + " bytes");
            }
            out.write(buf, 0, n);
        }
        return out.toByteArray();
    }

    /**
     * Writes the container: {@code mimetype} first, STORED, without extra fields, then the other entries (DEFLATED).
     */
    static void write(Iterable<Entry> entries, OutputStream os) throws IOException {
        ZipOutputStream zos = new ZipOutputStream(os, StandardCharsets.UTF_8);
        byte[] mt = XFirNames.MIMETYPE_ASIC_E.getBytes(StandardCharsets.US_ASCII);
        ZipEntry mime = new ZipEntry(XFirNames.MIMETYPE_ENTRY);
        mime.setMethod(ZipEntry.STORED);
        mime.setSize(mt.length);
        mime.setCompressedSize(mt.length);
        CRC32 crc = new CRC32();
        crc.update(mt);
        mime.setCrc(crc.getValue());
        mime.setTime(System.currentTimeMillis());
        zos.putNextEntry(mime);
        zos.write(mt);
        zos.closeEntry();
        zos.setMethod(ZipOutputStream.DEFLATED);
        for (Entry e : entries) {
            if (XFirNames.MIMETYPE_ENTRY.equals(e.name())) {
                continue;
            }
            ZipEntry ze = new ZipEntry(e.name());
            // setTime only: setLastModifiedTime would add extended timestamp extra fields
            ze.setTime(e.time() > 0 ? e.time() : System.currentTimeMillis());
            zos.putNextEntry(ze);
            zos.write(e.data());
            zos.closeEntry();
        }
        zos.finish();
        zos.flush();
    }

    /** Info on the first local file header of a zip, used for the ASiC structural checks. */
    record FirstEntryInfo(String name, int method, int extraLength, boolean startsWithPk34) {
    }

    static FirstEntryInfo firstEntry(byte[] zip) {
        boolean pk = zip.length >= 4 && zip[0] == 'P' && zip[1] == 'K' && zip[2] == 3 && zip[3] == 4;
        if (!pk || zip.length < 30) {
            return new FirstEntryInfo(null, -1, -1, pk);
        }
        int method = u16(zip, 8);
        int nameLen = u16(zip, 26);
        int extraLen = u16(zip, 28);
        if (30 + nameLen > zip.length) {
            return new FirstEntryInfo(null, method, extraLen, true);
        }
        String name = new String(zip, 30, nameLen, StandardCharsets.UTF_8);
        return new FirstEntryInfo(name, method, extraLen, true);
    }

    private static int u16(byte[] b, int off) {
        return (b[off] & 0xff) | ((b[off + 1] & 0xff) << 8);
    }
}
