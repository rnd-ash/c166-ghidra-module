package st10.analysis;

import java.io.*;
import java.nio.charset.StandardCharsets;
import java.util.*;
import java.util.Map.Entry;

import generic.jar.ResourceFile;
import ghidra.app.services.AbstractAnalyzer;
import ghidra.app.services.AnalysisPriority;
import ghidra.app.services.AnalyzerType;
import ghidra.app.util.importer.MessageLog;          // <- bring back MessageLog
import ghidra.framework.Application;
import ghidra.framework.options.Options;
import ghidra.program.model.address.*;
import ghidra.program.model.data.*;
import ghidra.program.model.listing.*;
import ghidra.program.model.listing.CommentType;     // <- use CommentType.EOL
import ghidra.program.model.mem.*;
import ghidra.program.model.symbol.*;
import ghidra.util.Msg;
import ghidra.util.task.TaskMonitor;

public class St10SfrBitsFromJsonAnalyzer extends AbstractAnalyzer {

    private static final String ANALYZER_NAME = "ST10 SFR Bitfield Structs (JSON)";
    private static final String ANALYZER_DESC =
        "Reads st10_sfr_bits.json and creates 16-bit bitfield structs at SFR addresses.";

    private static final String CLASSPATH_JSON = "/st10/st10_sfr_bits.json";
    private static final String DATA_JSON      = "st10/st10_sfr_bits.json";

    private static final String OPT_VERBOSE      = "Verbose logging";
    private static final String OPT_TRACE_EACH   = "Trace each register";
    private static final String OPT_DRY_RUN      = "Dry-run (do not modify program)";

    private boolean verbose   = true;
    private boolean traceEach = false;
    private boolean dryRun    = false;

    public St10SfrBitsFromJsonAnalyzer() {
        super(ANALYZER_NAME, ANALYZER_DESC, AnalyzerType.BYTE_ANALYZER);
        setDefaultEnablement(true);
        setPriority(AnalysisPriority.BLOCK_ANALYSIS);
        setSupportsOneTimeAnalysis(true);
    }

    private static boolean isST10Like(Program p) {
        String id = p.getLanguageID().getIdAsString().toLowerCase(Locale.ROOT);
        return true;
        //return id.startsWith("ST10");  // <- manage for c16x in future
    }

    @Override public boolean canAnalyze(Program program) { return isST10Like(program); }

    @Override
    public void registerOptions(Options options, Program program) {
        options.registerOption(OPT_VERBOSE, true, null, "Emit additional information.");
        options.registerOption(OPT_TRACE_EACH, false, null, "Per-register tracing.");
        options.registerOption(OPT_DRY_RUN, false, null, "Parse/resolve only; do not write data types.");
    }

    @Override
    public void optionsChanged(Options options, Program program) {
        verbose   = options.getBoolean(OPT_VERBOSE, true);
        traceEach = options.getBoolean(OPT_TRACE_EACH, false);
        dryRun    = options.getBoolean(OPT_DRY_RUN, false);
    }

    // ---- IMPORTANT: 4-arg signature with MessageLog ----
    @Override
    public boolean added(Program program, AddressSetView set, TaskMonitor monitor, MessageLog log) {

        info("Language ID: " + program.getLanguageID().getIdAsString());
        if (verbose) {
            dumpSpaces(program);
            dumpBlocks(program.getMemory());
            info("Added address-set size: " + set.getNumAddresses());
        }

        monitor.setMessage("ST10: applying SFR bitfield structs from JSON…");

        // 1) Load JSON
        String jsonText;
        String jsonWhere = null;
        try {
            try (InputStream is = getClass().getResourceAsStream(CLASSPATH_JSON)) {
                if (is != null) {
                    jsonText = slurp(is);
                    jsonWhere = "classpath:" + CLASSPATH_JSON;
                } else {
                    ResourceFile rf = Application.getModuleDataFile(DATA_JSON);
                    if (rf != null && rf.exists()) {
                        try (InputStream is2 = rf.getInputStream()) {
                            jsonText = slurp(is2);
                            jsonWhere = "data:" + rf.getAbsolutePath();
                        }
                    } else {
                        jsonText = null;
                    }
                }
            }
        } catch (IOException ioe) {
            if (log != null) log.appendException(ioe);
            Msg.error(this, "I/O while loading JSON", ioe);
            return false;
        }
        if (jsonText == null) {
            if (log != null) log.appendMsg("Could not locate st10_sfr_bits.json; skipping.");
            warn("Could not locate st10_sfr_bits.json (classpath=" + CLASSPATH_JSON + ", data=" + DATA_JSON + "); skipping.");
            return false;
        }
        info("Loaded JSON from " + jsonWhere + " (" + jsonText.length() + " bytes).");

        // 2) Parse JSON
        Object rootObj;
        try {
            rootObj = MiniJson.parse(jsonText);
        } catch (RuntimeException ex) {
            if (log != null) log.appendMsg("JSON parse error: " + ex.getMessage());
            warn("JSON parse error: " + ex.getMessage());
            return false;
        }
        if (!(rootObj instanceof Map)) {
            if (log != null) log.appendMsg("Top-level JSON is not an object; skipping.");
            warn("Top-level JSON is not an object; skipping.");
            return false;
        }
        @SuppressWarnings("unchecked")
        Map<String, Object> root = (Map<String, Object>) rootObj;

        @SuppressWarnings("unchecked")
        Map<String, Object> sfrObj     = asMap(root.get("sfr"));
        @SuppressWarnings("unchecked")
        Map<String, Object> structsObj = asMap(root.get("structs"));
        if (sfrObj == null || structsObj == null) {
            if (log != null) log.appendMsg("JSON missing 'sfr' or 'structs'; nothing to do.");
            warn("JSON missing 'sfr' or 'structs'; nothing to do.");
            return false;
        }

        // 3) Build SFR address map
        Map<String, Long> sfrAddr = new HashMap<>();
        for (Map.Entry<String, Object> e : sfrObj.entrySet()) {
            String name = e.getKey();
            String hx = asString(e.getValue());
            if (hx == null) continue;
            try {
                long addr = Long.decode(hx);
                if (addr <= 0xFFFF) addr |= 0x00000L; // 20-bit safeguard
                sfrAddr.put(name, addr);
            } catch (NumberFormatException ignored) {}
        }
        info("SFR entries parsed: " + sfrAddr.size());

        // 4) Build field models
        Map<String, RegStruct> regStructs = new LinkedHashMap<>();
        for (Map.Entry<String, Object> e : structsObj.entrySet()) {
            String reg = e.getKey();
            @SuppressWarnings("unchecked")
            Map<String, Object> per = asMap(e.getValue());
            if (per == null) continue;

            String widthS = asString(per.get("width"));
            int widthBits = 16;
            try { widthBits = Integer.parseInt(widthS); } catch (Exception ignored) {}

            String desc = asString(per.get("desc"));
            String defv = asString(per.get("default"));

            @SuppressWarnings("unchecked")
            List<Object> farr = asArray(per.get("fields"));
            if (farr == null || farr.isEmpty()) continue;

            List<BitF> fields = new ArrayList<>();
            for (Object fo : farr) {
                @SuppressWarnings("unchecked")
                Map<String, Object> fm = asMap(fo);
                if (fm == null) continue;
                String nm = asString(fm.get("name"));
                String sS = asString(fm.get("start"));
                String eS = asString(fm.get("end"));
                if (nm == null || sS == null || eS == null) continue;
                int sBit, eBit;
                try { sBit = Integer.parseInt(sS); eBit = Integer.parseInt(eS); }
                catch (Exception ignored) { continue; }
                if (sBit < 0 || eBit < sBit || eBit >= 32) continue;

                String acc = asString(fm.get("access"));
                String cmt = asString(fm.get("desc"));

                @SuppressWarnings("unchecked")
                List<Object> aliases = asArray(fm.get("aliases"));
                List<String> als = new ArrayList<>();
                if (aliases != null) {
                    for (Object ao : aliases) {
                        String a = asString(ao);
                        if (a != null && !a.isEmpty()) als.add(a);
                    }
                }

                @SuppressWarnings("unchecked")
                Map<String, Object> values = asMap(fm.get("values"));
                String valSummary = buildValuesSummary(values);
                String fullComment = buildFieldComment(cmt, acc, valSummary);

                fields.add(new BitF(nm, sBit, eBit, als, fullComment));
            }

            fields.sort(Comparator.comparingInt(b -> b.start));
            regStructs.put(reg, new RegStruct(reg, widthBits, desc, defv, fields));
        }
        info("Registers-with-structs parsed: " + regStructs.size());
        if (regStructs.isEmpty()) return false;

        // 5) Apply structs
        Program p = program;
        DataTypeManager dtm = p.getDataTypeManager();
        CategoryPath cat = new CategoryPath("/ST10/SFR_structs");
        Listing listing = p.getListing();
        SymbolTable symtab = p.getSymbolTable();
        Memory memory = p.getMemory();
        AddressFactory af = p.getAddressFactory();
        AddressSpace ram = af.getAddressSpace("ram");
        if (ram == null) ram = af.getDefaultAddressSpace();

        int created = 0, applied = 0, skippedNoAddr = 0, skippedNoBlock = 0;

        int tx = dryRun ? -1 : p.startTransaction("ST10: Apply SFR bitfield structs");
        try {
            for (RegStruct rs : regStructs.values()) {
                if (monitor.isCancelled()) break;
                Long addr20 = sfrAddr.get(rs.name);
                if (addr20 == null) { skippedNoAddr++; if (traceEach) info("Skip " + rs.name + ": no address in JSON."); continue; }
                Address addr = resolveSfrAddress(p, symtab, memory, ram, rs.name, addr20);
                if (addr == null)   { skippedNoBlock++; if (traceEach) info("Skip " + rs.name + ": could not resolve 0x" + Long.toHexString(addr20)); continue; }
                MemoryBlock blk = memory.getBlock(addr);
                if (blk == null)    { skippedNoBlock++; if (traceEach) info("Skip " + rs.name + ": no block at " + addr); continue; }

                if (traceEach) info(String.format(Locale.ROOT, "REG %-10s @ %s inBlock='%s'", rs.name, addr, blk.getName()));

                // --- PACKED 16-bit bitfield struct ---
                StructureDataType sdt = new StructureDataType(cat, rs.name + "_sft", 0);
                // Important: enable packing so addBitField() packs into the same 16-bit container
                sdt.setToDefaultPacking();                 // or: sdt.setPackingEnabled(true);
                // optional but safe for SFR registers:
                sdt.setExplicitMinimumAlignment(1);

                int pos = 0;
                boolean structOk = true;

                for (BitF bf : rs.fields) {
                    if (!structOk) break;

                    if (bf.start > pos) {
                        int gap = bf.start - pos;
                        try {
                            sdt.addBitField(UnsignedShortDataType.dataType, gap,
                                "__RESERVED_" + pos + "_" + (bf.start - 1), null);
                        } catch (ghidra.program.model.data.InvalidDataTypeException ex) {
                            structOk = false;
                            if (log != null) log.appendException(ex);
                            Msg.error(this, "addBitField failed (reserved gap) for " + rs.name + " at pos=" + pos + " gap=" + gap, ex);
                            break;
                        }
                        pos += gap;
                    }

                    int width = (bf.end - bf.start + 1);
                    String nm = (bf.name == null || bf.name.isEmpty())
                          ? String.format("FIELD_%d_%d", bf.start, bf.end)
                          : bf.name;
                    String aliasSuffix = (bf.aliases != null && !bf.aliases.isEmpty())
                          ? " (aka: " + String.join(", ", bf.aliases) + ")"
                          : "";
                    try {
                        sdt.addBitField(UnsignedShortDataType.dataType, width, nm,
                            (bf.comment == null ? "" : bf.comment) + aliasSuffix);
                    } catch (ghidra.program.model.data.InvalidDataTypeException ex) {
                        structOk = false;
                        if (log != null) log.appendException(ex);
                        Msg.error(this, "addBitField failed (field) for " + rs.name + "." + nm +
                                " start=" + bf.start + " end=" + bf.end + " width=" + width, ex);
                        break;
                    }
                    pos += width;
                }

                if (!structOk) {
                    if (traceEach) info("Skip applying " + rs.name + " due to struct build error.");
                    continue;
                }

                if (pos < rs.width) {
                    int tail = rs.width - pos;
                    try {
                        sdt.addBitField(UnsignedShortDataType.dataType, tail,
                            "__RESERVED_" + pos + "_" + (rs.width - 1), null);
                    } catch (ghidra.program.model.data.InvalidDataTypeException ex) {
                        if (log != null) log.appendException(ex);
                        Msg.error(this, "addBitField failed (tail) for " + rs.name + " tail=" + tail + " pos=" + pos, ex);
                        continue;
                    }
                }

                if (dryRun) { if (traceEach) info("DRY-RUN would create struct '" + sdt.getName() + "' at " + addr); continue; }

                DataType committed = dtm.addDataType(sdt, DataTypeConflictHandler.REPLACE_HANDLER);
                if (committed != null) created++;

                try {
                    // Clear exactly the size we’re about to place
                    int len = committed.getLength();
                    if (len <= 0) len = 2;
                    Address end = addr.add(len - 1);
                    listing.clearCodeUnits(addr, end, false);

                    listing.createData(addr, committed);
                    CodeUnit cu = listing.getCodeUnitAt(addr);
                    String eol = buildRegSummary(rs);
                    if (cu != null && !eol.isEmpty()) cu.setComment(CommentType.EOL, eol);
                    applied++;
                    if (traceEach) info("Applied " + sdt.getName() + " ("+len+" bytes) at " + addr + " comment='" + eol + "'");
                } catch (Exception ex) {
                    if (log != null) log.appendException(ex);
                    Msg.error(this, "Failed to apply data/comment at " + addr, ex);
                }
            }
        } finally {
            if (!dryRun && tx != -1) program.endTransaction(tx, true);
        }

        info(String.format(Locale.ROOT,
            "Result: created=%d, applied=%d, skipped(no addr)=%d, skipped(no block)=%d%s",
            created, applied, skippedNoAddr, skippedNoBlock, dryRun ? " [DRY-RUN]" : ""));
        return applied > 0;
    }

    private static String buildValuesSummary(Map<String, Object> values) {
        if (values == null || values.isEmpty()) return null;
        StringBuilder sb = new StringBuilder("values: ");
        List<String> keys = new ArrayList<>(values.keySet());
        keys.sort((a,b)-> { try { return Integer.compare(Integer.parseInt(a), Integer.parseInt(b)); } catch(Exception e){ return a.compareTo(b);} });
        boolean first = true;
        for (String k : keys) {
            String v = asString(values.get(k));
            if (v == null) continue;
            if (!first) sb.append(", ");
            first = false;
            sb.append(k).append("=").append(v);
        }
        return sb.toString();
    }

    private static String buildFieldComment(String desc, String access, String values) {
        StringBuilder sb = new StringBuilder();
        if (desc != null && !desc.isEmpty()) sb.append(desc);
        if (access != null && !access.isEmpty()) { if (sb.length() > 0) sb.append(" "); sb.append("[access: ").append(access).append("]"); }
        if (values != null && !values.isEmpty()) { if (sb.length() > 0) sb.append(" "); sb.append(values); }
        return sb.toString();
    }

    private static String buildRegSummary(RegStruct rs) {
        StringBuilder sb = new StringBuilder();
        if (rs.desc != null && !rs.desc.isEmpty()) sb.append(rs.desc);
        if (rs.defaultValue != null && !rs.defaultValue.isEmpty()) {
            if (sb.length() > 0) sb.append(" ");
            sb.append("(reset=").append(rs.defaultValue).append(")");
        }
        return sb.toString();
    }

    private static Address resolveSfrAddress(Program program, SymbolTable symtab, Memory mem,
                                             AddressSpace ram, String reg, long addr20) {
        List<Symbol> syms = symtab.getGlobalSymbols(reg);
        Address fallback = null;
        for (Symbol s : syms) {
            Address a = s.getAddress();
            MemoryBlock b = mem.getBlock(a);
            if (b != null && b.getName().toUpperCase(Locale.ROOT).startsWith("SFR")) return a;
            if (fallback == null) fallback = a;
        }
        if (fallback != null) return fallback;

        try {
            return ram.getAddress(addr20);
        } catch (AddressOutOfBoundsException e) {
            return program.getAddressFactory().getDefaultAddressSpace().getAddress(addr20);
        }
    }

    private static void dumpSpaces(Program p) {
        AddressFactory af = p.getAddressFactory();
        StringBuilder sb = new StringBuilder("Address spaces: ");
        for (AddressSpace s : af.getAddressSpaces()) {
            sb.append(s.getName()).append("(size=").append(s.getSize())
              .append(", type=").append(s.getType()).append(") ");
        }
        Msg.info(St10SfrBitsFromJsonAnalyzer.class, sb.toString());
    }

    private static void dumpBlocks(Memory mem) {
        StringBuilder sb = new StringBuilder("Blocks: ");
        for (MemoryBlock b : mem.getBlocks()) {
            sb.append('[').append(b.getName()).append(' ')
              .append(b.getStart()).append("..").append(b.getEnd()).append("] ");
        }
        Msg.info(St10SfrBitsFromJsonAnalyzer.class, sb.toString());
    }

    private static void info(String s) { Msg.info(St10SfrBitsFromJsonAnalyzer.class, s); }
    private static void warn(String s) { Msg.warn(St10SfrBitsFromJsonAnalyzer.class, s); }

    private static String slurp(InputStream is) throws IOException {
        try (BufferedReader br = new BufferedReader(new InputStreamReader(is, StandardCharsets.UTF_8))) {
            StringBuilder sb = new StringBuilder(); String line;
            while ((line = br.readLine()) != null) sb.append(line).append('\n');
            return sb.toString();
        }
    }

    @SuppressWarnings("unchecked")
    private static Map<String, Object> asMap(Object o) { return (o instanceof Map) ? (Map<String, Object>) o : null; }
    @SuppressWarnings("unchecked")
    private static List<Object> asArray(Object o) { return (o instanceof List) ? (List<Object>) o : null; }
    private static String asString(Object o) { return (o instanceof String) ? (String) o : null; }

    private static final class MiniJson {
        private final String s; private int i;
        private MiniJson(String s) { this.s = s; }
        static Object parse(String s) { return new MiniJson(s).parseValue(); }
        private void skipWs() { while (i < s.length()) { char c = s.charAt(i); if (c==' '||c=='\t'||c=='\r'||c=='\n') i++; else break; } }
        private Object parseValue() {
            skipWs();
            if (i >= s.length()) throw err("unexpected end");
            char c = s.charAt(i);
            if (c=='{') return parseObject();
            if (c=='[') return parseArray();
            if (c=='"') return parseString();
            if (s.startsWith("null", i)) { i += 4; return null; }
            throw err("unexpected token at " + i);
        }
        private Map<String, Object> parseObject() {
            Map<String, Object> m = new LinkedHashMap<>();
            expect('{'); skipWs();
            if (peek('}')) { i++; return m; }
            while (true) {
                String k = parseString();
                expect(':'); Object v = parseValue(); m.put(k, v);
                if (peek('}')) { i++; break; }
                expect(',');
            }
            return m;
        }
        private List<Object> parseArray() {
            List<Object> a = new ArrayList<>();
            expect('['); skipWs();
            if (peek(']')) { i++; return a; }
            while (true) {
                Object v = parseValue(); a.add(v);
                if (peek(']')) { i++; break; }
                expect(',');
            }
            return a;
        }
        private String parseString() {
            expect('"');
            StringBuilder sb = new StringBuilder();
            while (i < s.length()) {
                char c = s.charAt(i++);
                if (c == '"') break;
                if (c == '\\') {
                    if (i >= s.length()) throw err("unterminated escape");
                    char e = s.charAt(i++);
                    if (e == '"' || e == '\\' || e == '/') sb.append(e);
                    else if (e == 'b') sb.append('\b');
                    else if (e == 'f') sb.append('\f');
                    else if (e == 'n') sb.append('\n');
                    else if (e == 'r') sb.append('\r');
                    else if (e == 't') sb.append('\t');
                    else if (e == 'u') {
                        if (i + 4 > s.length()) throw err("bad unicode escape");
                        String hex = s.substring(i, i+4);
                        sb.append((char) Integer.parseInt(hex, 16));
                        i += 4;
                    } else throw err("bad escape: \\" + e);
                } else {
                    sb.append(c);
                }
            }
            return sb.toString();
        }
        private void expect(char c) { skipWs(); if (i >= s.length() || s.charAt(i) != c) throw err("expected '" + c + "'"); i++; skipWs(); }
        private boolean peek(char c) { skipWs(); return (i < s.length() && s.charAt(i) == c); }
        private RuntimeException err(String m) { return new RuntimeException(m + " at pos " + i); }
    }

    private static final class BitF {
        final String name; final int start; final int end; final List<String> aliases; final String comment;
        BitF(String name, int start, int end, List<String> aliases, String comment) {
            this.name = name; this.start = start; this.end = end; this.aliases = aliases; this.comment = comment;
        }
    }
    private static final class RegStruct {
        final String name; final int width; final String desc; final String defaultValue; final List<BitF> fields;
        RegStruct(String name, int width, String desc, String defaultValue, List<BitF> fields) {
            this.name = name; this.width = width; this.desc = desc; this.defaultValue = defaultValue; this.fields = fields;
        }
    }
}
