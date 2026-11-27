package de.antirat;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * Lightweight data-flow analysis over a mod's bytecode: does code that READS the session token also lead to
 * code that SENDS network requests?
 * <p>
 * Per method it records called methods, read/written fields, instantiated classes, lambda targets and string
 * constants. Then:
 * <ul>
 *     <li><b>source</b>: calls getAccessToken/getSessionId/getLaunchArguments, reads the token field via reflection,
 *     or reads the JVM command line property - or calls a mod method that does and returns a String (wrapper),
 *     or reads a field that a source method wrote.</li>
 *     <li><b>sink</b>: sends data over the network (URLConnection output/connect, java.net.http, sockets,
 *     OkHttp, Ktor) - directly or through mod methods it calls (lambdas and anonymous/coroutine classes included),
 *     up to a few levels deep.</li>
 *     <li><b>sanitizer</b>: the method also calls Mojang's joinServer - the token goes to Mojang (legit API login).</li>
 * </ul>
 * This is not a full taint analysis (no stack simulation), but it follows the token across methods, fields and
 * lambdas, which is far more precise than "the jar contains both strings".
 */
public final class FlowAnalyzer {

    private static final int MAX_DEPTH = 5;

    /** One method's facts. */
    private static final class MethodInfo {
        final String owner;
        final String name;
        final String desc;
        final boolean library;
        final Set<String> calls = new HashSet<>();      // owner.name
        final Set<String> callNames = new HashSet<>();  // name only
        final Set<String> fieldsRead = new HashSet<>();
        final Set<String> fieldsWritten = new HashSet<>();
        final Set<String> instantiates = new HashSet<>();
        final Set<String> lambdaTargets = new HashSet<>(); // owner.name.desc
        final Set<String> strings = new HashSet<>();
        final List<Integer> indyBootstraps = new ArrayList<>();
        boolean directSink;
        boolean startsProcess;
        boolean writesFiles;
        final List<String> decryptTargets = new ArrayList<>();

        MethodInfo(String owner, String name, String desc, boolean library) {
            this.owner = owner;
            this.name = name;
            this.desc = desc;
            this.library = library;
        }

        String key() {
            return owner + "." + name + desc;
        }
    }

    /** A detected token-to-network flow. */
    public record Flow(String where, boolean library) {}

    private final Map<String, MethodInfo> methods = new LinkedHashMap<>();
    private final Map<String, List<MethodInfo>> byClass = new HashMap<>();
    private final Map<String, List<MethodInfo>> byOwnerAndName = new HashMap<>();

    public void accept(byte[] classFile, boolean library) {
        try {
            for (MethodInfo m : new Parser(classFile, library).parse()) {
                methods.put(m.key(), m);
                byClass.computeIfAbsent(m.owner, k -> new ArrayList<>()).add(m);
                byOwnerAndName.computeIfAbsent(m.owner + "." + m.name, k -> new ArrayList<>()).add(m);
            }
        } catch (RuntimeException ignored) {
            // broken / obfuscated class file: skip
        }
    }

    public List<Flow> findFlows() {
        RuleSet rules = RuleSet.get();
        String tokenField = rules.constant("tokenkey");
        String cmdProp = rules.constant("cmdprop");
        Set<String> sourceMethods = Set.of(rules.constant("sourcemethods").split(","));
        String sanitizer = rules.constant("sanitizer");

        // 1) direct sources
        Set<MethodInfo> direct = new HashSet<>();
        for (MethodInfo m : methods.values()) {
            if (isDirectSource(m, sourceMethods, tokenField, cmdProp)) direct.add(m);
        }
        if (direct.isEmpty()) return List.of();

        // 2+3) propagate until nothing changes:
        //   - fields written by a (non-sanitized) source are tainted
        //   - a method reading a tainted field is a source
        //   - a method calling a non-sanitized source that returns a value (String, objects, collections) is a source
        Set<MethodInfo> sources = new HashSet<>(direct);
        Set<String> taintedFields = new HashSet<>();
        boolean changed = true;
        for (int round = 0; changed && round < 8; round++) {
            changed = false;
            for (MethodInfo m : sources) {
                if (!m.callNames.contains(sanitizer)) taintedFields.addAll(m.fieldsWritten);
            }
            for (MethodInfo m : methods.values()) {
                if (sources.contains(m)) continue;
                boolean src = false;
                for (String f : m.fieldsRead) {
                    if (taintedFields.contains(f)) {
                        src = true;
                        break;
                    }
                }
                if (!src) {
                    for (MethodInfo callee : callees(m)) {
                        if (sources.contains(callee) && !callee.callNames.contains(sanitizer) && returnsObject(callee.desc)) {
                            src = true;
                            break;
                        }
                    }
                }
                if (src) {
                    sources.add(m);
                    changed = true;
                }
            }
        }

        // 4) flows: source method (not sanitized) that reaches a sink
        List<Flow> flows = new ArrayList<>();
        Map<MethodInfo, Boolean> memo = new HashMap<>();
        for (MethodInfo m : sources) {
            if (m.callNames.contains(sanitizer)) continue; // token goes to Mojang
            if (reachesSink(m, 0, memo, new HashSet<>())) {
                flows.add(new Flow(m.owner + "." + m.name, m.library));
            }
        }
        // also: a tainted field read by a method that reaches a sink (token stored, sent later)
        for (MethodInfo m : methods.values()) {
            if (sources.contains(m) || m.callNames.contains(sanitizer)) continue;
            boolean readsTaint = false;
            for (String f : m.fieldsRead) if (taintedFields.contains(f)) readsTaint = true;
            if (readsTaint && reachesSink(m, 0, memo, new HashSet<>())) flows.add(new Flow(m.owner + "." + m.name, m.library));
        }
        return flows;
    }

    /** Return type is a reference type (String, collections, JSON objects, ...), i.e. can carry the token. */
    private static boolean returnsObject(String desc) {
        int i = desc.indexOf(')');
        return i >= 0 && i + 1 < desc.length() && (desc.charAt(i + 1) == 'L' || desc.charAt(i + 1) == '[');
    }

    private static boolean isDirectSource(MethodInfo m, Set<String> sourceMethods, String tokenField, String cmdProp) {
        for (String name : m.callNames) {
            if (sourceMethods.contains(name)) return true;
        }
        boolean reflection = m.callNames.contains("getDeclaredField") || m.callNames.contains("findGetter")
                || m.callNames.contains("findVarHandle") || m.callNames.contains("getField");
        if (reflection && !tokenField.isEmpty() && m.strings.contains(tokenField)) return true;
        return !cmdProp.isEmpty() && m.strings.contains(cmdProp) && m.calls.contains("java/lang/System.getProperty");
    }

    private boolean reachesSink(MethodInfo m, int depth, Map<MethodInfo, Boolean> memo, Set<MethodInfo> stack) {
        if (m.directSink) return true;
        Boolean known = memo.get(m);
        if (known != null) return known;
        if (depth >= MAX_DEPTH || !stack.add(m)) return false;
        boolean result = false;
        for (MethodInfo callee : callees(m)) {
            if (reachesSink(callee, depth + 1, memo, stack)) {
                result = true;
                break;
            }
        }
        stack.remove(m);
        if (depth == 0 || result) memo.put(m, result);
        return result;
    }

    /** Mod-internal methods reachable from m: direct calls, lambda bodies, and methods of classes it creates. */
    private List<MethodInfo> callees(MethodInfo m) {
        List<MethodInfo> out = new ArrayList<>();
        for (String c : m.calls) {
            List<MethodInfo> l = byOwnerAndName.get(c);
            if (l != null) out.addAll(l);
        }
        for (String t : m.lambdaTargets) {
            MethodInfo l = methods.get(t);
            if (l != null) out.add(l);
        }
        for (String cls : m.instantiates) {
            List<MethodInfo> l = byClass.get(cls);
            if (l != null && !cls.equals(m.owner)) out.addAll(l);
        }
        return out;
    }

    /** Typical signatures of string-decryption helpers inserted by obfuscators. */
    private static final Set<String> DECRYPT_DESCRIPTORS = Set.of(
            "(II)Ljava/lang/String;", "(Ljava/lang/String;I)Ljava/lang/String;", "(Ljava/lang/String;II)Ljava/lang/String;",
            "(Ljava/lang/String;J)Ljava/lang/String;", "([BI)Ljava/lang/String;", "(III)Ljava/lang/String;",
            "(Ljava/lang/String;Ljava/lang/String;I)Ljava/lang/String;");

    static boolean isProcessStart(String owner, String name) {
        return (owner.equals("java/lang/Runtime") && name.equals("exec"))
                || (owner.equals("java/lang/ProcessBuilder") && (name.equals("start") || name.equals("<init>")));
    }

    static boolean isFileWrite(String owner, String name) {
        return switch (owner) {
            case "java/nio/file/Files" -> name.equals("write") || name.equals("writeString") || name.equals("copy")
                    || name.equals("move") || name.equals("newOutputStream") || name.equals("newBufferedWriter");
            case "java/io/FileOutputStream", "java/io/FileWriter", "java/io/PrintWriter", "java/io/RandomAccessFile" -> name.equals("<init>");
            default -> false;
        };
    }

    /** Methods that start a shell / system tool with typical malware commands (from the encoded rules). */
    public List<Flow> findShellCommands() {
        Set<String> markers = lowerSet(RuleSet.get().constant("shellmarkers"));
        List<Flow> out = new ArrayList<>();
        for (MethodInfo m : methods.values()) {
            if (!m.startsProcess) continue;
            for (String s : m.strings) {
                String t = s.trim().toLowerCase(java.util.Locale.ROOT);
                if (markers.contains(t) || markers.stream().anyMatch(k -> t.startsWith(k + " "))) {
                    out.add(new Flow(m.owner + "." + m.name, m.library));
                    break;
                }
            }
        }
        return out;
    }

    /** Methods that write files AND reference autostart locations (from the encoded rules). */
    public List<Flow> findPersistenceWrites() {
        Set<String> markers = lowerSet(RuleSet.get().constant("persistmarkers"));
        List<Flow> out = new ArrayList<>();
        for (MethodInfo m : methods.values()) {
            if (!m.writesFiles && !m.startsProcess) continue;
            for (String s : m.strings) {
                String t = s.toLowerCase(java.util.Locale.ROOT);
                if (markers.stream().anyMatch(t::contains)) {
                    out.add(new Flow(m.owner + "." + m.name, m.library));
                    break;
                }
            }
        }
        return out;
    }

    /**
     * Obfuscators route (almost) every string constant through one decryption method of the mod itself.
     * @return number of calls to the most-called mod-internal string-decryption-like method (non-library code)
     */
    public int stringDecryptCalls() {
        Map<String, Integer> perTarget = new HashMap<>();
        for (MethodInfo m : methods.values()) {
            if (m.library) continue;
            for (String t : m.decryptTargets) {
                String owner = t.substring(0, t.lastIndexOf('.', t.indexOf('(')));
                if (byClass.containsKey(owner)) perTarget.merge(t, 1, Integer::sum);
            }
        }
        int max = 0;
        for (int v : perTarget.values()) max = Math.max(max, v);
        return max;
    }

    private static Set<String> lowerSet(String csv) {
        Set<String> s = new HashSet<>();
        for (String x : csv.split(",")) if (!x.isBlank()) s.add(x.trim().toLowerCase(java.util.Locale.ROOT));
        return s;
    }

    static boolean isSinkCall(String owner, String name) {
        switch (owner) {
            case "java/net/URLConnection", "java/net/HttpURLConnection", "javax/net/ssl/HttpsURLConnection" -> {
                return name.equals("getOutputStream") || name.equals("connect") || name.equals("getInputStream")
                        || name.equals("getResponseCode");
            }
            case "java/net/URL" -> {
                return name.equals("openStream");
            }
            case "java/net/http/HttpClient" -> {
                return name.equals("send") || name.equals("sendAsync");
            }
            case "java/net/Socket", "javax/net/ssl/SSLSocket" -> {
                return name.equals("getOutputStream");
            }
            case "java/nio/channels/SocketChannel", "java/nio/channels/AsynchronousSocketChannel" -> {
                return name.equals("write");
            }
            case "java/net/DatagramSocket" -> {
                return name.equals("send");
            }
            default -> {
            }
        }
        // bundled/relocated HTTP libraries
        if (owner.endsWith("okhttp3/Call") && (name.equals("execute") || name.equals("enqueue"))) return true;
        if (owner.endsWith("okhttp3/RequestBody") && name.equals("create")) return true;
        if (owner.contains("ktor/client/") && (name.equals("execute") || name.startsWith("request") || name.equals("post")
                || name.equals("submitForm"))) return true;
        return owner.contains("apache/http/client/HttpClient") && name.equals("execute");
    }

    // ---------------------------------------------------------------- class file parser

    private static final class Parser {
        private final byte[] b;
        private final boolean library;
        private int p;
        private int[] tag;
        private int[] ra;
        private int[] rb;
        private String[] utf;

        Parser(byte[] b, boolean library) {
            this.b = b;
            this.library = library;
        }

        List<MethodInfo> parse() {
            if (u4() != 0xCAFEBABE) return List.of();
            p += 4; // version
            int n = u2();
            tag = new int[n];
            ra = new int[n];
            rb = new int[n];
            utf = new String[n];
            for (int i = 1; i < n; i++) {
                int t = u1();
                tag[i] = t;
                switch (t) {
                    case 1 -> {
                        int len = u2();
                        utf[i] = new String(b, p, len, StandardCharsets.UTF_8);
                        p += len;
                    }
                    case 3, 4 -> p += 4;
                    case 5, 6 -> {
                        p += 8;
                        i++;
                    }
                    case 7, 8, 16, 19, 20 -> ra[i] = u2();
                    case 9, 10, 11, 12, 17, 18 -> {
                        ra[i] = u2();
                        rb[i] = u2();
                    }
                    case 15 -> {
                        ra[i] = u1();
                        rb[i] = u2();
                    }
                    default -> throw new IllegalStateException("bad constant tag " + t);
                }
            }
            p += 2; // access
            String self = className(u2());
            p += 2; // super
            int ifaces = u2();
            p += ifaces * 2;
            int fields = u2();
            for (int i = 0; i < fields; i++) {
                p += 6;
                skipAttributes();
            }
            List<MethodInfo> out = new ArrayList<>();
            int methodCount = u2();
            for (int i = 0; i < methodCount; i++) {
                p += 2;
                String name = utf[u2()];
                String desc = utf[u2()];
                MethodInfo m = new MethodInfo(self, name, desc, library);
                int attrs = u2();
                for (int a = 0; a < attrs; a++) {
                    String an = utf[u2()];
                    int len = u4();
                    int end = p + len;
                    if ("Code".equals(an)) {
                        p += 4;
                        int codeLen = u4();
                        code(m, p, codeLen);
                    }
                    p = end;
                }
                out.add(m);
            }
            // class attributes: BootstrapMethods (for lambda targets)
            int cattrs = u2();
            List<int[]> bootstrapArgs = new ArrayList<>();
            for (int a = 0; a < cattrs; a++) {
                String an = utf[u2()];
                int len = u4();
                int end = p + len;
                if ("BootstrapMethods".equals(an)) {
                    int nb = u2();
                    for (int k = 0; k < nb; k++) {
                        p += 2;
                        int na = u2();
                        int[] args = new int[na];
                        for (int x = 0; x < na; x++) args[x] = u2();
                        bootstrapArgs.add(args);
                    }
                }
                p = end;
            }
            for (MethodInfo m : out) {
                for (int bsm : m.indyBootstraps) {
                    if (bsm >= bootstrapArgs.size()) continue;
                    for (int arg : bootstrapArgs.get(bsm)) {
                        if (arg > 0 && arg < tag.length && tag[arg] == 15) {
                            String[] ref = memberRef(rb[arg]);
                            if (ref != null) m.lambdaTargets.add(ref[0] + "." + ref[1] + ref[2]);
                        } else if (arg > 0 && arg < tag.length && tag[arg] == 8 && utf[ra[arg]] != null) {
                            m.strings.add(utf[ra[arg]]); // string concatenation recipe constants
                        }
                    }
                }
            }
            return out;
        }

        private void code(MethodInfo m, int start, int len) {
            int pc = 0;
            while (pc < len) {
                int at = start + pc;
                int op = b[at] & 0xFF;
                switch (op) {
                    case 0x12 -> ldc(m, b[at + 1] & 0xFF);
                    case 0x13 -> ldc(m, s2(at + 1));
                    case 0xb2, 0xb4 -> {
                        String[] r = memberRef(s2(at + 1));
                        if (r != null) m.fieldsRead.add(r[0] + "." + r[1]);
                    }
                    case 0xb3, 0xb5 -> {
                        String[] r = memberRef(s2(at + 1));
                        if (r != null) m.fieldsWritten.add(r[0] + "." + r[1]);
                    }
                    case 0xb6, 0xb7, 0xb8, 0xb9 -> {
                        String[] r = memberRef(s2(at + 1));
                        if (r != null) {
                            m.calls.add(r[0] + "." + r[1]);
                            m.callNames.add(r[1]);
                            if (isSinkCall(r[0], r[1])) m.directSink = true;
                            if (isProcessStart(r[0], r[1])) m.startsProcess = true;
                            if (isFileWrite(r[0], r[1])) m.writesFiles = true;
                            if (op == 0xb8 && DECRYPT_DESCRIPTORS.contains(r[2])) m.decryptTargets.add(r[0] + "." + r[1] + r[2]);
                        }
                    }
                    case 0xba -> {
                        int idx = s2(at + 1);
                        if (idx > 0 && idx < tag.length && tag[idx] == 18) m.indyBootstraps.add(ra[idx]);
                    }
                    case 0xbb -> m.instantiates.add(className(s2(at + 1)));
                    default -> {
                    }
                }
                pc += length(op, pc, start);
            }
        }

        private int length(int op, int pc, int start) {
            if (op <= 0x0f) return 1;
            if (op == 0x10 || op == 0x12 || (op >= 0x15 && op <= 0x19) || (op >= 0x36 && op <= 0x3a) || op == 0xa9 || op == 0xbc) return 2;
            if (op == 0x11 || op == 0x13 || op == 0x14 || op == 0x84 || (op >= 0x99 && op <= 0xa8)
                    || (op >= 0xb2 && op <= 0xb8) || op == 0xbb || op == 0xbd || op == 0xc0 || op == 0xc1
                    || op == 0xc6 || op == 0xc7) return 3;
            if (op == 0xc5) return 4;
            if (op == 0xb9 || op == 0xba || op == 0xc8 || op == 0xc9) return 5;
            if (op == 0xc4) return (b[start + pc + 1] & 0xFF) == 0x84 ? 6 : 4;
            if (op == 0xaa) { // tableswitch
                int q = pc + 1 + ((4 - (pc + 1) % 4) % 4);
                int low = s4(start + q + 4);
                int high = s4(start + q + 8);
                return q + 12 + (high - low + 1) * 4 - pc;
            }
            if (op == 0xab) { // lookupswitch
                int q = pc + 1 + ((4 - (pc + 1) % 4) % 4);
                int pairs = s4(start + q + 4);
                return q + 8 + pairs * 8 - pc;
            }
            return 1;
        }

        private void ldc(MethodInfo m, int idx) {
            if (idx > 0 && idx < tag.length && tag[idx] == 8) {
                String s = utf[ra[idx]];
                if (s != null) m.strings.add(s);
            }
        }

        /** @return {owner, name, desc} for a Field/Method/InterfaceMethod ref */
        private String[] memberRef(int idx) {
            if (idx <= 0 || idx >= tag.length || tag[idx] < 9 || tag[idx] > 11) return null;
            int nat = rb[idx];
            return new String[]{className(ra[idx]), utf[ra[nat]], utf[rb[nat]]};
        }

        private String className(int classIdx) {
            if (classIdx <= 0 || classIdx >= tag.length || tag[classIdx] != 7) return "?";
            return utf[ra[classIdx]];
        }

        private void skipAttributes() {
            int n = u2();
            for (int i = 0; i < n; i++) {
                p += 2;
                int len = u4(); // read first: "p += u4()" would use the old p
                p += len;
            }
        }

        private int u1() {
            return b[p++] & 0xFF;
        }

        private int u2() {
            int v = ((b[p] & 0xFF) << 8) | (b[p + 1] & 0xFF);
            p += 2;
            return v;
        }

        private int u4() {
            int v = ((b[p] & 0xFF) << 24) | ((b[p + 1] & 0xFF) << 16) | ((b[p + 2] & 0xFF) << 8) | (b[p + 3] & 0xFF);
            p += 4;
            return v;
        }

        private int s2(int at) {
            return ((b[at] & 0xFF) << 8) | (b[at + 1] & 0xFF);
        }

        private int s4(int at) {
            return ((b[at] & 0xFF) << 24) | ((b[at + 1] & 0xFF) << 16) | ((b[at + 2] & 0xFF) << 8) | (b[at + 3] & 0xFF);
        }
    }
}
