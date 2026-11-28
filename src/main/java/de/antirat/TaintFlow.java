package de.antirat;

import de.antirat.emu.ClassModel;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;

/**
 * Precise data-flow ("taint") analysis: follows the session token value itself through the operand stack, local
 * variables, fields, return values, lambdas and calls between methods, and reports where it reaches code that
 * sends data over the network.
 * <p>
 * Labels are bit sets: bit 0 = the token, bit i+1 = parameter i of the current method. Every method gets a summary
 * (which parameters reach a sink / the return value / a field), computed to a fixpoint, so flows through helper
 * methods and wrappers are found. Passing the token only to Mojang's {@code joinServer} is not a flow - but a decoy
 * {@code joinServer} call no longer hides a second path to a webhook.
 */
final class TaintFlow {

    private static final long TOKEN = 1L;
    private static final int MAX_ROUNDS = 6;

    /** Per-method result. */
    private static final class Summary {
        long paramToSink;
        long paramToReturn;
        boolean returnsToken;
        boolean sinks;
        final Set<String> paramFields = new HashSet<>();

        boolean sameAs(Summary o) {
            return o != null && paramToSink == o.paramToSink && paramToReturn == o.paramToReturn
                    && returnsToken == o.returnsToken && sinks == o.sinks && paramFields.equals(o.paramFields);
        }
    }

    private final Map<String, ClassModel> classes = new LinkedHashMap<>();
    private final Map<ClassModel.Method, Summary> summaries = new HashMap<>();
    private final Set<String> taintedFields = new HashSet<>();
    private final Set<String> libraryClasses = new HashSet<>();

    void add(ClassModel cm, boolean library) {
        classes.put(cm.name, cm);
        if (library) libraryClasses.add(cm.name);
    }

    /** "owner.method" of every method in which the token reaches a network sink. */
    List<FlowAnalyzer.Flow> findFlows() {
        RuleSet rules = RuleSet.get();
        Set<String> sources = Set.of(rules.constant("sourcemethods").split(","));
        String sanitizer = rules.constant("sanitizer");
        String cmdProp = rules.constant("cmdprop");
        String tokenField = rules.constant("tokenkey");
        for (int round = 0; round < MAX_ROUNDS; round++) {
            boolean changed = false;
            int fieldsBefore = taintedFields.size();
            for (ClassModel cm : classes.values()) {
                for (ClassModel.Method m : cm.methods.values()) {
                    if (m.code == null) continue;
                    Summary s;
                    try {
                        s = analyze(m, sources, sanitizer, cmdProp, tokenField);
                    } catch (RuntimeException e) {
                        continue; // unusual bytecode: skip this method
                    }
                    if (!s.sameAs(summaries.get(m))) {
                        summaries.put(m, s);
                        changed = true;
                    }
                }
            }
            if (!changed && taintedFields.size() == fieldsBefore) break;
        }
        List<FlowAnalyzer.Flow> out = new ArrayList<>();
        for (Map.Entry<ClassModel.Method, Summary> e : summaries.entrySet()) {
            if (e.getValue().sinks) {
                ClassModel.Method m = e.getKey();
                out.add(new FlowAnalyzer.Flow(m.owner.name + "." + m.name, libraryClasses.contains(m.owner.name)));
            }
        }
        return out;
    }

    // ------------------------------------------------------------------------------------------ analysis

    /** Abstract value: taint label, allocation id (objects created here), constant string, local it came from. */
    private record V(long label, int alloc, String constant, int fromLocal, boolean wide) {
        static final V EMPTY = new V(0, -1, null, -1, false);

        V withLabel(long l) {
            return new V(l, alloc, constant, fromLocal, wide);
        }

        V withWide(boolean w) {
            return new V(label, -1, null, -1, w);
        }
    }

    /** Operand stack that never underflows (unusual bytecode just yields empty labels). */
    private static final class Stk {
        final V[] a = new V[512];
        int sp;

        V pop() {
            return sp > 0 ? a[--sp] : V.EMPTY;
        }

        void push(V v) {
            if (sp < a.length) a[sp++] = v;
        }

        V top() {
            return sp > 0 ? a[sp - 1] : V.EMPTY;
        }

        void drop(int n) {
            sp = Math.max(0, sp - n);
        }
    }

    private Summary analyze(ClassModel.Method m, Set<String> sources, String sanitizer, String cmdProp, String tokenField) {
        Summary s = new Summary();
        byte[] c = m.code;
        ClassModel cm = m.owner;
        List<String> params = params(m.desc);
        V[] locals = new V[Math.max(m.maxLocals, params.size() * 2 + 2) + 2];
        java.util.Arrays.fill(locals, V.EMPTY);
        int li = 0;
        if (!m.isStatic()) locals[li++] = V.EMPTY;
        for (int i = 0; i < params.size(); i++) {
            long bit = i < 62 ? 1L << (i + 1) : 0;
            boolean w = params.get(i).equals("J") || params.get(i).equals("D");
            locals[li] = new V(bit, -1, null, li, w);
            li += w ? 2 : 1;
        }
        List<Long> objLabel = new ArrayList<>();
        Set<Integer> netObjects = new HashSet<>();
        boolean reflectsToken = !tokenField.isEmpty() && mentions(m, tokenField);
        Stk st = new Stk();
        int pc = 0;
        while (pc < c.length) {
            int op = c[pc] & 0xFF;
            int len = length(c, pc);
            switch (op) {
                case 0x00, 0x74, 0x75, 0x76, 0x77, 0x84, 0xc0 -> { }
                case 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x0b, 0x0c, 0x0d, 0x10, 0x11 -> st.push(V.EMPTY);
                case 0x09, 0x0a, 0x0e, 0x0f, 0x14 -> st.push(new V(0, -1, null, -1, true));
                case 0x12, 0x13 -> {
                    Object k = cm.constant(op == 0x12 ? c[pc + 1] & 0xFF : u2(c, pc + 1));
                    st.push(new V(0, -1, k instanceof String str ? str : null, -1, false));
                }
                case 0x15, 0x16, 0x17, 0x18, 0x19 -> st.push(load(locals, c[pc + 1] & 0xFF, op == 0x16 || op == 0x18));
                case 0x1a, 0x1b, 0x1c, 0x1d -> st.push(load(locals, op - 0x1a, false));
                case 0x1e, 0x1f, 0x20, 0x21 -> st.push(load(locals, op - 0x1e, true));
                case 0x22, 0x23, 0x24, 0x25 -> st.push(load(locals, op - 0x22, false));
                case 0x26, 0x27, 0x28, 0x29 -> st.push(load(locals, op - 0x26, true));
                case 0x2a, 0x2b, 0x2c, 0x2d -> st.push(load(locals, op - 0x2a, false));
                case 0x2e, 0x2f, 0x30, 0x31, 0x32, 0x33, 0x34, 0x35 -> {
                    st.pop();
                    V arr = st.pop();
                    st.push(new V(labelOf(arr, objLabel), -1, null, -1, op == 0x2f || op == 0x31));
                }
                case 0x36, 0x37, 0x38, 0x39, 0x3a -> setLocal(locals, c[pc + 1] & 0xFF, st.pop());
                case 0x3b, 0x3c, 0x3d, 0x3e -> setLocal(locals, op - 0x3b, st.pop());
                case 0x3f, 0x40, 0x41, 0x42 -> setLocal(locals, op - 0x3f, st.pop());
                case 0x43, 0x44, 0x45, 0x46 -> setLocal(locals, op - 0x43, st.pop());
                case 0x47, 0x48, 0x49, 0x4a -> setLocal(locals, op - 0x47, st.pop());
                case 0x4b, 0x4c, 0x4d, 0x4e -> setLocal(locals, op - 0x4b, st.pop());
                case 0x4f, 0x50, 0x51, 0x52, 0x53, 0x54, 0x55, 0x56 -> {
                    V val = st.pop();
                    st.pop();
                    V arr = st.pop();
                    taintObject(arr, labelOf(val, objLabel), objLabel, locals);
                }
                case 0x57 -> st.drop(1);
                case 0x58 -> st.drop(st.top().wide ? 1 : 2);
                case 0x59 -> {
                    V v = st.top();
                    if (st.sp == 0) st.push(v);
                    st.push(v);
                }
                case 0x5a, 0x5b -> {
                    V v = st.pop();
                    V w = st.pop();
                    st.push(v);
                    st.push(w);
                    st.push(v);
                }
                case 0x5c, 0x5d, 0x5e -> {
                    V v = st.pop();
                    if (v.wide) {
                        st.push(v);
                        st.push(v);
                    } else {
                        V w = st.pop();
                        st.push(w);
                        st.push(v);
                        st.push(w);
                        st.push(v);
                    }
                }
                case 0x5f -> {
                    V v = st.pop();
                    V w = st.pop();
                    st.push(v);
                    st.push(w);
                }
                case 0x60, 0x61, 0x62, 0x63, 0x64, 0x65, 0x66, 0x67, 0x68, 0x69, 0x6a, 0x6b, 0x6c, 0x6d, 0x6e, 0x6f,
                     0x70, 0x71, 0x72, 0x73, 0x78, 0x79, 0x7a, 0x7b, 0x7c, 0x7d, 0x7e, 0x7f, 0x80, 0x81, 0x82, 0x83 -> {
                    V b = st.pop();
                    V a = st.pop();
                    boolean w = (op <= 0x73 && (op - 0x60) % 2 == 1) || op == 0x79 || op == 0x7b || op == 0x7d
                            || op == 0x7f || op == 0x81 || op == 0x83;
                    st.push(new V(a.label | b.label, -1, null, -1, w));
                }
                case 0x85, 0x87, 0x8a, 0x8c, 0x8d, 0x8f -> st.push(st.pop().withWide(true));
                case 0x86, 0x88, 0x89, 0x8b, 0x8e, 0x90, 0x91, 0x92, 0x93 -> st.push(st.pop().withWide(false));
                case 0x94, 0x95, 0x96, 0x97, 0x98 -> {
                    st.drop(2);
                    st.push(V.EMPTY);
                }
                case 0x99, 0x9a, 0x9b, 0x9c, 0x9d, 0x9e, 0xc6, 0xc7, 0xc2, 0xc3 -> st.drop(1);
                case 0x9f, 0xa0, 0xa1, 0xa2, 0xa3, 0xa4, 0xa5, 0xa6 -> st.drop(2);
                case 0xa7, 0xc8, 0xa8, 0xa9, 0xc9, 0xaa, 0xab, 0xb1, 0xbf -> st.sp = 0; // next instruction: unknown stack
                case 0xac, 0xad, 0xae, 0xaf, 0xb0 -> {
                    long l = labelOf(st.pop(), objLabel);
                    if ((l & TOKEN) != 0) s.returnsToken = true;
                    s.paramToReturn |= l & ~TOKEN;
                    st.sp = 0;
                }
                case 0xb2, 0xb4 -> {
                    String[] r = cm.memberRef(u2(c, pc + 1));
                    if (op == 0xb4) st.pop();
                    boolean t = r != null && taintedFields.contains(r[0] + "." + r[1]);
                    st.push(new V(t ? TOKEN : 0, -1, null, -1, r != null && wide(r[2])));
                }
                case 0xb3, 0xb5 -> {
                    String[] r = cm.memberRef(u2(c, pc + 1));
                    V v = st.pop();
                    if (op == 0xb5) st.pop();
                    if (r != null) storeField(r[0] + "." + r[1], labelOf(v, objLabel), s);
                }
                case 0xb6, 0xb7, 0xb8, 0xb9 -> {
                    String[] r = cm.memberRef(u2(c, pc + 1));
                    if (r == null) {
                        st.sp = 0;
                        break;
                    }
                    List<String> ps = params(r[2]);
                    V[] args = new V[ps.size()];
                    for (int k = args.length - 1; k >= 0; k--) args[k] = st.pop();
                    V recv = op == 0xb8 ? null : st.pop();
                    V result = invoke(op, r, args, recv, s, objLabel, netObjects, locals, sources, sanitizer, cmdProp, reflectsToken);
                    if (!r[2].endsWith(")V")) st.push(result);
                }
                case 0xba -> {
                    String[] r = cm.indy(u2(c, pc + 1));
                    if (r == null) {
                        st.sp = 0;
                        break;
                    }
                    List<String> ps = params(r[2]);
                    long union = 0;
                    V[] args = new V[ps.size()];
                    for (int k = args.length - 1; k >= 0; k--) {
                        args[k] = st.pop();
                        union |= labelOf(args[k], objLabel);
                    }
                    if (r[0].endsWith("LambdaMetafactory.metafactory") || r[0].endsWith("LambdaMetafactory.altMetafactory")) {
                        String[] target = cm.lambdaTarget(Integer.parseInt(r[3]));
                        Summary t = target != null ? summary(target[0], target[1] + target[2]) : null;
                        if (t != null) {
                            for (int k = 0; k < args.length && k < 62; k++) {
                                long l = labelOf(args[k], objLabel);
                                if (l != 0 && (t.paramToSink & (1L << (k + 1))) != 0) sink(s, l);
                            }
                        }
                    }
                    st.push(new V(union, -1, null, -1, false));
                }
                case 0xbb, 0xbc, 0xbd, 0xc5 -> {
                    if (op == 0xbc || op == 0xbd) st.pop();
                    if (op == 0xc5) st.drop(c[pc + 3] & 0xFF);
                    objLabel.add(0L);
                    st.push(new V(0, objLabel.size() - 1, null, -1, false));
                }
                case 0xbe, 0xc1 -> {
                    st.pop();
                    st.push(V.EMPTY);
                }
                case 0xc4 -> {
                    int wop = c[pc + 1] & 0xFF;
                    int idx = u2(c, pc + 2);
                    if (wop >= 0x15 && wop <= 0x19) st.push(load(locals, idx, wop == 0x16 || wop == 0x18));
                    else if (wop >= 0x36 && wop <= 0x3a) setLocal(locals, idx, st.pop());
                }
                default -> st.sp = 0;
            }
            pc += len;
        }
        return s;
    }

    private static void setLocal(V[] locals, int idx, V v) {
        if (idx >= 0 && idx < locals.length) locals[idx] = new V(v.label, v.alloc, v.constant, idx, v.wide);
    }

    private V invoke(int op, String[] r, V[] args, V recv, Summary s, List<Long> objLabel, Set<Integer> netObjects,
                     V[] locals, Set<String> sources, String sanitizer, String cmdProp, boolean reflectsToken) {
        String owner = r[0];
        String name = r[1];
        long argsUnion = 0;
        for (V a : args) argsUnion |= labelOf(a, objLabel);
        long recvLabel = recv != null ? labelOf(recv, objLabel) : 0;

        // sources
        if (sources.contains(name)) return new V(TOKEN, -1, null, -1, false);
        if (owner.equals("java/lang/System") && name.equals("getProperty") && args.length > 0
                && Objects.equals(args[0].constant, cmdProp)) return new V(TOKEN, -1, null, -1, false);
        if (reflectsToken && (owner.equals("java/lang/reflect/Field") && name.startsWith("get")
                || owner.equals("java/lang/invoke/VarHandle") && name.startsWith("get")
                || owner.equals("java/lang/invoke/MethodHandle") && name.startsWith("invoke"))) {
            return new V(TOKEN, -1, null, -1, false);
        }
        // Mojang login: the token going to joinServer is legitimate (and does not taint anything)
        if (name.equals(sanitizer)) return V.EMPTY;

        // mod code: use its summary
        Summary t = summary(owner, name + r[2]);
        if (t != null) {
            long result = t.returnsToken ? TOKEN : 0;
            for (int k = 0; k < args.length && k < 62; k++) {
                long l = labelOf(args[k], objLabel);
                if (l == 0) continue;
                long bit = 1L << (k + 1);
                if ((t.paramToSink & bit) != 0) sink(s, l);
                if ((t.paramToReturn & bit) != 0) result |= l;
                if (!t.paramFields.isEmpty()) for (String f : t.paramFields) storeField(f, l, s);
            }
            return new V(result, -1, null, -1, wide(r[2].substring(r[2].indexOf(')') + 1)));
        }

        // JDK / library code
        boolean recvIsNet = recv != null && recv.alloc >= 0 && netObjects.contains(recv.alloc);
        boolean net = isNetworkOwner(owner) || recvIsNet;
        if (net && argsUnion != 0) sink(s, argsUnion);
        if (net && recvLabel != 0 && isSendName(name)) sink(s, recvLabel);
        if (argsUnion != 0 && recv != null) taintObject(recv, argsUnion, objLabel, locals);
        // constructors: wrappers around network streams are network streams too
        if (op == 0xb7 && name.equals("<init>") && recv != null && recv.alloc >= 0) {
            boolean wrapsNet = false;
            for (V a : args) if (a.alloc >= 0 && netObjects.contains(a.alloc)) wrapsNet = true;
            if (isNetworkOwner(owner) || wrapsNet) netObjects.add(recv.alloc);
        }
        long result = argsUnion | recvLabel;
        int alloc = -1;
        if (net) {
            objLabel.add(result);
            alloc = objLabel.size() - 1;
            netObjects.add(alloc); // e.g. URLConnection.getOutputStream()
        }
        return new V(result, alloc, null, -1, wide(r[2].substring(r[2].indexOf(')') + 1)));
    }

    /** Networking APIs: data passed to these leaves the PC (also relocated copies of the libraries). */
    static boolean isNetworkOwner(String owner) {
        if (owner.startsWith("java/net/") && !owner.equals("java/net/URLEncoder") && !owner.equals("java/net/URLDecoder")
                && !owner.equals("java/net/InetAddress") && !owner.startsWith("java/net/Inet")) return true;
        return owner.startsWith("javax/net/") || owner.startsWith("java/nio/channels/SocketChannel")
                || owner.startsWith("java/nio/channels/AsynchronousSocketChannel") || owner.startsWith("java/nio/channels/DatagramChannel")
                || owner.contains("okhttp3/") || owner.contains("ktor/client/") || owner.contains("ktor/network/")
                || owner.contains("apache/http/") || owner.contains("apache/hc/") || owner.contains("netty/channel/")
                || owner.contains("netty/bootstrap/") || owner.contains("netty/handler/codec/http")
                || owner.contains("java_websocket/") || owner.contains("neovisionaries/ws/")
                || owner.contains("unirest/") || owner.contains("retrofit2/");
    }

    private static boolean isSendName(String n) {
        return n.equals("send") || n.equals("sendAsync") || n.equals("execute") || n.equals("enqueue") || n.startsWith("write")
                || n.equals("connect") || n.equals("post") || n.equals("put") || n.equals("submitForm");
    }

    private void sink(Summary s, long label) {
        if ((label & TOKEN) != 0) s.sinks = true;
        s.paramToSink |= label & ~TOKEN;
    }

    private void storeField(String field, long label, Summary s) {
        if ((label & TOKEN) != 0) taintedFields.add(field);
        if ((label & ~TOKEN) != 0) s.paramFields.add(field);
    }

    private Summary summary(String owner, String nameDesc) {
        for (String c = owner; c != null; ) {
            ClassModel cm = classes.get(c);
            if (cm == null) return null;
            ClassModel.Method m = cm.methods.get(nameDesc);
            if (m != null) return summaries.getOrDefault(m, EMPTY_SUMMARY);
            c = cm.superName;
        }
        return null;
    }

    private static final Summary EMPTY_SUMMARY = new Summary();

    private static long labelOf(V v, List<Long> objLabel) {
        long l = v.label;
        if (v.alloc >= 0 && v.alloc < objLabel.size()) l |= objLabel.get(v.alloc);
        return l;
    }

    /** A value was added into an object (append, put, array store): the object now carries the label. */
    private static void taintObject(V obj, long label, List<Long> objLabel, V[] locals) {
        if (label == 0) return;
        if (obj.alloc >= 0 && obj.alloc < objLabel.size()) objLabel.set(obj.alloc, objLabel.get(obj.alloc) | label);
        if (obj.fromLocal >= 0 && obj.fromLocal < locals.length) {
            V l = locals[obj.fromLocal];
            locals[obj.fromLocal] = l.withLabel(l.label | label);
        }
    }

    private static V load(V[] locals, int idx, boolean wide) {
        V v = idx < locals.length && locals[idx] != null ? locals[idx] : V.EMPTY;
        return new V(v.label, v.alloc, v.constant, idx, wide);
    }

    private static boolean wide(String desc) {
        return desc.startsWith("J") || desc.startsWith("D");
    }

    private static boolean mentions(ClassModel.Method m, String s) {
        byte[] c = m.code;
        for (int pc = 0; pc + 1 < c.length; pc++) {
            int op = c[pc] & 0xFF;
            if (op == 0x12 && Objects.equals(m.owner.constant(c[pc + 1] & 0xFF), s)) return true;
            if (op == 0x13 && pc + 2 < c.length && Objects.equals(m.owner.constant(u2(c, pc + 1)), s)) return true;
        }
        return false;
    }

    static List<String> params(String desc) {
        List<String> out = new ArrayList<>();
        int i = 1;
        while (i < desc.length() && desc.charAt(i) != ')') {
            int st = i;
            while (desc.charAt(i) == '[') i++;
            if (desc.charAt(i) == 'L') i = desc.indexOf(';', i);
            i++;
            out.add(desc.substring(st, i));
        }
        return out;
    }

    private static int u2(byte[] c, int i) {
        return ((c[i] & 0xFF) << 8) | (c[i + 1] & 0xFF);
    }

    private static int s4(byte[] c, int i) {
        return ((c[i] & 0xFF) << 24) | ((c[i + 1] & 0xFF) << 16) | ((c[i + 2] & 0xFF) << 8) | (c[i + 3] & 0xFF);
    }

    static int length(byte[] b, int pc) {
        int op = b[pc] & 0xFF;
        if (op <= 0x0f) return 1;
        if (op == 0x10 || op == 0x12 || (op >= 0x15 && op <= 0x19) || (op >= 0x36 && op <= 0x3a) || op == 0xa9 || op == 0xbc) return 2;
        if (op == 0x11 || op == 0x13 || op == 0x14 || op == 0x84 || (op >= 0x99 && op <= 0xa8)
                || (op >= 0xb2 && op <= 0xb8) || op == 0xbb || op == 0xbd || op == 0xc0 || op == 0xc1
                || op == 0xc6 || op == 0xc7) return 3;
        if (op == 0xc5) return 4;
        if (op == 0xb9 || op == 0xba || op == 0xc8 || op == 0xc9) return 5;
        if (op == 0xc4) return (b[pc + 1] & 0xFF) == 0x84 ? 6 : 4;
        if (op == 0xaa) {
            int q = pc + 1 + ((4 - (pc + 1) % 4) % 4);
            int low = s4(b, q + 4);
            int high = s4(b, q + 8);
            return q + 12 + (high - low + 1) * 4 - pc;
        }
        if (op == 0xab) {
            int q = pc + 1 + ((4 - (pc + 1) % 4) % 4);
            return q + 8 + s4(b, q + 4) * 8 - pc;
        }
        return 1;
    }
}
