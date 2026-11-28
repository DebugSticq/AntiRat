package de.antirat.emu;

import de.antirat.emu.ClassModel.Method;
import de.antirat.emu.Values.ClassRef;
import de.antirat.emu.Values.EmuObject;
import de.antirat.emu.Values.EmuThrowable;
import de.antirat.emu.Values.Uninit;

import java.lang.reflect.Array;
import java.nio.charset.StandardCharsets;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.IdentityHashMap;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * Recovers strings that obfuscated mods only build at runtime (XOR/AES/Base64 string encryption, stack-trace keyed
 * decryptors, string pools filled in static initializers).
 * <p>
 * A small bytecode interpreter runs the mod's static initializers and methods - but nothing is really executed:
 * values that come from outside (parameters, files, network, unsupported JDK calls) are "unknown", branches on
 * unknown values simply fall through, and only pure JDK helpers (strings, numbers, arrays, Base64, crypto) are
 * called (see {@link Jdk}). Every string created along the way is collected and scanned with the normal rules.
 * Hard limits on steps, time, call depth and allocations keep it safe inside the game.
 */
public final class Emulator {

    private static final int MAX_DEPTH = 24;
    private static final int MAX_ARRAY = 1_000_000;
    private static final long MAX_ALLOCATED = 16_000_000L;
    private static final int MAX_STRINGS = 4000;
    private static final int METHOD_STEPS = 40_000;
    private static final int CLINIT_STEPS = 400_000;
    private static final long MAX_CLASS_BYTES = 48L << 20;

    private final Map<String, ClassModel> classes = new LinkedHashMap<>();
    private final Map<String, Map<String, Object>> statics = new HashMap<>();
    private final Set<String> initialized = new HashSet<>();
    private final Set<String> knownStrings = new HashSet<>();
    private final Map<String, Set<String>> found = new LinkedHashMap<>();
    /** Strings that came out of a decoding step (char/byte arithmetic, Base64, crypto) rather than concatenation. */
    private final Set<String> decoded = new HashSet<>();
    private final Set<Object> charBuilt = Collections.newSetFromMap(new IdentityHashMap<>());
    private final Set<Object> poisoned = Collections.newSetFromMap(new IdentityHashMap<>());
    private final ArrayDeque<Method> callStack = new ArrayDeque<>();
    private long classBytes;
    private long allocated;
    private long totalBudget;
    private long deadline;
    private long steps;
    private long limit;
    private String currentClass = "?";
    private int stringCount;

    private static final class Abort extends RuntimeException {
        Abort() {
            super(null, null, false, false);
        }
    }

    /** A thrown value travelling up the emulated call stack. */
    private static final class EmuThrow extends RuntimeException {
        final Object value;

        EmuThrow(Object value) {
            super(null, null, false, false);
            this.value = value;
        }
    }

    /** Adds a class of the mod (library classes are not added: calls into them give unknown results). */
    public void addClass(byte[] bytes, Set<String> constantPoolStrings) {
        ClassModel c = ClassModel.parse(bytes);
        if (c != null) addClass(c, bytes.length, constantPoolStrings);
    }

    public void addClass(ClassModel c, int size, Set<String> constantPoolStrings) {
        if (classBytes + size > MAX_CLASS_BYTES) return;
        classes.put(c.name, c);
        classBytes += size;
        knownStrings.addAll(constantPoolStrings);
    }

    public int classCount() {
        return classes.size();
    }

    /**
     * Runs static initializers and every method (parameters unknown).
     * @param totalSteps instruction budget for the whole jar
     * @param millis     time budget for the whole jar
     * @return class -> strings that were built at runtime and are not plain constants
     */
    public Map<String, Set<String>> run(long totalSteps, long millis) {
        totalBudget = totalSteps;
        deadline = System.nanoTime() + millis * 1_000_000L;
        try {
            for (ClassModel c : classes.values()) {
                if (outOfBudget()) break;
                ensureInit(c.name);
            }
            // methods that call a string-returning helper of the mod first (typical decryptor call sites)
            List<Method> first = new ArrayList<>();
            List<Method> rest = new ArrayList<>();
            for (ClassModel c : classes.values()) {
                for (Method m : c.methods.values()) {
                    if (m.code == null || m.name.equals("<clinit>")) continue;
                    (callsStringHelper(m) ? first : rest).add(m);
                }
            }
            for (List<Method> list : List.of(first, rest)) {
                for (Method m : list) {
                    if (outOfBudget()) return found;
                    runEntry(m);
                }
            }
        } catch (Abort ignored) {
            // budget exhausted
        }
        return found;
    }

    /** Does the method call a static mod method that returns a String (scan of invokestatic instructions)? */
    private boolean callsStringHelper(Method m) {
        byte[] c = m.code;
        for (int pc = 0; pc + 2 < c.length; pc++) {
            if ((c[pc] & 0xFF) != 0xb8) continue;
            String[] r = m.owner.memberRef(u2(c, pc + 1));
            if (r != null && r[2] != null && r[2].endsWith(")Ljava/lang/String;") && classes.containsKey(r[0])) return true;
        }
        return false;
    }

    private boolean outOfBudget() {
        return totalBudget <= 0 || System.nanoTime() > deadline || stringCount >= MAX_STRINGS;
    }

    private void runEntry(Method m) {
        List<String> params = params(m.desc);
        Object[] args = new Object[params.size()];
        java.util.Arrays.fill(args, Values.UNKNOWN);
        Object self = m.isStatic() ? null : new EmuObject(m.owner.name);
        limit = Math.min(METHOD_STEPS, totalBudget);
        steps = 0;
        try {
            invoke(m, self, args, 0);
        } catch (Abort | EmuThrow e) {
            // fine: everything found so far is kept
        } catch (RuntimeException | StackOverflowError e) {
            // emulator limitation - ignore this method
        } finally {
            totalBudget -= steps;
        }
    }

    private void ensureInit(String cls) {
        if (initialized.contains(cls)) return;
        ClassModel c = classes.get(cls);
        initialized.add(cls);
        if (c == null) return;
        Map<String, Object> st = statics.computeIfAbsent(cls, k -> new HashMap<>());
        for (ClassModel.Field f : c.fields) {
            if ((f.access & 0x0008) != 0) st.put(f.name, f.constant != null ? f.constant : Values.defaultFor(f.desc));
        }
        if (c.superName != null) ensureInit(c.superName);
        Method clinit = c.methods.get("<clinit>()V");
        if (clinit == null || clinit.code == null) return;
        long savedSteps = steps;
        long savedLimit = limit;
        steps = 0;
        limit = Math.min(CLINIT_STEPS, totalBudget);
        try {
            invoke(clinit, null, new Object[0], 0);
        } catch (Abort | EmuThrow e) {
            // keep what was initialized
        } catch (RuntimeException | StackOverflowError e) {
            // ignore
        } finally {
            totalBudget -= steps;
            steps = savedSteps;
            limit = savedLimit;
        }
        // string pools: static String[] / char[] fields filled by the initializer
        for (Object v : st.values()) collect(v, cls, 0);
    }

    private void collect(Object v, String cls, int depth) {
        if (v instanceof String s) {
            record(s, cls);
        } else if (v instanceof char[] cs && cs.length >= 4 && cs.length <= 4096) {
            recordDecoded(new String(cs), cls);
        } else if (v instanceof Object[] arr && depth < 2) {
            for (int i = 0; i < Math.min(arr.length, 20000); i++) collect(arr[i], cls, depth + 1);
        }
    }

    /** True if the string was decoded (not just concatenated from constants). */
    public boolean isDecoded(String s) {
        return decoded.contains(s);
    }

    private void recordDecoded(String s, String cls) {
        if (s != null && s.length() >= 4) decoded.add(s);
        record(s, cls);
    }

    private void record(String s, String cls) {
        if (s == null || s.length() < 4 || s.length() > 4096 || knownStrings.contains(s)) return;
        int printable = 0;
        for (int i = 0; i < s.length(); i++) {
            char ch = s.charAt(i);
            if (ch >= 0x20 && ch < 0x7F) printable++;
        }
        if (printable * 10 < s.length() * 9) return;
        Set<String> set = found.computeIfAbsent(cls, k -> new LinkedHashSet<>());
        if (set.add(s)) stringCount++;
    }

    private void recordBytes(byte[] b, String cls) {
        if (b.length >= 6 && b.length <= 4096) recordDecoded(new String(b, StandardCharsets.ISO_8859_1), cls);
    }

    // ------------------------------------------------------------------------------------ interpreter

    private Object invoke(Method m, Object self, Object[] args, int depth) {
        if (depth > MAX_DEPTH || m.code == null) return Values.UNKNOWN;
        Object[] locals = new Object[Math.max(m.maxLocals, args.length + 1) + 2];
        int li = 0;
        if (!m.isStatic()) locals[li++] = self;
        List<String> params = params(m.desc);
        for (int i = 0; i < args.length; i++) {
            locals[li] = args[i];
            li += params.get(i).equals("J") || params.get(i).equals("D") ? 2 : 1;
        }
        callStack.push(m);
        String savedClass = currentClass;
        currentClass = m.owner.name;
        try {
            return execute(m, locals, depth);
        } finally {
            callStack.pop();
            currentClass = savedClass;
        }
    }

    /** An unexplored branch of the entry method (both sides of unknown conditions are explored there). */
    private record Alt(int pc, Object[] stack, int sp, Object[] locals) {}

    private static final int MAX_ALTS = 48;

    private Object execute(Method m, Object[] locals, int depth) {
        byte[] c = m.code;
        ClassModel cm = m.owner;
        Object[] stack = new Object[256];
        int sp = 0;
        int pc = 0;
        ArrayDeque<Alt> alts = depth == 0 ? new ArrayDeque<>() : null;
        Set<Integer> forked = depth == 0 ? new HashSet<>() : null;
        int[] forks = {0};
        while (true) {
            if (++steps > limit) throw new Abort();
            if ((steps & 1023) == 0 && System.nanoTime() > deadline) throw new Abort();
            if (pc < 0 || pc >= c.length) throw new Abort();
            if (sp > 250) throw new Abort();
            int op = c[pc] & 0xFF;
            int next = pc + 1;
            try {
                switch (op) {
                    case 0x00 -> { }
                    case 0x01 -> stack[sp++] = null;
                    case 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08 -> stack[sp++] = op - 0x03;
                    case 0x09, 0x0a -> stack[sp++] = (long) (op - 0x09);
                    case 0x0b, 0x0c, 0x0d -> stack[sp++] = (float) (op - 0x0b);
                    case 0x0e, 0x0f -> stack[sp++] = (double) (op - 0x0e);
                    case 0x10 -> {
                        stack[sp++] = (int) c[pc + 1];
                        next = pc + 2;
                    }
                    case 0x11 -> {
                        stack[sp++] = (int) (short) u2(c, pc + 1);
                        next = pc + 3;
                    }
                    case 0x12 -> {
                        stack[sp++] = constant(cm, c[pc + 1] & 0xFF);
                        next = pc + 2;
                    }
                    case 0x13, 0x14 -> {
                        stack[sp++] = constant(cm, u2(c, pc + 1));
                        next = pc + 3;
                    }
                    case 0x15, 0x16, 0x17, 0x18, 0x19 -> {
                        stack[sp++] = locals[c[pc + 1] & 0xFF];
                        next = pc + 2;
                    }
                    case 0x1a, 0x1b, 0x1c, 0x1d -> stack[sp++] = locals[op - 0x1a];
                    case 0x1e, 0x1f, 0x20, 0x21 -> stack[sp++] = locals[op - 0x1e];
                    case 0x22, 0x23, 0x24, 0x25 -> stack[sp++] = locals[op - 0x22];
                    case 0x26, 0x27, 0x28, 0x29 -> stack[sp++] = locals[op - 0x26];
                    case 0x2a, 0x2b, 0x2c, 0x2d -> stack[sp++] = locals[op - 0x2a];
                    case 0x2e, 0x2f, 0x30, 0x31, 0x32, 0x33, 0x34, 0x35 -> {
                        Object idx = stack[--sp];
                        Object arr = stack[--sp];
                        stack[sp++] = arrayLoad(arr, idx, op);
                    }
                    case 0x36, 0x37, 0x38, 0x39, 0x3a -> {
                        store(locals, c[pc + 1] & 0xFF, stack[--sp]);
                        next = pc + 2;
                    }
                    case 0x3b, 0x3c, 0x3d, 0x3e -> store(locals, op - 0x3b, stack[--sp]);
                    case 0x3f, 0x40, 0x41, 0x42 -> store(locals, op - 0x3f, stack[--sp]);
                    case 0x43, 0x44, 0x45, 0x46 -> store(locals, op - 0x43, stack[--sp]);
                    case 0x47, 0x48, 0x49, 0x4a -> store(locals, op - 0x47, stack[--sp]);
                    case 0x4b, 0x4c, 0x4d, 0x4e -> store(locals, op - 0x4b, stack[--sp]);
                    case 0x4f, 0x50, 0x51, 0x52, 0x53, 0x54, 0x55, 0x56 -> {
                        Object val = stack[--sp];
                        Object idx = stack[--sp];
                        Object arr = stack[--sp];
                        arrayStore(arr, idx, val, op);
                    }
                    case 0x57 -> sp--;
                    case 0x58 -> sp -= Values.isWide(stack[sp - 1]) ? 1 : 2;
                    case 0x59 -> {
                        stack[sp] = stack[sp - 1];
                        sp++;
                    }
                    case 0x5a -> { // dup_x1
                        Object v1 = stack[sp - 1];
                        Object v2 = stack[sp - 2];
                        stack[sp - 2] = v1;
                        stack[sp - 1] = v2;
                        stack[sp++] = v1;
                    }
                    case 0x5b -> { // dup_x2
                        Object v1 = stack[sp - 1];
                        if (Values.isWide(stack[sp - 2])) {
                            Object v2 = stack[sp - 2];
                            stack[sp - 2] = v1;
                            stack[sp - 1] = v2;
                            stack[sp++] = v1;
                        } else {
                            Object v2 = stack[sp - 2];
                            Object v3 = stack[sp - 3];
                            stack[sp - 3] = v1;
                            stack[sp - 2] = v3;
                            stack[sp - 1] = v2;
                            stack[sp++] = v1;
                        }
                    }
                    case 0x5c -> { // dup2
                        if (Values.isWide(stack[sp - 1])) {
                            stack[sp] = stack[sp - 1];
                            sp++;
                        } else {
                            stack[sp] = stack[sp - 2];
                            stack[sp + 1] = stack[sp - 1];
                            sp += 2;
                        }
                    }
                    case 0x5d -> { // dup2_x1
                        if (Values.isWide(stack[sp - 1])) {
                            Object v1 = stack[sp - 1];
                            Object v2 = stack[sp - 2];
                            stack[sp - 2] = v1;
                            stack[sp - 1] = v2;
                            stack[sp++] = v1;
                        } else {
                            Object v1 = stack[sp - 1];
                            Object v2 = stack[sp - 2];
                            Object v3 = stack[sp - 3];
                            stack[sp - 3] = v2;
                            stack[sp - 2] = v1;
                            stack[sp - 1] = v3;
                            stack[sp++] = v2;
                            stack[sp++] = v1;
                        }
                    }
                    case 0x5e -> throw new Abort(); // dup2_x2: never produced by javac for our cases
                    case 0x5f -> {
                        Object v = stack[sp - 1];
                        stack[sp - 1] = stack[sp - 2];
                        stack[sp - 2] = v;
                    }
                    case 0x60, 0x61, 0x62, 0x63, 0x64, 0x65, 0x66, 0x67, 0x68, 0x69, 0x6a, 0x6b, 0x6c, 0x6d, 0x6e, 0x6f,
                         0x70, 0x71, 0x72, 0x73, 0x78, 0x79, 0x7a, 0x7b, 0x7c, 0x7d, 0x7e, 0x7f, 0x80, 0x81, 0x82, 0x83 -> {
                        Object b = stack[--sp];
                        Object a = stack[--sp];
                        stack[sp++] = arith(op, a, b);
                    }
                    case 0x74 -> stack[sp - 1] = stack[sp - 1] instanceof Integer i ? -i : Values.UNKNOWN;
                    case 0x75 -> stack[sp - 1] = stack[sp - 1] instanceof Long l ? -l : Values.UNKNOWN;
                    case 0x76 -> stack[sp - 1] = stack[sp - 1] instanceof Float f ? -f : Values.UNKNOWN;
                    case 0x77 -> stack[sp - 1] = stack[sp - 1] instanceof Double d ? -d : Values.UNKNOWN;
                    case 0x84 -> {
                        int idx = c[pc + 1] & 0xFF;
                        locals[idx] = locals[idx] instanceof Integer i ? i + c[pc + 2] : Values.UNKNOWN;
                        next = pc + 3;
                    }
                    case 0x85, 0x86, 0x87, 0x88, 0x89, 0x8a, 0x8b, 0x8c, 0x8d, 0x8e, 0x8f, 0x90, 0x91, 0x92, 0x93 ->
                            stack[sp - 1] = convert(op, stack[sp - 1]);
                    case 0x94, 0x95, 0x96, 0x97, 0x98 -> {
                        Object b = stack[--sp];
                        Object a = stack[--sp];
                        stack[sp++] = compare(op, a, b);
                    }
                    case 0x99, 0x9a, 0x9b, 0x9c, 0x9d, 0x9e -> {
                        Object v = stack[--sp];
                        if (v instanceof Integer i) {
                            boolean t = switch (op) {
                                case 0x99 -> i == 0;
                                case 0x9a -> i != 0;
                                case 0x9b -> i < 0;
                                case 0x9c -> i >= 0;
                                case 0x9d -> i > 0;
                                default -> i <= 0;
                            };
                            next = t ? pc + (short) u2(c, pc + 1) : pc + 3;
                        } else {
                            fork(alts, forked, forks, pc + (short) u2(c, pc + 1), stack, sp, locals);
                            next = pc + 3; // unknown: fall through (the other side is explored later at depth 0)
                        }
                    }
                    case 0x9f, 0xa0, 0xa1, 0xa2, 0xa3, 0xa4 -> {
                        Object b = stack[--sp];
                        Object a = stack[--sp];
                        if (a instanceof Integer x && b instanceof Integer y) {
                            boolean t = switch (op) {
                                case 0x9f -> x.intValue() == y.intValue();
                                case 0xa0 -> x.intValue() != y.intValue();
                                case 0xa1 -> x < y;
                                case 0xa2 -> x >= y;
                                case 0xa3 -> x > y;
                                default -> x <= y;
                            };
                            next = t ? pc + (short) u2(c, pc + 1) : pc + 3;
                        } else {
                            fork(alts, forked, forks, pc + (short) u2(c, pc + 1), stack, sp, locals);
                            next = pc + 3;
                        }
                    }
                    case 0xa5, 0xa6 -> {
                        Object b = stack[--sp];
                        Object a = stack[--sp];
                        if (a == Values.UNKNOWN || b == Values.UNKNOWN) {
                            fork(alts, forked, forks, pc + (short) u2(c, pc + 1), stack, sp, locals);
                            next = pc + 3;
                        } else {
                            boolean same = a == b;
                            next = (op == 0xa5) == same ? pc + (short) u2(c, pc + 1) : pc + 3;
                        }
                    }
                    case 0xa7 -> next = pc + (short) u2(c, pc + 1);
                    case 0xc8 -> next = pc + s4(c, pc + 1);
                    case 0xa8, 0xa9, 0xc9 -> throw new Abort();
                    case 0xaa -> {
                        int q = pc + 1 + ((4 - (pc + 1) % 4) % 4);
                        int def = s4(c, q);
                        int low = s4(c, q + 4);
                        int high = s4(c, q + 8);
                        Object v = stack[--sp];
                        if (!(v instanceof Integer i)) {
                            for (int k = 0; k <= Math.min(high - low, 16); k++) {
                                fork(alts, forked, forks, pc + s4(c, q + 12 + k * 4), stack, sp, locals);
                            }
                            next = pc + def;
                        } else {
                            next = i < low || i > high ? pc + def : pc + s4(c, q + 12 + (i - low) * 4);
                        }
                    }
                    case 0xab -> {
                        int q = pc + 1 + ((4 - (pc + 1) % 4) % 4);
                        int def = s4(c, q);
                        int pairs = s4(c, q + 4);
                        Object v = stack[--sp];
                        next = pc + def;
                        if (!(v instanceof Integer)) {
                            for (int k = 0; k < Math.min(pairs, 16); k++) fork(alts, forked, forks, pc + s4(c, q + 12 + k * 8), stack, sp, locals);
                        }
                        if (v instanceof Integer i) {
                            for (int k = 0; k < pairs; k++) {
                                if (s4(c, q + 8 + k * 8) == i) {
                                    next = pc + s4(c, q + 12 + k * 8);
                                    break;
                                }
                            }
                        }
                    }
                    case 0xac, 0xad, 0xae, 0xaf, 0xb0, 0xb1 -> {
                        if (alts != null && !alts.isEmpty()) {
                            Alt a = alts.pop();
                            System.arraycopy(a.stack, 0, stack, 0, a.stack.length);
                            sp = a.sp;
                            System.arraycopy(a.locals, 0, locals, 0, a.locals.length);
                            next = a.pc;
                        } else {
                            return op == 0xb1 ? null : stack[--sp];
                        }
                    }
                    case 0xb2 -> {
                        String[] r = cm.memberRef(u2(c, pc + 1));
                        stack[sp++] = getStatic(r);
                        next = pc + 3;
                    }
                    case 0xb3 -> {
                        String[] r = cm.memberRef(u2(c, pc + 1));
                        putStatic(r, stack[--sp]);
                        next = pc + 3;
                    }
                    case 0xb4 -> {
                        String[] r = cm.memberRef(u2(c, pc + 1));
                        Object obj = stack[--sp];
                        if (obj instanceof EmuObject e) {
                            Object v = e.fields.get(r[1]);
                            stack[sp++] = v != null || e.fields.containsKey(r[1]) ? v : Values.defaultFor(r[2]);
                        } else {
                            stack[sp++] = Values.UNKNOWN;
                        }
                        next = pc + 3;
                    }
                    case 0xb5 -> {
                        String[] r = cm.memberRef(u2(c, pc + 1));
                        Object v = stack[--sp];
                        Object obj = stack[--sp];
                        if (obj instanceof EmuObject e) e.fields.put(r[1], v);
                        next = pc + 3;
                    }
                    case 0xb6, 0xb7, 0xb8, 0xb9 -> {
                        String[] r = cm.memberRef(u2(c, pc + 1));
                        if (r == null) throw new Abort();
                        List<String> params = params(r[2]);
                        Object[] args = new Object[params.size()];
                        for (int k = args.length - 1; k >= 0; k--) args[k] = stack[--sp];
                        Object recv = op == 0xb8 ? null : stack[--sp];
                        Object result = call(op, r[0], r[1], r[2], recv, args, depth, stack, sp, locals);
                        if (!r[2].endsWith(")V")) stack[sp++] = result;
                        next = pc + (op == 0xb9 ? 5 : 3);
                    }
                    case 0xba -> {
                        String[] r = cm.indy(u2(c, pc + 1));
                        if (r == null) throw new Abort();
                        List<String> params = params(r[2]);
                        Object[] args = new Object[params.size()];
                        for (int k = args.length - 1; k >= 0; k--) args[k] = stack[--sp];
                        stack[sp++] = indy(cm, r, params, args);
                        next = pc + 5;
                    }
                    case 0xbb -> {
                        String cls = cm.className(u2(c, pc + 1));
                        if (classes.containsKey(cls)) {
                            ensureInit(cls);
                            stack[sp++] = new EmuObject(cls);
                        } else if (Jdk.constructible(cls) || isThrowable(cls)) {
                            stack[sp++] = new Uninit(cls);
                        } else {
                            stack[sp++] = Values.UNKNOWN;
                        }
                        next = pc + 3;
                    }
                    case 0xbc -> {
                        Object n = stack[--sp];
                        stack[sp++] = newArray(c[pc + 1] & 0xFF, n);
                        next = pc + 2;
                    }
                    case 0xbd -> {
                        Object n = stack[--sp];
                        stack[sp++] = n instanceof Integer i && i >= 0 && i <= MAX_ARRAY && alloc(i) ? new Object[i] : Values.UNKNOWN;
                        next = pc + 3;
                    }
                    case 0xbe -> {
                        Object a = stack[--sp];
                        stack[sp++] = a != null && a.getClass().isArray() ? Array.getLength(a) : Values.UNKNOWN;
                    }
                    case 0xbf -> {
                        Object t = stack[--sp];
                        int h = handler(m, pc, t);
                        if (h < 0) throw new EmuThrow(t);
                        sp = 0;
                        stack[sp++] = t;
                        next = h;
                    }
                    case 0xc0 -> next = pc + 3;
                    case 0xc1 -> {
                        Object v = stack[--sp];
                        stack[sp++] = instanceOf(v, cm.className(u2(c, pc + 1)));
                        next = pc + 3;
                    }
                    case 0xc2, 0xc3 -> sp--;
                    case 0xc4 -> {
                        int wop = c[pc + 1] & 0xFF;
                        int idx = u2(c, pc + 2);
                        if (wop == 0x84) {
                            locals[idx] = locals[idx] instanceof Integer i ? i + (short) u2(c, pc + 4) : Values.UNKNOWN;
                            next = pc + 6;
                        } else {
                            if (wop >= 0x15 && wop <= 0x19) stack[sp++] = locals[idx];
                            else if (wop >= 0x36 && wop <= 0x3a) store(locals, idx, stack[--sp]);
                            else throw new Abort();
                            next = pc + 4;
                        }
                    }
                    case 0xc5 -> {
                        int dims = c[pc + 3] & 0xFF;
                        String desc = cm.className(u2(c, pc + 1));
                        int[] sizes = new int[dims];
                        boolean ok = true;
                        long total = 1;
                        for (int k = dims - 1; k >= 0; k--) {
                            Object n = stack[--sp];
                            if (n instanceof Integer i && i >= 0) {
                                sizes[k] = i;
                                total *= Math.max(1, i);
                            } else {
                                ok = false;
                            }
                        }
                        stack[sp++] = ok && total <= MAX_ARRAY && alloc(total) ? multiArray(desc, sizes, 0) : Values.UNKNOWN;
                        next = pc + 4;
                    }
                    case 0xc6, 0xc7 -> {
                        Object v = stack[--sp];
                        if (v == Values.UNKNOWN) {
                            fork(alts, forked, forks, pc + (short) u2(c, pc + 1), stack, sp, locals);
                            next = pc + 3;
                        } else {
                            boolean isNull = v == null;
                            next = (op == 0xc6) == isNull ? pc + (short) u2(c, pc + 1) : pc + 3;
                        }
                    }
                    default -> throw new Abort();
                }
            } catch (EmuThrow t) {
                int h = handler(m, pc, t.value);
                if (h < 0 && alts != null && !alts.isEmpty()) {
                    Alt a = alts.pop();
                    System.arraycopy(a.stack, 0, stack, 0, a.stack.length);
                    sp = a.sp;
                    System.arraycopy(a.locals, 0, locals, 0, a.locals.length);
                    pc = a.pc;
                    continue;
                }
                if (h < 0) throw t;
                sp = 0;
                stack[sp++] = t.value;
                next = h;
            } catch (ArithmeticException | ArrayIndexOutOfBoundsException | NegativeArraySizeException
                     | ClassCastException | ArrayStoreException | NullPointerException e) {
                int h = handler(m, pc, e);
                if (h < 0) throw new EmuThrow(e);
                sp = 0;
                stack[sp++] = e;
                next = h;
            }
            pc = next;
        }
    }

    private static void fork(ArrayDeque<Alt> alts, Set<Integer> forked, int[] forks, int target, Object[] stack, int sp,
                             Object[] locals) {
        if (alts == null || forks[0] >= MAX_ALTS || !forked.add(target)) return;
        forks[0]++;
        alts.push(new Alt(target, stack.clone(), sp, locals.clone()));
    }

    // ---------------------------------------------------------------------------------- operations

    private static void store(Object[] locals, int idx, Object v) {
        locals[idx] = v;
    }

    private Object constant(ClassModel cm, int idx) {
        Object v = cm.constant(idx);
        return v == null ? Values.UNKNOWN : v;
    }

    private boolean alloc(long n) {
        allocated += n;
        return allocated <= MAX_ALLOCATED;
    }

    private Object newArray(int atype, Object n) {
        if (!(n instanceof Integer i) || i < 0 || i > MAX_ARRAY || !alloc(i)) return Values.UNKNOWN;
        return switch (atype) {
            case 4 -> new boolean[i];
            case 5 -> new char[i];
            case 6 -> new float[i];
            case 7 -> new double[i];
            case 8 -> new byte[i];
            case 9 -> new short[i];
            case 10 -> new int[i];
            case 11 -> new long[i];
            default -> Values.UNKNOWN;
        };
    }

    private static Object multiArray(String desc, int[] sizes, int level) {
        String elem = desc.substring(level + 1);
        if (level == sizes.length - 1) {
            return switch (elem.charAt(0)) {
                case 'I' -> new int[sizes[level]];
                case 'B' -> new byte[sizes[level]];
                case 'C' -> new char[sizes[level]];
                case 'Z' -> new boolean[sizes[level]];
                case 'S' -> new short[sizes[level]];
                case 'J' -> new long[sizes[level]];
                case 'F' -> new float[sizes[level]];
                case 'D' -> new double[sizes[level]];
                default -> new Object[sizes[level]];
            };
        }
        Object[] out = new Object[sizes[level]];
        for (int i = 0; i < out.length; i++) out[i] = multiArray(desc, sizes, level + 1);
        return out;
    }

    private Object arrayLoad(Object arr, Object idx, int op) {
        if (!(idx instanceof Integer i) || arr == Values.UNKNOWN || (arr != null && poisoned.contains(arr))) {
            return Values.UNKNOWN;
        }
        if (arr == null) throw new NullPointerException();
        return switch (arr) {
            case int[] a -> a[i];
            case long[] a -> a[i];
            case float[] a -> a[i];
            case double[] a -> a[i];
            case byte[] a -> (int) a[i];
            case boolean[] a -> a[i] ? 1 : 0;
            case char[] a -> (int) a[i];
            case short[] a -> (int) a[i];
            case Object[] a -> a[i];
            default -> Values.UNKNOWN;
        };
    }

    private void arrayStore(Object arr, Object idx, Object val, int op) {
        if (arr == null) throw new NullPointerException();
        if (arr == Values.UNKNOWN) return;
        if (!(idx instanceof Integer i) || val == Values.UNKNOWN) {
            poisoned.add(arr); // content no longer known
            return;
        }
        switch (arr) {
            case int[] a -> a[i] = ((Number) val).intValue();
            case long[] a -> a[i] = ((Number) val).longValue();
            case float[] a -> a[i] = ((Number) val).floatValue();
            case double[] a -> a[i] = ((Number) val).doubleValue();
            case byte[] a -> a[i] = (byte) ((Number) val).intValue();
            case boolean[] a -> a[i] = ((Number) val).intValue() != 0;
            case char[] a -> a[i] = (char) ((Number) val).intValue();
            case short[] a -> a[i] = (short) ((Number) val).intValue();
            case Object[] a -> a[i] = val;
            default -> {
            }
        }
    }

    private static Object arith(int op, Object a, Object b) {
        int kind = (op - 0x60) % 4; // 0 int, 1 long, 2 float, 3 double (for 0x60..0x73)
        if (op >= 0x78) {
            boolean isLong = op == 0x79 || op == 0x7b || op == 0x7d || op == 0x7f || op == 0x81 || op == 0x83;
            if (isLong) {
                if (!(a instanceof Long x)) return Values.UNKNOWN;
                if (op <= 0x7d) {
                    if (!(b instanceof Integer s)) return Values.UNKNOWN;
                    return switch (op) {
                        case 0x79 -> x << s;
                        case 0x7b -> x >> s;
                        default -> x >>> s;
                    };
                }
                if (!(b instanceof Long y)) return Values.UNKNOWN;
                return switch (op) {
                    case 0x7f -> x & y;
                    case 0x81 -> x | y;
                    default -> x ^ y;
                };
            }
            if (!(a instanceof Integer x) || !(b instanceof Integer y)) return Values.UNKNOWN;
            return switch (op) {
                case 0x78 -> x << y;
                case 0x7a -> x >> y;
                case 0x7c -> x >>> y;
                case 0x7e -> x & y;
                case 0x80 -> x | y;
                default -> x ^ y;
            };
        }
        int base = op - kind;
        switch (kind) {
            case 0 -> {
                if (!(a instanceof Integer x) || !(b instanceof Integer y)) return Values.UNKNOWN;
                return switch (base) {
                    case 0x60 -> x + y;
                    case 0x64 -> x - y;
                    case 0x68 -> x * y;
                    case 0x6c -> x / y;
                    default -> x % y;
                };
            }
            case 1 -> {
                if (!(a instanceof Long x) || !(b instanceof Long y)) return Values.UNKNOWN;
                return switch (base) {
                    case 0x60 -> x + y;
                    case 0x64 -> x - y;
                    case 0x68 -> x * y;
                    case 0x6c -> x / y;
                    default -> x % y;
                };
            }
            case 2 -> {
                if (!(a instanceof Float x) || !(b instanceof Float y)) return Values.UNKNOWN;
                return switch (base) {
                    case 0x60 -> x + y;
                    case 0x64 -> x - y;
                    case 0x68 -> x * y;
                    case 0x6c -> x / y;
                    default -> x % y;
                };
            }
            default -> {
                if (!(a instanceof Double x) || !(b instanceof Double y)) return Values.UNKNOWN;
                return switch (base) {
                    case 0x60 -> x + y;
                    case 0x64 -> x - y;
                    case 0x68 -> x * y;
                    case 0x6c -> x / y;
                    default -> x % y;
                };
            }
        }
    }

    private static Object convert(int op, Object v) {
        if (!(v instanceof Number n)) return Values.UNKNOWN;
        return switch (op) {
            case 0x85 -> (long) n.intValue();
            case 0x86 -> (float) n.intValue();
            case 0x87 -> (double) n.intValue();
            case 0x88 -> (int) n.longValue();
            case 0x89 -> (float) n.longValue();
            case 0x8a -> (double) n.longValue();
            case 0x8b -> (int) n.floatValue();
            case 0x8c -> (long) n.floatValue();
            case 0x8d -> (double) n.floatValue();
            case 0x8e -> (int) n.doubleValue();
            case 0x8f -> (long) n.doubleValue();
            case 0x90 -> (float) n.doubleValue();
            case 0x91 -> (int) (byte) n.intValue();
            case 0x92 -> (int) (char) n.intValue();
            default -> (int) (short) n.intValue();
        };
    }

    private static Object compare(int op, Object a, Object b) {
        if (op == 0x94) {
            return a instanceof Long x && b instanceof Long y ? Long.compare(x, y) : Values.UNKNOWN;
        }
        if (!(a instanceof Number x) || !(b instanceof Number y)) return Values.UNKNOWN;
        double dx = x.doubleValue();
        double dy = y.doubleValue();
        if (Double.isNaN(dx) || Double.isNaN(dy)) return op == 0x95 || op == 0x97 ? -1 : 1;
        return Double.compare(dx, dy) < 0 ? -1 : dx == dy ? 0 : 1;
    }

    private Object instanceOf(Object v, String cls) {
        if (v == null) return 0;
        if (v == Values.UNKNOWN) return Values.UNKNOWN;
        if (v instanceof EmuObject e) {
            for (String c = e.cls; c != null; ) {
                if (c.equals(cls)) return 1;
                ClassModel m = classes.get(c);
                c = m != null ? m.superName : null;
            }
            return cls.equals("java/lang/Object") ? 1 : 0;
        }
        if (!cls.startsWith("java/")) return 0;
        try {
            return Class.forName(cls.replace('/', '.'), false, null).isInstance(v) ? 1 : 0;
        } catch (Throwable t) {
            return Values.UNKNOWN;
        }
    }

    private static boolean isThrowable(String cls) {
        return cls.equals("java/lang/Throwable") || cls.equals("java/lang/Exception") || cls.equals("java/lang/RuntimeException")
                || cls.equals("java/lang/Error") || cls.equals("java/lang/IllegalStateException")
                || cls.equals("java/lang/IllegalArgumentException");
    }

    /** @return handler pc for a thrown value in method m at pc, or -1 */
    private int handler(Method m, int pc, Object thrown) {
        for (int i = 0; i < m.excStart.length; i++) {
            if (pc < m.excStart[i] || pc >= m.excEnd[i]) continue;
            String type = m.excType[i];
            if (type == null || type.equals("java/lang/Throwable")) return m.excHandler[i];
            if (thrown instanceof Throwable t && type.startsWith("java/")) {
                try {
                    if (Class.forName(type.replace('/', '.'), false, null).isInstance(t)) return m.excHandler[i];
                } catch (Throwable ignored) {
                }
            } else if (thrown instanceof EmuObject e && instanceOf(e, type) instanceof Integer r && r == 1) {
                return m.excHandler[i];
            } else if (thrown instanceof EmuThrowable et && (type.equals("java/lang/Exception") || type.equals(et.cls))) {
                return m.excHandler[i];
            }
        }
        return -1;
    }

    private Object getStatic(String[] r) {
        if (r == null) return Values.UNKNOWN;
        if (classes.containsKey(r[0])) {
            ensureInit(r[0]);
            String owner = staticOwner(r[0], r[1]);
            Map<String, Object> st = statics.get(owner);
            return st != null && st.containsKey(r[1]) ? st.get(r[1]) : Values.defaultFor(r[2]);
        }
        if (r[0].equals("java/nio/charset/StandardCharsets")) {
            return switch (r[1]) {
                case "UTF_8" -> StandardCharsets.UTF_8;
                case "US_ASCII" -> StandardCharsets.US_ASCII;
                case "ISO_8859_1" -> StandardCharsets.ISO_8859_1;
                case "UTF_16" -> StandardCharsets.UTF_16;
                case "UTF_16BE" -> StandardCharsets.UTF_16BE;
                case "UTF_16LE" -> StandardCharsets.UTF_16LE;
                default -> Values.UNKNOWN;
            };
        }
        if (r[0].equals("java/lang/Boolean")) return r[1].equals("TRUE") ? Boolean.TRUE : r[1].equals("FALSE") ? Boolean.FALSE : Values.UNKNOWN;
        return Values.UNKNOWN;
    }

    private String staticOwner(String cls, String field) {
        for (String c = cls; c != null; ) {
            Map<String, Object> st = statics.get(c);
            if (st != null && st.containsKey(field)) return c;
            ClassModel m = classes.get(c);
            c = m != null ? m.superName : null;
        }
        return cls;
    }

    private void putStatic(String[] r, Object v) {
        if (r == null || !classes.containsKey(r[0])) return;
        ensureInit(r[0]);
        statics.computeIfAbsent(staticOwner(r[0], r[1]), k -> new HashMap<>()).put(r[1], v);
    }

    private Object indy(ClassModel cm, String[] r, List<String> params, Object[] args) {
        String bsm = r[0];
        if (!bsm.equals("java/lang/invoke/StringConcatFactory.makeConcatWithConstants")
                && !bsm.equals("java/lang/invoke/StringConcatFactory.makeConcat")) return Values.UNKNOWN;
        for (Object a : args) if (a == Values.UNKNOWN || a instanceof EmuObject || poisoned.contains(a)) return Values.UNKNOWN;
        StringBuilder sb = new StringBuilder();
        if (bsm.endsWith("makeConcat")) {
            for (int i = 0; i < args.length; i++) sb.append(str(params.get(i), args[i]));
        } else {
            Object[] consts = cm.bootstrapConstants(Integer.parseInt(r[3]));
            String recipe = consts.length > 0 && consts[0] instanceof String s ? s : "";
            int ai = 0;
            int ci = 1;
            for (int i = 0; i < recipe.length(); i++) {
                char ch = recipe.charAt(i);
                if (ch == '\u0001' && ai < args.length) {
                    sb.append(str(params.get(ai), args[ai]));
                    ai++;
                } else if (ch == '\u0002' && ci < consts.length) {
                    sb.append(consts[ci++]);
                } else {
                    sb.append(ch);
                }
                if (sb.length() > MAX_ARRAY) return Values.UNKNOWN;
            }
        }
        String s = sb.toString();
        record(s, currentClass);
        return s;
    }

    private static String str(String desc, Object v) {
        return switch (desc.charAt(0)) {
            case 'C' -> String.valueOf((char) ((Number) v).intValue());
            case 'Z' -> String.valueOf(((Number) v).intValue() != 0);
            default -> String.valueOf(v instanceof char[] cs && desc.equals("[C") ? cs : v);
        };
    }

    private Object call(int op, String owner, String name, String desc, Object recv, Object[] args, int depth,
                        Object[] stack, int sp, Object[] locals) {
        // constructors of allowed JDK classes: replace the placeholder everywhere
        if (op == 0xb7 && name.equals("<init>") && recv instanceof Uninit u) {
            Object real;
            if (isThrowable(u.cls)) {
                EmuThrowable t = new EmuThrowable(u.cls, trace(0));
                if (args.length > 0 && args[0] instanceof String s) t.message = s;
                real = t;
            } else {
                try {
                    real = Jdk.call(u.cls, "<init>", desc, null, args);
                } catch (Jdk.NotSupported e) {
                    real = Values.UNKNOWN;
                } catch (Jdk.Thrown t) {
                    throw new EmuThrow(t.real);
                }
            }
            for (int i = 0; i < sp; i++) if (stack[i] == u) stack[i] = real;
            for (int i = 0; i < locals.length; i++) if (locals[i] == u) locals[i] = real;
            if (real instanceof String s) {
                if (desc.startsWith("([C") || desc.startsWith("([B") || desc.startsWith("([I")) recordDecoded(s, currentClass);
                else record(s, currentClass);
            }
            return null;
        }
        boolean unknownArg = false;
        for (Object a : args) if (a == Values.UNKNOWN || poisoned.contains(a)) unknownArg = true;

        // mod code
        if (classes.containsKey(owner) || recv instanceof EmuObject) {
            if (op == 0xb7 && name.equals("<init>") && !classes.containsKey(owner)) return null; // super() into the JDK
            Method target = resolve(op, owner, name, desc, recv);
            if (target == null) return Values.UNKNOWN;
            if (op != 0xb8 && recv == Values.UNKNOWN) return Values.UNKNOWN;
            ensureInit(target.owner.name);
            Object r = invoke(target, recv, args, depth + 1);
            if (r instanceof String s) record(s, currentClass);
            return r;
        }

        // special JDK objects
        if (owner.equals("java/lang/Thread") && name.equals("currentThread")) return Values.THREAD;
        if (recv == Values.THREAD && name.equals("getStackTrace")) return trace(1);
        if (recv instanceof EmuThrowable t) {
            return switch (name) {
                case "getStackTrace" -> t.trace.clone();
                case "getMessage", "getLocalizedMessage" -> t.message;
                default -> Values.UNKNOWN;
            };
        }
        if (recv instanceof ClassRef cr) {
            return switch (name) {
                case "getName", "getTypeName" -> cr.javaName();
                case "getSimpleName" -> cr.javaName().substring(cr.javaName().lastIndexOf('.') + 1);
                default -> Values.UNKNOWN;
            };
        }
        if (name.equals("getClass") && recv instanceof EmuObject e) return new ClassRef(e.cls);
        if (owner.equals("java/lang/System") && name.equals("arraycopy")) {
            if (unknownArg || args[0] == null || args[2] == null) {
                if (args[2] != null && args[2] != Values.UNKNOWN) poisoned.add(args[2]);
                return null;
            }
            try {
                System.arraycopy(args[0], ((Number) args[1]).intValue(), args[2], ((Number) args[3]).intValue(),
                        ((Number) args[4]).intValue());
            } catch (RuntimeException e) {
                throw new EmuThrow(e);
            }
            return null;
        }
        if (recv == Values.UNKNOWN || poisoned.contains(recv) || unknownArg) {
            if (recv != null && recv != Values.UNKNOWN && isMutable(recv)) poisoned.add(recv);
            return desc.endsWith(")V") ? null : Values.UNKNOWN;
        }
        try {
            if (name.equals("append") && (desc.startsWith("(C)") || desc.startsWith("(I)")) && recv != null) charBuilt.add(recv);
            Object r = Jdk.call(owner, name, desc, recv, args);
            if (r instanceof String s) {
                boolean fromChars = desc.startsWith("([C") || desc.startsWith("([B") || (name.equals("toString") && charBuilt.contains(recv));
                if (fromChars) recordDecoded(s, currentClass);
                else record(s, currentClass);
            }
            else if (r instanceof byte[] bytes && (name.equals("decode") || name.equals("doFinal"))) recordBytes(bytes, currentClass);
            return r;
        } catch (Jdk.NotSupported e) {
            if (recv != null && isMutable(recv)) poisoned.add(recv);
            for (Object a : args) if (a != null && a.getClass().isArray()) poisoned.add(a);
            return desc.endsWith(")V") ? null : Values.UNKNOWN;
        } catch (Jdk.Thrown t) {
            throw new EmuThrow(t.real);
        }
    }

    private static boolean isMutable(Object o) {
        return o instanceof StringBuilder || o instanceof StringBuffer || o.getClass().isArray()
                || o.getClass().getName().startsWith("javax.crypto.") || o instanceof java.security.MessageDigest;
    }

    private Method resolve(int op, String owner, String name, String desc, Object recv) {
        String key = name + desc;
        String start = owner;
        if ((op == 0xb6 || op == 0xb9) && recv instanceof EmuObject e) start = e.cls;
        for (String c = start; c != null; ) {
            ClassModel m = classes.get(c);
            if (m == null) return null;
            Method method = m.methods.get(key);
            if (method != null && method.code != null) return method;
            c = m.superName;
        }
        return null;
    }

    /** Emulated stack trace: [0] = innermost emulated method (+ a Thread.getStackTrace frame if skip = 1). */
    private StackTraceElement[] trace(int threadFrame) {
        List<StackTraceElement> out = new ArrayList<>();
        if (threadFrame > 0) out.add(new StackTraceElement("java.lang.Thread", "getStackTrace", "Thread.java", -1));
        for (Method m : callStack) {
            String cls = m.owner.name.replace('/', '.');
            String file = cls.substring(cls.lastIndexOf('.') + 1);
            int d = file.indexOf('$');
            out.add(new StackTraceElement(cls, m.name, (d > 0 ? file.substring(0, d) : file) + ".java", -1));
        }
        return out.toArray(new StackTraceElement[0]);
    }

    // ------------------------------------------------------------------------------------------ helpers

    static List<String> params(String desc) {
        List<String> out = new ArrayList<>();
        int i = 1;
        while (i < desc.length() && desc.charAt(i) != ')') {
            int s = i;
            while (desc.charAt(i) == '[') i++;
            if (desc.charAt(i) == 'L') i = desc.indexOf(';', i);
            i++;
            out.add(desc.substring(s, i));
        }
        return out;
    }

    private static int u2(byte[] c, int i) {
        return ((c[i] & 0xFF) << 8) | (c[i + 1] & 0xFF);
    }

    private static int s4(byte[] c, int i) {
        return ((c[i] & 0xFF) << 24) | ((c[i + 1] & 0xFF) << 16) | ((c[i + 2] & 0xFF) << 8) | (c[i + 3] & 0xFF);
    }
}
