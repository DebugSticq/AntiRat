package de.antirat.emu;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

/** Parsed class file (emulator and data-flow analysis): constant pool values, fields, methods with bytecode. */
public final class ClassModel {

    public static final class Method {
        public final ClassModel owner;
        public final int access;
        public final String name;
        public final String desc;
        public byte[] code;
        public int maxLocals;
        int[] excStart = new int[0];
        int[] excEnd = new int[0];
        int[] excHandler = new int[0];
        String[] excType = new String[0];

        Method(ClassModel owner, int access, String name, String desc) {
            this.owner = owner;
            this.access = access;
            this.name = name;
            this.desc = desc;
        }

        public boolean isStatic() {
            return (access & 0x0008) != 0;
        }
    }

    static final class Field {
        final int access;
        final String name;
        final String desc;
        Object constant;

        Field(int access, String name, String desc) {
            this.access = access;
            this.name = name;
            this.desc = desc;
        }
    }

    public final String name;
    public String superName;
    final int[] tag;
    private final int[] ra;
    private final int[] rb;
    private final Object[] value; // Integer/Long/Float/Double/String(utf8)
    final List<Field> fields = new ArrayList<>();
    public final Map<String, Method> methods = new HashMap<>();
    /** bootstrap method index -> argument constant pool indexes */
    final List<int[]> bootstrapArgs = new ArrayList<>();
    final List<Integer> bootstrapRefs = new ArrayList<>();

    private final byte[] b;
    private int p;

    /** @return the parsed class, or null for broken/obfuscated class files */
    public static ClassModel parse(byte[] classFile) {
        try {
            return new ClassModel(classFile);
        } catch (RuntimeException e) {
            return null;
        }
    }

    ClassModel(byte[] classFile) {
        b = classFile;
        if (u4() != 0xCAFEBABE) throw new IllegalArgumentException("not a class");
        p += 4;
        int n = u2();
        tag = new int[n];
        ra = new int[n];
        rb = new int[n];
        value = new Object[n];
        for (int i = 1; i < n; i++) {
            int t = u1();
            tag[i] = t;
            switch (t) {
                case 1 -> {
                    int len = u2();
                    value[i] = utf8(p, len);
                    p += len;
                }
                case 3 -> value[i] = u4();
                case 4 -> value[i] = Float.intBitsToFloat(u4());
                case 5 -> {
                    value[i] = ((long) u4() << 32) | (u4() & 0xFFFFFFFFL);
                    i++;
                }
                case 6 -> {
                    value[i] = Double.longBitsToDouble(((long) u4() << 32) | (u4() & 0xFFFFFFFFL));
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
                default -> throw new IllegalArgumentException("bad tag " + t);
            }
        }
        p += 2;
        name = className(u2());
        int sup = u2();
        superName = sup == 0 ? null : className(sup);
        int ifaces = u2();
        p += ifaces * 2;
        int fc = u2();
        for (int i = 0; i < fc; i++) {
            Field f = new Field(u2(), (String) value[u2()], (String) value[u2()]);
            int ac = u2();
            for (int a = 0; a < ac; a++) {
                String an = (String) value[u2()];
                int len = u4();
                if ("ConstantValue".equals(an)) f.constant = constant(((b[p] & 0xFF) << 8) | (b[p + 1] & 0xFF));
                p += len;
            }
            fields.add(f);
        }
        int mc = u2();
        for (int i = 0; i < mc; i++) {
            Method m = new Method(this, u2(), (String) value[u2()], (String) value[u2()]);
            int ac = u2();
            for (int a = 0; a < ac; a++) {
                String an = (String) value[u2()];
                int len = u4();
                int end = p + len;
                if ("Code".equals(an)) {
                    p += 2;
                    m.maxLocals = u2();
                    int codeLen = u4();
                    m.code = new byte[codeLen];
                    System.arraycopy(b, p, m.code, 0, codeLen);
                    p += codeLen;
                    int el = u2();
                    m.excStart = new int[el];
                    m.excEnd = new int[el];
                    m.excHandler = new int[el];
                    m.excType = new String[el];
                    for (int e = 0; e < el; e++) {
                        m.excStart[e] = u2();
                        m.excEnd[e] = u2();
                        m.excHandler[e] = u2();
                        int ct = u2();
                        m.excType[e] = ct == 0 ? null : className(ct);
                    }
                }
                p = end;
            }
            methods.put(m.name + m.desc, m);
        }
        int ac = u2();
        for (int a = 0; a < ac; a++) {
            String an = (String) value[u2()];
            int len = u4();
            int end = p + len;
            if ("BootstrapMethods".equals(an)) {
                int nb = u2();
                for (int k = 0; k < nb; k++) {
                    bootstrapRefs.add(u2());
                    int na = u2();
                    int[] args = new int[na];
                    for (int x = 0; x < na; x++) args[x] = u2();
                    bootstrapArgs.add(args);
                }
            }
            p = end;
        }
    }

    /** Value of a loadable constant: Integer/Long/Float/Double/String, ClassRef for classes, null otherwise. */
    public Object constant(int idx) {
        if (idx <= 0 || idx >= tag.length) return null;
        return switch (tag[idx]) {
            case 3, 4, 5, 6 -> value[idx];
            case 8 -> value[ra[idx]];
            case 7 -> new Values.ClassRef((String) value[ra[idx]]);
            default -> null;
        };
    }

    public String className(int idx) {
        if (idx <= 0 || idx >= tag.length || tag[idx] != 7) return "?";
        return (String) value[ra[idx]];
    }

    /** {owner, name, desc} of a field/method reference */
    public String[] memberRef(int idx) {
        if (idx <= 0 || idx >= tag.length || tag[idx] < 9 || tag[idx] > 11) return null;
        int nat = rb[idx];
        return new String[]{className(ra[idx]), (String) value[ra[nat]], (String) value[rb[nat]]};
    }

    /** For invokedynamic: {bootstrap method owner+name, name, desc}, plus the static arguments. */
    public String[] indy(int idx) {
        if (idx <= 0 || idx >= tag.length || tag[idx] != 18) return null;
        int nat = rb[idx];
        int bsm = ra[idx];
        String bsmName = "?";
        if (bsm < bootstrapRefs.size()) {
            int mh = bootstrapRefs.get(bsm);
            if (mh > 0 && mh < tag.length && tag[mh] == 15) {
                String[] r = memberRef(rb[mh]);
                if (r != null) bsmName = r[0] + "." + r[1];
            }
        }
        return new String[]{bsmName, (String) value[ra[nat]], (String) value[rb[nat]], String.valueOf(bsm)};
    }

    /** Implementation method {owner, name, desc} of a LambdaMetafactory call site, or null. */
    public String[] lambdaTarget(int bsm) {
        if (bsm < 0 || bsm >= bootstrapArgs.size()) return null;
        for (int a : bootstrapArgs.get(bsm)) {
            if (a > 0 && a < tag.length && tag[a] == 15) {
                String[] r = memberRef(rb[a]);
                if (r != null) return r;
            }
        }
        return null;
    }

    Object[] bootstrapConstants(int bsm) {
        if (bsm < 0 || bsm >= bootstrapArgs.size()) return new Object[0];
        int[] a = bootstrapArgs.get(bsm);
        Object[] out = new Object[a.length];
        for (int i = 0; i < a.length; i++) out[i] = constant(a[i]);
        return out;
    }

    private String utf8(int at, int len) {
        return new String(b, at, len, StandardCharsets.UTF_8);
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
}
