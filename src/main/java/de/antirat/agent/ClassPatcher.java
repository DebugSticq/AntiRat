package de.antirat.agent;

import java.io.ByteArrayOutputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

/**
 * Minimal class file rewriter (no ASM needed): puts a call to {@code de.antirat.boot.Bridge} at the start of
 * selected methods.
 * <p>
 * The injected code has no branches for normal hooks ({@code Bridge.check(...)} throws to block), so only offsets
 * shift. Override hooks ({@code Bridge.override(...)}, used where a value must be returned instead) add one branch
 * and one stack map frame. The prefix is padded to a multiple of 4 bytes so tableswitch/lookupswitch alignment stays
 * valid. Nothing is added except constant pool entries and code - allowed for class retransformation.
 */
final class ClassPatcher {

    /** A hook: owner may contain '*' wildcards; selectors pick parameters by descriptor ("A|B" alternatives, "?" optional). */
    record Hook(String owner, String method, String desc, String kind, boolean self, boolean override, String... sel) {}

    private static final String BRIDGE = BridgeBytes.CLASS_NAME;
    private static final String CHECK_DESC =
            "(Ljava/lang/String;Ljava/lang/Object;Ljava/lang/Object;Ljava/lang/Object;Ljava/lang/Object;)V";
    private static final String OVERRIDE_DESC =
            "(Ljava/lang/String;Ljava/lang/Object;Ljava/lang/Object;Ljava/lang/Object;Ljava/lang/Object;)Ljava/lang/Object;";

    private final byte[] b;
    private final List<Hook> hooks;
    /** "owner.method" of every method that was patched. */
    final List<String> patched = new ArrayList<>();

    // constant pool
    private int cpCount;
    private int cpEnd;
    private String[] utf;
    private int[] tag;
    private int[] ra;
    private final ByteArrayOutputStream extra = new ByteArrayOutputStream();
    private final DataOutputStream ex = new DataOutputStream(extra);
    private int next;
    private final Map<String, Integer> added = new HashMap<>();

    ClassPatcher(byte[] classFile, List<Hook> hooks) {
        this.b = classFile;
        this.hooks = hooks;
    }

    static boolean ownerMatches(String pattern, String owner) {
        if (pattern.indexOf('*') < 0) return pattern.equals(owner);
        String regex = ("\\Q" + pattern + "\\E").replace("*", "\\E[^/]*\\Q");
        return owner.matches(regex);
    }

    /** @return the patched class, or null if nothing matched */
    byte[] patch(String className) throws IOException {
        List<Hook> mine = new ArrayList<>();
        for (Hook h : hooks) if (ownerMatches(h.owner, className)) mine.add(h);
        if (mine.isEmpty()) return null;

        readConstantPool();
        next = cpCount;
        int p = cpEnd;
        ByteArrayOutputStream out = new ByteArrayOutputStream(b.length + 512);
        DataOutputStream o = new DataOutputStream(out);

        int headerStart = p;
        p += 6; // access, this, super
        int ifaces = u2(p);
        p += 2 + ifaces * 2;
        int fields = u2(p);
        p += 2;
        for (int i = 0; i < fields; i++) p = skipMember(p);
        int afterFields = p;
        int methods = u2(p);
        p += 2;

        ByteArrayOutputStream mout = new ByteArrayOutputStream(b.length);
        DataOutputStream m = new DataOutputStream(mout);
        for (int i = 0; i < methods; i++) {
            int start = p;
            int access = u2(p);
            String name = utf[u2(p + 2)];
            String desc = utf[u2(p + 4)];
            int end = skipMember(p);
            Hook hook = null;
            for (Hook h : mine) {
                if (!h.method.equals(name) || (h.desc != null && !h.desc.equals(desc))) continue;
                if ((access & 0x0500) != 0) continue; // native / abstract: no code
                if (h.self && (access & 0x0008) != 0) continue;
                if (pick(h, desc, (access & 0x0008) != 0) != null) {
                    hook = h;
                    break;
                }
            }
            if (hook == null) {
                m.write(b, start, end - start);
            } else {
                writePatchedMethod(m, start, hook, desc, (access & 0x0008) != 0);
                patched.add(className + "." + name);
            }
            p = end;
        }
        if (patched.isEmpty()) return null;

        // assemble: header, constant pool (old + new), rest
        o.write(b, 0, 8);
        o.writeShort(next);
        o.write(b, 10, cpEnd - 10);
        o.write(extra.toByteArray());
        o.write(b, headerStart, afterFields - headerStart);
        o.writeShort(methods);
        o.write(mout.toByteArray());
        o.write(b, p, b.length - p); // class attributes
        return out.toByteArray();
    }

    // ------------------------------------------------------------------------------------------ methods

    /** Local variable slots and types of the selected values, or null if a required selector is missing. */
    private static List<String[]> pick(Hook h, String desc, boolean isStatic) {
        List<String> params = params(desc);
        int[] slot = new int[params.size()];
        int s = isStatic ? 0 : 1;
        for (int i = 0; i < params.size(); i++) {
            slot[i] = s;
            s += params.get(i).equals("J") || params.get(i).equals("D") ? 2 : 1;
        }
        List<String[]> values = new ArrayList<>();
        if (h.self) values.add(new String[]{"0", "L"});
        int from = 0;
        for (String sel : h.sel) {
            boolean optional = sel.endsWith("?");
            String[] alts = (optional ? sel.substring(0, sel.length() - 1) : sel).split("\\|");
            int found = -1;
            for (int i = from; i < params.size() && found < 0; i++) {
                for (String a : alts) if (params.get(i).equals(a)) found = i;
            }
            if (found < 0) {
                if (!optional) return null;
                values.add(null);
                continue;
            }
            values.add(new String[]{String.valueOf(slot[found]), params.get(found)});
            from = found + 1;
        }
        return values.size() <= 4 ? values : null;
    }

    private void writePatchedMethod(DataOutputStream m, int start, Hook hook, String desc, boolean isStatic) throws IOException {
        List<String[]> values = pick(hook, desc, isStatic);
        String retType = desc.substring(desc.indexOf(')') + 1);

        // --- build the prefix
        ByteArrayOutputStream pre = new ByteArrayOutputStream();
        int kindIdx = string(hook.kind);
        pre.write(0x13);
        pre.write(kindIdx >> 8);
        pre.write(kindIdx);
        for (int i = 0; i < 4; i++) {
            String[] v = i < values.size() ? values.get(i) : null;
            if (v == null) {
                pre.write(0x01); // aconst_null
                continue;
            }
            int slot = Integer.parseInt(v[0]);
            char t = v[1].charAt(0);
            if (t == 'L' || t == '[') {
                load(pre, 0x19, 0x2a, slot);
            } else if (t == 'I' || t == 'Z' || t == 'B' || t == 'C' || t == 'S') {
                load(pre, 0x15, 0x1a, slot);
                int vo = methodref("java/lang/Integer", "valueOf", "(I)Ljava/lang/Integer;");
                pre.write(0xb8);
                pre.write(vo >> 8);
                pre.write(vo);
            } else if (t == 'J') {
                load(pre, 0x16, 0x1e, slot);
                int vo = methodref("java/lang/Long", "valueOf", "(J)Ljava/lang/Long;");
                pre.write(0xb8);
                pre.write(vo >> 8);
                pre.write(vo);
            } else {
                pre.write(0x01);
            }
        }
        int frameAt = -1;
        int objectClass = 0;
        if (!hook.override) {
            int mr = methodref(BRIDGE, "check", CHECK_DESC);
            pre.write(0xb8);
            pre.write(mr >> 8);
            pre.write(mr);
        } else {
            if (retType.charAt(0) != 'L' && retType.charAt(0) != '[') throw new IOException("override needs an object return");
            int mr = methodref(BRIDGE, "override", OVERRIDE_DESC);
            pre.write(0xb8);
            pre.write(mr >> 8);
            pre.write(mr);
            pre.write(0x59); // dup
            int ifnullAt = pre.size();
            int cast = classRef(retType.charAt(0) == 'L' ? retType.substring(1, retType.length() - 1) : retType);
            // ifnull (3) + checkcast (3) + areturn (1) -> pop
            int jump = 3 + 3 + 1;
            pre.write(0xc6);
            pre.write(jump >> 8);
            pre.write(jump);
            pre.write(0xc0);
            pre.write(cast >> 8);
            pre.write(cast);
            pre.write(0xb0); // areturn
            frameAt = pre.size();
            if (frameAt - ifnullAt != jump) throw new IOException("bad jump");
            pre.write(0x57); // pop
            objectClass = classRef("java/lang/Object");
        }
        while (pre.size() % 4 != 0) pre.write(0x00); // nop - keeps switch padding valid
        byte[] prefix = pre.toByteArray();
        int n = prefix.length;

        // --- method header
        int p = start;
        m.write(b, p, 6);
        int attrs = u2(p + 6);
        p += 8;
        List<byte[]> outAttrs = new ArrayList<>();
        for (int a = 0; a < attrs; a++) {
            String an = utf[u2(p)];
            int len = u4(p + 2);
            if ("Code".equals(an)) {
                outAttrs.add(patchCode(p, len, prefix, n, frameAt, objectClass));
            } else {
                byte[] raw = new byte[6 + len];
                System.arraycopy(b, p, raw, 0, raw.length);
                outAttrs.add(raw);
            }
            p += 6 + len;
        }
        m.writeShort(outAttrs.size());
        for (byte[] a : outAttrs) m.write(a);
    }

    private static void load(ByteArrayOutputStream pre, int op, int shortOp, int slot) {
        if (slot <= 3) {
            pre.write(shortOp + slot);
        } else {
            pre.write(op);
            pre.write(slot);
        }
    }

    private byte[] patchCode(int at, int len, byte[] prefix, int n, int frameAt, int objectClass) throws IOException {
        int p = at + 6;
        int maxStack = u2(p);
        int maxLocals = u2(p + 2);
        int codeLen = u4(p + 4);
        int codeStart = p + 8;
        p = codeStart + codeLen;
        int excLen = u2(p);
        int excStart = p + 2;
        p = excStart + excLen * 8;
        int subAttrs = u2(p);
        p += 2;

        ByteArrayOutputStream body = new ByteArrayOutputStream(len + n + 32);
        DataOutputStream d = new DataOutputStream(body);
        d.writeShort(Math.max(maxStack, 6));
        d.writeShort(maxLocals);
        d.writeInt(codeLen + n);
        d.write(prefix);
        d.write(b, codeStart, codeLen);
        d.writeShort(excLen);
        for (int i = 0; i < excLen; i++) {
            int e = excStart + i * 8;
            d.writeShort(u2(e) + n);
            d.writeShort(u2(e + 2) + n);
            d.writeShort(u2(e + 4) + n);
            d.writeShort(u2(e + 6));
        }
        List<byte[]> keep = new ArrayList<>();
        boolean hadFrames = false;
        for (int a = 0; a < subAttrs; a++) {
            String an = utf[u2(p)];
            int alen = u4(p + 2);
            int data = p + 6;
            switch (an) {
                case "LineNumberTable" -> {
                    ByteArrayOutputStream x = new ByteArrayOutputStream(alen);
                    DataOutputStream xd = new DataOutputStream(x);
                    int cnt = u2(data);
                    xd.writeShort(cnt);
                    for (int i = 0; i < cnt; i++) {
                        xd.writeShort(u2(data + 2 + i * 4) + n);
                        xd.writeShort(u2(data + 4 + i * 4));
                    }
                    keep.add(attr(u2(p), x.toByteArray()));
                }
                case "LocalVariableTable", "LocalVariableTypeTable" -> {
                    ByteArrayOutputStream x = new ByteArrayOutputStream(alen);
                    DataOutputStream xd = new DataOutputStream(x);
                    int cnt = u2(data);
                    xd.writeShort(cnt);
                    for (int i = 0; i < cnt; i++) {
                        int e = data + 2 + i * 10;
                        xd.writeShort(u2(e) + n);
                        xd.write(b, e + 2, 8);
                    }
                    keep.add(attr(u2(p), x.toByteArray()));
                }
                case "StackMapTable" -> {
                    hadFrames = true;
                    keep.add(attr(u2(p), frames(data, alen, n, frameAt, objectClass)));
                }
                case "RuntimeVisibleTypeAnnotations", "RuntimeInvisibleTypeAnnotations" -> {
                    // contain code offsets; only metadata, safe to drop
                }
                default -> {
                    byte[] raw = new byte[6 + alen];
                    System.arraycopy(b, p, raw, 0, raw.length);
                    keep.add(raw);
                }
            }
            p += 6 + alen;
        }
        if (!hadFrames && frameAt >= 0) {
            ByteArrayOutputStream x = new ByteArrayOutputStream();
            DataOutputStream xd = new DataOutputStream(x);
            xd.writeShort(1);
            xd.write(64 + frameAt);
            xd.write(7);
            xd.writeShort(objectClass);
            keep.add(attr(utf8("StackMapTable"), x.toByteArray()));
        }
        d.writeShort(keep.size());
        for (byte[] k : keep) d.write(k);

        byte[] bodyBytes = body.toByteArray();
        ByteArrayOutputStream code = new ByteArrayOutputStream(bodyBytes.length + 6);
        DataOutputStream c = new DataOutputStream(code);
        c.writeShort(u2(at));
        c.writeInt(bodyBytes.length);
        c.write(bodyBytes);
        return code.toByteArray();
    }

    /** Shifts the first frame by n; for override hooks inserts our frame (same_locals_1_stack_item, Object) before it. */
    private byte[] frames(int data, int len, int n, int frameAt, int objectClass) throws IOException {
        ByteArrayOutputStream x = new ByteArrayOutputStream(len + 8);
        DataOutputStream xd = new DataOutputStream(x);
        int count = u2(data);
        xd.writeShort(count + (frameAt >= 0 ? 1 : 0));
        if (frameAt >= 0) {
            xd.write(64 + frameAt);
            xd.write(7);
            xd.writeShort(objectClass);
        }
        if (count == 0) return x.toByteArray();
        int p = data + 2;
        int type = b[p] & 0xFF;
        int delta;
        int headerLen;
        if (type < 64) {
            delta = type;
            headerLen = 1;
        } else if (type < 128) {
            delta = type - 64;
            headerLen = 1;
        } else if (type >= 247) {
            delta = u2(p + 1);
            headerLen = 3;
        } else {
            throw new IOException("reserved frame type " + type);
        }
        int newDelta = frameAt >= 0 ? delta + n - frameAt - 1 : delta + n;
        if (type < 64) {
            if (newDelta < 64) xd.write(newDelta);
            else {
                xd.write(251);
                xd.writeShort(newDelta);
            }
        } else if (type < 128) {
            if (newDelta < 64) xd.write(64 + newDelta);
            else {
                xd.write(247);
                xd.writeShort(newDelta);
            }
        } else {
            xd.write(type);
            xd.writeShort(newDelta);
        }
        xd.write(b, p + headerLen, data + len - p - headerLen);
        return x.toByteArray();
    }

    private static byte[] attr(int nameIdx, byte[] data) {
        byte[] out = new byte[6 + data.length];
        out[0] = (byte) (nameIdx >> 8);
        out[1] = (byte) nameIdx;
        out[2] = (byte) (data.length >>> 24);
        out[3] = (byte) (data.length >>> 16);
        out[4] = (byte) (data.length >>> 8);
        out[5] = (byte) data.length;
        System.arraycopy(data, 0, out, 6, data.length);
        return out;
    }

    static List<String> params(String desc) {
        List<String> out = new ArrayList<>();
        int i = 1;
        while (desc.charAt(i) != ')') {
            int s = i;
            while (desc.charAt(i) == '[') i++;
            if (desc.charAt(i) == 'L') i = desc.indexOf(';', i);
            i++;
            out.add(desc.substring(s, i));
        }
        return out;
    }

    // ------------------------------------------------------------------------------------ constant pool

    private void readConstantPool() {
        if (u4(0) != 0xCAFEBABE) throw new IllegalArgumentException("not a class file");
        cpCount = u2(8);
        utf = new String[cpCount];
        tag = new int[cpCount];
        ra = new int[cpCount];
        int p = 10;
        for (int i = 1; i < cpCount; i++) {
            int t = b[p] & 0xFF;
            tag[i] = t;
            p++;
            switch (t) {
                case 1 -> {
                    int l = u2(p);
                    utf[i] = new String(b, p + 2, l, StandardCharsets.UTF_8);
                    p += 2 + l;
                }
                case 3, 4 -> p += 4;
                case 5, 6 -> {
                    p += 8;
                    i++;
                }
                case 7, 8, 16, 19, 20 -> {
                    ra[i] = u2(p);
                    p += 2;
                }
                case 9, 10, 11, 12, 17, 18 -> p += 4;
                case 15 -> p += 3;
                default -> throw new IllegalArgumentException("bad constant tag " + t);
            }
        }
        cpEnd = p;
    }

    private int utf8(String s) throws IOException {
        Integer known = added.get("U" + s);
        if (known != null) return known;
        for (int i = 1; i < cpCount; i++) if (tag[i] == 1 && s.equals(utf[i])) return i;
        ex.writeByte(1);
        ex.writeUTF(s); // modified UTF-8, like class files
        return remember("U" + s);
    }

    private int classRef(String internalName) throws IOException {
        Integer known = added.get("C" + internalName);
        if (known != null) return known;
        int u = utf8(internalName);
        ex.writeByte(7);
        ex.writeShort(u);
        return remember("C" + internalName);
    }

    private int string(String s) throws IOException {
        Integer known = added.get("S" + s);
        if (known != null) return known;
        int u = utf8(s);
        ex.writeByte(8);
        ex.writeShort(u);
        return remember("S" + s);
    }

    private int methodref(String owner, String name, String desc) throws IOException {
        String key = "M" + owner + "." + name + desc;
        Integer known = added.get(key);
        if (known != null) return known;
        int c = classRef(owner);
        int nn = utf8(name);
        int dd = utf8(desc);
        ex.writeByte(12);
        ex.writeShort(nn);
        ex.writeShort(dd);
        int nat = remember("N" + name + desc);
        ex.writeByte(10);
        ex.writeShort(c);
        ex.writeShort(nat);
        return remember(key);
    }

    private int remember(String key) throws IOException {
        int idx = next++;
        if (next > 0xFFFF) throw new IOException("constant pool full");
        added.put(key, idx);
        return idx;
    }

    // ------------------------------------------------------------------------------------------ helpers

    private int skipMember(int p) {
        int attrs = u2(p + 6);
        p += 8;
        for (int i = 0; i < attrs; i++) p += 6 + u4(p + 2);
        return p;
    }

    private int u2(int i) {
        return ((b[i] & 0xFF) << 8) | (b[i + 1] & 0xFF);
    }

    private int u4(int i) {
        return ((b[i] & 0xFF) << 24) | ((b[i + 1] & 0xFF) << 16) | ((b[i + 2] & 0xFF) << 8) | (b[i + 3] & 0xFF);
    }
}
