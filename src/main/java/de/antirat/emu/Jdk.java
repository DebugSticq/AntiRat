package de.antirat.emu;

import java.lang.reflect.Constructor;
import java.lang.reflect.Executable;
import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Method;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;

/**
 * The only JDK code emulated mods may run: pure string, number, array, encoding and crypto helpers.
 * Nothing here can touch files, the network, processes, threads, reflection or class loading.
 */
final class Jdk {

    /** Classes whose methods are pure computations (all public methods allowed unless listed in DENY). */
    private static final Set<String> PURE = Set.of(
            "java/lang/String", "java/lang/StringBuilder", "java/lang/StringBuffer", "java/lang/AbstractStringBuilder",
            "java/lang/CharSequence", "java/lang/Character", "java/lang/Integer", "java/lang/Long", "java/lang/Short",
            "java/lang/Byte", "java/lang/Boolean", "java/lang/Float", "java/lang/Double", "java/lang/Number",
            "java/lang/Math", "java/lang/StrictMath", "java/util/Arrays", "java/util/Base64", "java/util/Base64$Decoder",
            "java/util/Base64$Encoder", "java/nio/charset/Charset", "java/lang/StackTraceElement", "java/util/HexFormat",
            "javax/crypto/Cipher", "javax/crypto/spec/SecretKeySpec", "javax/crypto/spec/IvParameterSpec",
            "javax/crypto/spec/GCMParameterSpec", "javax/crypto/spec/PBEKeySpec", "javax/crypto/SecretKeyFactory",
            "javax/crypto/SecretKey", "java/security/Key", "java/security/MessageDigest", "java/util/zip/CRC32",
            "java/util/Objects");
    private static final Set<String> DENY = Set.of("wait", "notify", "notifyAll", "getClass", "chars", "codePoints",
            "lines", "describeConstable", "resolveConstantDesc", "getInstanceStrong", "getProviders", "getProvider",
            "availableCharsets", "parallelSort", "parallelPrefix", "parallelSetAll", "setAll", "stream", "spliterator",
            "asList", "deepToString");
    /** Methods whose int arguments size an allocation: refused above this limit (no OutOfMemoryError in the game). */
    private static final Set<String> SIZING = Set.of("repeat", "copyOf", "copyOfRange", "ensureCapacity", "setLength",
            "<init>", "fill", "allocate", "padLeft");
    private static final int MAX_SIZE = 1_000_000;

    private static final Map<String, Executable> CACHE = new ConcurrentHashMap<>();
    private static final Executable NONE;

    static {
        try {
            NONE = Object.class.getMethod("hashCode");
        } catch (NoSuchMethodException e) {
            throw new IllegalStateException(e);
        }
    }

    static final class NotSupported extends Exception {
        NotSupported() {
            super(null, null, false, false);
        }
    }

    private Jdk() {}

    static boolean constructible(String owner) {
        return PURE.contains(owner) && !owner.equals("java/lang/Math") && !owner.equals("java/lang/StrictMath");
    }

    /** Thrown by the called JDK method (to be handled by the emulated code's exception handlers). */
    static final class Thrown extends Exception {
        final Throwable real;

        Thrown(Throwable real) {
            super(null, null, false, false);
            this.real = real;
        }
    }

    /**
     * Calls an allowed JDK method. args already popped (receiver separate).
     * @return result converted to emulator form (char/boolean/byte/short -> Integer), or null for void
     */
    static Object call(String owner, String name, String desc, Object receiver, Object[] args) throws NotSupported, Thrown {
        if (!PURE.contains(owner) || DENY.contains(name)) throw new NotSupported();
        if (receiver != null && !(allowedReceiver(receiver))) throw new NotSupported();
        List<String> params = Emulator.params(desc);
        Object[] conv = new Object[args.length];
        for (int i = 0; i < args.length; i++) {
            Object a = args[i];
            if (a == Values.UNKNOWN || a instanceof Values.EmuObject || a instanceof Values.Uninit
                    || a instanceof Values.ClassRef || a instanceof Values.EmuThrowable || a == Values.THREAD) {
                throw new NotSupported();
            }
            conv[i] = convertArg(params.get(i), a);
            if (SIZING.contains(name) && conv[i] instanceof Integer n && n > MAX_SIZE) throw new NotSupported();
            if (conv[i] instanceof char[] cs && cs.length > MAX_SIZE * 4) throw new NotSupported();
            if (owner.equals("javax/crypto/spec/PBEKeySpec") && conv[i] instanceof Integer n && n > 200_000) {
                throw new NotSupported();
            }
        }
        Executable ex = lookup(owner, name, desc, params);
        try {
            Object r;
            if (ex instanceof Constructor<?> c) {
                r = c.newInstance(conv);
            return r;
            } else {
                Method m = (Method) ex;
                boolean isStatic = java.lang.reflect.Modifier.isStatic(m.getModifiers());
                if (!isStatic && receiver == null) throw new NotSupported();
                r = m.invoke(isStatic ? null : receiver, conv);
            }
            if (r instanceof String s && s.length() > MAX_SIZE) throw new NotSupported();
            char ret = desc.charAt(desc.indexOf(')') + 1);
            return ret == 'C' || ret == 'Z' || ret == 'B' || ret == 'S' ? toEmu(r) : r; // boxed objects stay objects
        } catch (InvocationTargetException e) {
            Throwable cause = e.getCause();
            if (cause instanceof Error) throw new NotSupported(); // never let OutOfMemory/StackOverflow through
            throw new Thrown(cause);
        } catch (IllegalAccessException | IllegalArgumentException | InstantiationException e) {
            throw new NotSupported();
        }
    }

    private static boolean allowedReceiver(Object r) {
        if (r instanceof String || r instanceof StringBuilder || r instanceof StringBuffer || r instanceof Number
                || r instanceof Character || r instanceof Boolean || r instanceof StackTraceElement) return true;
        String n = r.getClass().getName();
        return n.startsWith("java.util.Base64$") || n.startsWith("javax.crypto.") || n.startsWith("java.security.MessageDigest")
                || n.startsWith("sun.security.provider.") || n.startsWith("com.sun.crypto.provider.")
                || r instanceof java.nio.charset.Charset || r instanceof java.util.zip.CRC32 || r instanceof java.util.HexFormat
                || r instanceof java.security.Key;
    }

    private static Executable lookup(String owner, String name, String desc, List<String> params) throws NotSupported {
        String key = owner + "." + name + desc;
        Executable ex = CACHE.get(key);
        if (ex == NONE) throw new NotSupported();
        if (ex != null) return ex;
        try {
            Class<?> cls = Class.forName(owner.replace('/', '.'), false, null);
            Class<?>[] types = new Class<?>[params.size()];
            for (int i = 0; i < types.length; i++) types[i] = type(params.get(i));
            ex = name.equals("<init>") ? cls.getConstructor(types) : cls.getMethod(name, types);
            if (ex.isVarArgs() && name.equals("format")) throw new NoSuchMethodException();
            CACHE.put(key, ex);
            return ex;
        } catch (ReflectiveOperationException | LinkageError e) {
            CACHE.put(key, NONE);
            throw new NotSupported();
        }
    }

    static Class<?> type(String d) throws ClassNotFoundException {
        return switch (d.charAt(0)) {
            case 'I' -> int.class;
            case 'J' -> long.class;
            case 'Z' -> boolean.class;
            case 'B' -> byte.class;
            case 'C' -> char.class;
            case 'S' -> short.class;
            case 'F' -> float.class;
            case 'D' -> double.class;
            case 'L' -> Class.forName(d.substring(1, d.length() - 1).replace('/', '.'), false, null);
            case '[' -> Class.forName(d.replace('/', '.'), false, null);
            default -> throw new ClassNotFoundException(d);
        };
    }

    static Object convertArg(String d, Object v) {
        if (v == null) return null;
        return switch (d.charAt(0)) {
            case 'I' -> ((Number) v).intValue();
            case 'J' -> ((Number) v).longValue();
            case 'Z' -> ((Number) v).intValue() != 0;
            case 'B' -> (byte) ((Number) v).intValue();
            case 'C' -> (char) ((Number) v).intValue();
            case 'S' -> (short) ((Number) v).intValue();
            case 'F' -> ((Number) v).floatValue();
            case 'D' -> ((Number) v).doubleValue();
            default -> v;
        };
    }

    static Object toEmu(Object r) {
        if (r instanceof Character c) return (int) c;
        if (r instanceof Boolean b) return b ? 1 : 0;
        if (r instanceof Byte b) return (int) b;
        if (r instanceof Short s) return (int) s;
        return r;
    }

    static List<Object> list(Object... o) {
        return new ArrayList<>(List.of(o));
    }
}
