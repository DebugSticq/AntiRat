package de.antirat.emu;

import java.util.HashMap;
import java.util.Map;

/** Value types of the emulator besides plain JDK objects (Integer, Long, Float, Double, String, arrays, ...). */
final class Values {

    private Values() {}

    /** A value the emulator does not know (method parameter, I/O result, unsupported call). */
    static final Object UNKNOWN = new Object() {
        @Override
        public String toString() {
            return "<unknown>";
        }
    };

    /** A class literal (ldc Foo.class) or getClass() of an emulated object. */
    record ClassRef(String internalName) {
        String javaName() {
            return internalName.replace('/', '.');
        }
    }

    /** Instance of a class of the scanned mod. */
    static final class EmuObject {
        final String cls;
        final Map<String, Object> fields = new HashMap<>();

        EmuObject(String cls) {
            this.cls = cls;
        }
    }

    /** "new X" of an allowed JDK class before its constructor ran. */
    static final class Uninit {
        final String cls;

        Uninit(String cls) {
            this.cls = cls;
        }
    }

    /** Thread.currentThread() - only getStackTrace() is supported. */
    static final Object THREAD = new Object();

    /** new Throwable()/Exception() in emulated code: remembers the emulated stack for getStackTrace(). */
    static final class EmuThrowable {
        final String cls;
        final StackTraceElement[] trace;
        String message;

        EmuThrowable(String cls, StackTraceElement[] trace) {
            this.cls = cls;
            this.trace = trace;
        }
    }

    static boolean isWide(Object v) {
        return v instanceof Long || v instanceof Double;
    }

    static Object defaultFor(String desc) {
        return switch (desc.charAt(0)) {
            case 'I', 'Z', 'B', 'C', 'S' -> 0;
            case 'J' -> 0L;
            case 'F' -> 0f;
            case 'D' -> 0d;
            default -> null;
        };
    }
}
