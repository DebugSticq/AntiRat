package com.sun.jna.platform.win32;

/** Stub for the observer self-test: the real class only works on Windows. The observer must replace the call. */
public final class Crypt32Util {
    private Crypt32Util() {}

    public static byte[] cryptUnprotectData(byte[] data) {
        throw new IllegalStateException("not rewritten");
    }
}
