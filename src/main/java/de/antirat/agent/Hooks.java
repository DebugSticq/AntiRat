package de.antirat.agent;

import de.antirat.agent.ClassPatcher.Hook;

import java.util.List;

/**
 * Where the hardened mode hooks into the JDK (and JNA). Matched by name and parameter types, not by exact
 * signature, so small changes between Java versions don't break them. Missing targets are simply skipped -
 * the self check shows which hooks are active.
 */
final class Hooks {

    private static final String INET = "Ljava/net/InetAddress;";
    private static final String SOCK = "Ljava/net/SocketAddress;";
    private static final String STR = "Ljava/lang/String;";
    private static final String PATH = "Ljava/nio/file/Path;";
    private static final String BUF = "Ljava/nio/ByteBuffer;";
    private static final String BUFS = "[Ljava/nio/ByteBuffer;";

    static final List<Hook> ALL = List.of(
            // every TCP connection of the JDK ends here (Socket, SocketChannel, HttpClient, Netty, Ktor CIO, ...)
            new Hook("sun/nio/ch/Net", "connect", null, "connect", false, false, INET + "|" + SOCK, "I?"),
            new Hook("sun/nio/ch/*AsynchronousSocketChannelImpl", "implConnect", null, "connect", false, false, SOCK),
            new Hook("sun/nio/ch/DatagramChannelImpl", "connect", null, "connect", false, false, SOCK),
            new Hook("sun/nio/ch/DatagramChannelImpl", "send", null, "udp", false, false, BUF, SOCK),
            // outgoing data: plain sockets and the plaintext side of TLS (token / webhook payload check)
            new Hook("sun/nio/ch/NioSocketImpl", "implWrite", null, "data", false, false, "[B", "I", "I"),
            new Hook("sun/nio/ch/SocketChannelImpl", "write", null, "data", false, false, BUF + "|" + BUFS, "I?", "I?"),
            new Hook("sun/security/ssl/SSLSocketImpl$AppOutputStream", "write", null, "data", false, false, "[B", "I", "I"),
            new Hook("sun/security/ssl/SSLEngineImpl", "wrap", null, "tls", true, false, BUFS, "I", "I"),
            // files (FileReader, Files.*, ZipFile, ... all end in these)
            new Hook("java/io/FileInputStream", "open", null, "read", false, false, STR),
            new Hook("java/io/FileOutputStream", "open", null, "write", false, false, STR),
            new Hook("java/io/RandomAccessFile", "open", null, "raf", false, false, STR, "I"),
            new Hook("sun/nio/fs/*FileSystemProvider", "newByteChannel", null, "nio", false, false, PATH, "Ljava/util/Set;"),
            new Hook("sun/nio/fs/*FileSystemProvider", "newFileChannel", null, "nio", false, false, PATH, "Ljava/util/Set;"),
            new Hook("sun/nio/fs/*FileSystemProvider", "newAsynchronousFileChannel", null, "nio", false, false, PATH, "Ljava/util/Set;"),
            new Hook("sun/nio/fs/*FileSystemProvider", "copy", null, "copy", false, false, PATH, PATH),
            new Hook("sun/nio/fs/*FileSystemProvider", "move", null, "copy", false, false, PATH, PATH),
            // links pointing into protected folders (read through the link afterwards)
            new Hook("sun/nio/fs/*FileSystemProvider", "createSymbolicLink", null, "link", false, false, PATH, PATH),
            new Hook("sun/nio/fs/*FileSystemProvider", "createLink", null, "link", false, false, PATH, PATH),
            // programs (Runtime.exec ends here too)
            new Hook("java/lang/ProcessBuilder", "start", "()Ljava/lang/Process;", "exec", true, false),
            // the own command line (contains the real token) via ProcessHandle
            new Hook("java/lang/ProcessHandleImpl$Info", "commandLine", null, "cmdline", true, true),
            new Hook("java/lang/ProcessHandleImpl$Info", "arguments", null, "cmdline", true, true),
            // native code
            new Hook("java/lang/ClassLoader", "loadLibrary", null, "loadlib", false, false, "Ljava/lang/Class;", STR + "|Ljava/io/File;"),
            new Hook("jdk/internal/loader/NativeLibraries$NativeLibraryImpl", "find", null, "sym", false, false, STR),
            new Hook("jdk/internal/loader/RawNativeLibraries$RawNativeLibraryImpl", "find", null, "sym", false, false, STR),
            new Hook("com/sun/jna/Function", "invoke", null, "jna", true, false),
            new Hook("com/sun/jna/Native", "register", null, "jnareg", false, false, "Ljava/lang/Class;")
    );

    private Hooks() {}

    static boolean targets(String internalName) {
        if (internalName == null) return false;
        for (Hook h : ALL) if (ClassPatcher.ownerMatches(h.owner(), internalName)) return true;
        return false;
    }
}
