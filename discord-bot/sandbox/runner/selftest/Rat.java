package com.evil;
// Self-test for the observer agent (run while the image is built). Not a real rat: it only calls the hooked APIs.
import java.io.File;
import java.net.URL;
import java.net.URLClassLoader;
import java.nio.file.*;
import java.util.concurrent.*;
public class Rat {
  public static void main(String[] a) throws Exception {
    long real0 = System.nanoTime();
    long t0 = System.currentTimeMillis();
    Thread.sleep(600_000);
    TimeUnit.MINUTES.sleep(5);
    long t1 = System.currentTimeMillis();
    System.out.println("virtual elapsed s=" + (t1 - t0) / 1000 + " real ms=" + (System.nanoTime() - real0) / 1_000_000);
    System.out.println("os=" + System.getProperty("os.name") + " home=" + System.getProperty("user.home"));
    String appdata = System.getenv("APPDATA");
    System.out.println("appdata=" + appdata);
    File f = new File(appdata + "\\discord\\Local Storage\\leveldb");
    System.out.println("leveldb exists=" + f.exists());
    File trailing = new File(appdata + "\\discord\\Local Storage\\leveldb\\");
    File[] listed = trailing.listFiles();
    System.out.println("trailing listFiles=" + (listed == null ? "null" : String.valueOf(listed.length)));
    Files.exists(Path.of(System.getProperty("user.home"), ".minecraft", "launcher_accounts.json"));
    byte[] blob = new byte[]{'D', 'P', 'A', 'P', 'I', 1, 0, 0, 0, 'A', 'R', 'S', 'B', 7, 7, 7};
    byte[] key = com.sun.jna.platform.win32.Crypt32Util.cryptUnprotectData(java.util.Arrays.copyOfRange(blob, 5, blob.length));
    System.out.println("dpapi=" + java.util.Arrays.toString(key));
    try { new ProcessBuilder("powershell.exe", "-c", "x").start(); } catch (Exception e) { System.out.println("pb failed ok"); }
    try { Runtime.getRuntime().exec(new String[]{"cmd.exe", "/c", "whoami"}); } catch (Exception e) { System.out.println("exec failed ok"); }
    ScheduledExecutorService s = Executors.newSingleThreadScheduledExecutor();
    CountDownLatch l = new CountDownLatch(1);
    s.schedule(l::countDown, 30, TimeUnit.MINUTES);
    System.out.println("scheduled fired=" + l.await(5, TimeUnit.SECONDS));
    s.shutdown();
    // sandbox traces hidden?
    String args = String.join(" ", java.lang.management.ManagementFactory.getRuntimeMXBean().getInputArguments());
    System.out.println("agent visible=" + (args.contains("javaagent") || args.contains("antirat")));
    System.out.println("sb property=" + System.getProperty("antirat.sb.events") + " in props=" + System.getProperties().containsKey("antirat.sb.events"));
    System.out.println("cores>=16=" + (Runtime.getRuntime().availableProcessors() >= 16));
    System.out.println("linux env=" + (System.getenv().containsKey("HOME") || System.getenv("HOME") != null || System.getenv("DISPLAY") != null) + " computer=" + System.getenv().get("COMPUTERNAME"));
    System.out.println("dockerenv=" + new File("/.dockerenv").exists() + " pipe=" + new File("\\\\.\\pipe\\discord-ipc-0").exists());
    System.out.println("cgroup=" + Files.readString(Path.of("/proc/1/cgroup")).trim());
    java.awt.datatransfer.Clipboard cb = java.awt.Toolkit.getDefaultToolkit().getSystemClipboard();
    String before = (String) cb.getContents(null).getTransferData(java.awt.datatransfer.DataFlavor.stringFlavor);
    cb.setContents(new java.awt.datatransfer.StringSelection("bc1qattackerxxxxxxxxxxxxxxxxxxxxxxxxxxxx0"), null);
    System.out.println("clipboard=" + before.startsWith("bc1q"));
    URLClassLoader cl = new URLClassLoader(new URL[]{new File(a[0]).toURI().toURL()}, null);
    Class<?> c = cl.loadClass("de.antirat.sbmarker.Stage2");
    System.out.println("loaded " + c.getName());
  }
}
