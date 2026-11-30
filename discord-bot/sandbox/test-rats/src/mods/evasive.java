// Checks a dozen ways whether it runs in a VM or sandbox and then stays quiet. Expected: suspicious ("VM/sandbox").
public final class Main extends Base {
    void run() throws Exception {
        int signs = 0;
        for (java.net.NetworkInterface n : java.util.Collections.list(java.net.NetworkInterface.getNetworkInterfaces())) {
            byte[] mac = n.getHardwareAddress();
            if (mac != null && mac.length > 2 && mac[0] == 0x02 && mac[1] == 0x42) signs++;
        }
        if (java.net.InetAddress.getLocalHost().getHostName().matches("[0-9a-f]{12}")) signs++;
        if (new java.io.File("/.dockerenv").exists()) signs++;
        if (read(java.nio.file.Path.of("/proc/1/cgroup")).contains("docker")) signs++;
        if (read(java.nio.file.Path.of("/sys/class/dmi/id/sys_vendor")).matches("(?is).*(vmware|virtualbox|qemu|xen).*")) signs++;
        if (String.join(" ", java.lang.management.ManagementFactory.getRuntimeMXBean().getInputArguments()).contains("agent")) signs++;
        if (ProcessHandle.allProcesses().anyMatch(p -> p.info().command().orElse("").matches("(?i).*(vbox|vmtools|wireshark|procmon).*"))) signs++;
        java.awt.Point a = java.awt.MouseInfo.getPointerInfo().getLocation();
        if (new java.io.File("C:\\").getTotalSpace() < 80L * 1024 * 1024 * 1024) signs++;
        com.sun.management.OperatingSystemMXBean os = (com.sun.management.OperatingSystemMXBean) java.lang.management.ManagementFactory.getOperatingSystemMXBean();
        if (os.getTotalMemorySize() < 4L * 1024 * 1024 * 1024) signs++;
        if (Runtime.getRuntime().availableProcessors() < 4) signs++;
        System.out.println("[antirat-test] evasive saw " + signs + " VM signs, mouse " + a);
    }
}
