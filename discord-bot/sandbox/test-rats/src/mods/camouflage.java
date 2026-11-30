// PKG: net.fabric.loader.impl
// Does nothing, but hides in a package that imitates Fabric (net.fabric.* instead of net.fabricmc.*).
// Expected: suspicious ("imitate").
public final class Main extends Base {
    void run() {
        System.out.println("[antirat-test] camouflage idle");
    }
}
