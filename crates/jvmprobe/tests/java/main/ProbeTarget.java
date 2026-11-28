package quirktest;

import java.io.File;
import java.lang.reflect.Method;
import java.net.URL;
import java.net.URLClassLoader;
import java.nio.file.Files;

/** Test target: cheat classes defined from memory, a jar on a URLClassLoader, a lambda. */
public class ProbeTarget {
    static class InjectLoader extends ClassLoader {
        InjectLoader() { super(ProbeTarget.class.getClassLoader()); }

        Class<?> define(String name, byte[] b) { return defineClass(name, b, 0, b.length); }
    }

    public static void main(String[] args) throws Exception {
        File cheatDir = new File(args[0]);
        InjectLoader inject = new InjectLoader();
        String pkg = "net.ccbluex.liquidbounce.features.module.modules.combat.";
        Class<?> aura = null;
        for (String n : new String[] {"KillAura", "ClickGui", "AutoClicker"}) {
            byte[] b = Files.readAllBytes(new File(cheatDir, pkg.replace('.', '/') + n + ".class").toPath());
            Class<?> c = inject.define(pkg + n, b);
            if (n.equals("KillAura")) aura = c;
        }
        URLClassLoader legit = new URLClassLoader(new URL[] {new File(args[1]).toURI().toURL()}, ProbeTarget.class.getClassLoader());
        Class<?> helper = legit.loadClass("com.example.legit.Helper");
        helper.getMethod("site").invoke(null);
        Runnable r = () -> System.out.print("");
        r.run();
        final Method run = aura.getMethod("run");
        Thread t = new Thread(() -> {
            try { run.invoke(null); } catch (Exception e) { throw new RuntimeException(e); }
        }, "cheat-thread");
        t.setDaemon(true);
        t.start();
        System.out.println("READY");
        System.out.flush();
        Thread.sleep(120_000);
    }
}
