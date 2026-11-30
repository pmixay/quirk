package quirktest;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.InputStream;
import java.lang.instrument.ClassDefinition;
import java.lang.instrument.Instrumentation;
import java.lang.invoke.MethodHandles;
import java.lang.reflect.Array;
import java.lang.reflect.Method;
import java.net.URL;
import java.net.URLClassLoader;
import java.nio.file.Files;

/**
 * Test target: cheat classes defined from memory, a jar on a URLClassLoader, a lambda. With the optional arguments
 * (version-2 classes folder, a jar to delete) also: a game class naming a memory-defined class, a hidden class
 * (Java 15+), a jar deleted after loading, and a class redefined while one of its methods runs.
 */
public class ProbeTarget {
    static class InjectLoader extends ClassLoader {
        InjectLoader() { super(ProbeTarget.class.getClassLoader()); }

        Class<?> define(String name, byte[] b) { return defineClass(name, b, 0, b.length); }
    }

    static byte[] resource(String name) throws Exception {
        InputStream in = ProbeTarget.class.getResourceAsStream(name);
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        byte[] buf = new byte[8192];
        for (int n; (n = in.read(buf)) > 0; ) out.write(buf, 0, n);
        in.close();
        return out.toByteArray();
    }

    static void extras(File v2dir, File gone) throws Exception {
        Class.forName("quirktest.game.Hooked").getMethod("target").invoke(null);
        try {
            Object lookup = MethodHandles.lookup();
            Class<?> opt = Class.forName("java.lang.invoke.MethodHandles$Lookup$ClassOption");
            Object opts = Array.newInstance(opt, 0);
            Method dh = lookup.getClass().getMethod("defineHiddenClass", byte[].class, boolean.class, opts.getClass());
            dh.invoke(lookup, resource("/quirktest/Ghost.class"), true, opts);
        } catch (ClassNotFoundException | NoSuchMethodException e) {
            // before Java 15
        }
        URLClassLoader goneLoader = new URLClassLoader(new URL[] {gone.toURI().toURL()}, null);
        goneLoader.loadClass("com.example.legit.Helper").getMethod("site").invoke(null);
        goneLoader.close();
        if (!gone.delete()) throw new IllegalStateException("could not delete " + gone);
        Thread looper = new Thread(new Runnable() { public void run() { Looper.spin(); } }, "looper-thread");
        looper.setDaemon(true);
        looper.start();
        Thread.sleep(300);
        byte[] v2 = java.nio.file.Files.readAllBytes(new File(v2dir, "quirktest/Looper.class").toPath());
        Instrumentation inst = (Instrumentation) Class.forName("quirktest.agent.TestAgent").getField("inst").get(null);
        inst.redefineClasses(new ClassDefinition(Looper.class, v2));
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
        if (args.length > 3) {
            extras(new File(args[2]), new File(args[3]));
        }
        System.out.println("READY");
        System.out.flush();
        Thread.sleep(120_000);
    }
}
