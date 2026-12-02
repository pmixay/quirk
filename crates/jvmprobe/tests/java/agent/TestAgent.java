package quirktest.agent;

import java.lang.instrument.ClassFileTransformer;
import java.lang.instrument.Instrumentation;
import java.security.ProtectionDomain;

public class TestAgent {
    /** Used by ProbeTarget to redefine a running class. */
    public static volatile Instrumentation inst;

    public static void premain(String args, Instrumentation inst) {
        TestAgent.inst = inst;
        inst.addTransformer(new TestTransformer(), true);
    }

    public static class TestTransformer implements ClassFileTransformer {
        @Override
        public byte[] transform(ClassLoader loader, String name, Class<?> cls, ProtectionDomain pd, byte[] bytes) {
            return null;
        }
    }
}
