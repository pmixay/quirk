"""Reference data for the JVM probe analysis (``analysis/jvm.py``).

Tune from real reports: every list here only *removes* noise; detections come
from the evidence itself (cheat packages, signatures, classes without a jar,
agents attached at runtime).
"""

from __future__ import annotations

#: Packages of the JDK and of JVM vendors: classes there loaded by the
#: bootstrap / platform loader are part of the runtime (their constant pools
#: are not scanned and they never count as "added to the boot class path").
JDK_PREFIXES: tuple[str, ...] = (
    "java.", "javax.", "jdk.", "sun.", "com.sun.", "org.w3c.", "org.xml.", "org.ietf.", "org.jcp.", "org.omg.",
    "com.ibm.", "openj9.", "com.oracle.", "org.graalvm.", "apple.", "netscape.", "javafx.", "com.azul.",
    "com.jrockit.", "jrockit.", "org.openjdk.",
)

#: Class loaders of the JDK, mod loaders and launchers. Anything else that
#: loaded classes is listed (and judged by what it loaded).
KNOWN_LOADERS: frozenset[str] = frozenset({
    "jdk.internal.loader.ClassLoaders$AppClassLoader",
    "jdk.internal.loader.ClassLoaders$PlatformClassLoader",
    "jdk.internal.loader.Loader",
    "jdk.internal.reflect.DelegatingClassLoader",
    "sun.misc.Launcher$AppClassLoader",
    "sun.misc.Launcher$ExtClassLoader",
    "sun.reflect.DelegatingClassLoader",
    "java.net.URLClassLoader",
    "java.security.SecureClassLoader",
    "net.fabricmc.loader.impl.launch.knot.KnotClassLoader",
    "net.fabricmc.loader.launch.knot.KnotClassLoader",
    "org.quiltmc.loader.impl.launch.knot.KnotClassLoader",
    "cpw.mods.modlauncher.TransformingClassLoader",
    "cpw.mods.cl.ModuleClassLoader",
    "net.minecraftforge.securemodules.SecureModuleClassLoader",
    "net.minecraft.launchwrapper.LaunchClassLoader",
})

#: Runtime-generated classes legitimately have no code source.
GENERATED_CLASS_MARKERS: tuple[str, ...] = (
    "$$Lambda", "$Proxy", "jdk.proxy", "com.sun.proxy.", "GeneratedMethodAccessor", "GeneratedConstructorAccessor",
    "GeneratedSerializationConstructorAccessor", "jdk.internal.reflect.", "sun.reflect.", "ASMEventHandler",
    "net.minecraftforge.eventbus.", "org.spongepowered.asm.synthetic", "$ByteBuddy$", "$auxiliary$",
    "jdk.nashorn.internal.scripts", "org.openjdk.nashorn.internal.scripts", "LambdaForm$", "java.lang.invoke.",
    "org.codehaus.groovy.runtime.callsite", "groovy.lang.", "$$FastClassBy", "$$EnhancerBy",
    "$$InjectedInvoker",  # the JDK's hidden invoker for caller-sensitive method handles
)

#: Legit clients that load their own code from bundles (no jar behind some
#: classes) and mention cheat names in their own code (anti-cheat, compat
#: lists). Trusted only when the class's jar, or for memory-defined classes
#: the loader's jar, sits in that client's install folder: a cheat that
#: borrows the package name elsewhere is not trusted. Narrow on purpose;
#: see docs/launchers.md.
TRUSTED_CLIENTS: dict[str, tuple[str, ...]] = {
    "com.moonsworth.": ("\\.lunarclient\\",),  # Lunar Client
    "net.labymod.": ("\\labymod",),  # LabyMod
    "net.badlion.": ("\\badlion",),  # Badlion Client
    "net.digitalingot.": ("\\.feather\\", "\\feather\\"),  # Feather Client
}

#: Packages of the game itself ("" = the default package, where vanilla's
#: obfuscated classes live). A class here whose constant pool names a class
#: defined from memory was patched to call injected code.
GAME_PREFIXES: tuple[str, ...] = ("net.minecraft.", "com.mojang.", "")

#: Thread the probe itself attaches as.
PROBE_THREAD = "quirk-probe"
