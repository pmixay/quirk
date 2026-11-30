package quirktest.game;

/** Stands in for a game class a cheat patched: its constant pool names a class defined from memory. */
public class Hooked {
    public static final String TARGET = "net/ccbluex/liquidbounce/features/module/modules/combat/KillAura";

    public static String target() { return TARGET; }
}
