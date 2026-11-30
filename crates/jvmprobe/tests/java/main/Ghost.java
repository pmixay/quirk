package quirktest;

/** Defined as a hidden class (Java 15+), the way a cheat can hide from Class.forName. Never loaded normally. */
public class Ghost {
    public static String hello() { return "boo"; }
}
