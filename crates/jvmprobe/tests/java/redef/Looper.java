package quirktest;

/** Version 2 of Looper: a different body, so the running version 1 frame becomes obsolete. */
public class Looper {
    public static volatile long counter;

    public static void spin() {
        while (true) {
            counter += 2;
            try { Thread.sleep(7); } catch (InterruptedException e) { return; }
        }
    }
}
