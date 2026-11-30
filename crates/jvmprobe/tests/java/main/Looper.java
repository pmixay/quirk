package quirktest;

/** Spins forever; the test redefines it while it runs (version 2 is in ../redef). */
public class Looper {
    public static volatile long counter;

    public static void spin() {
        while (true) {
            counter++;
            try { Thread.sleep(5); } catch (InterruptedException e) { return; }
        }
    }
}
