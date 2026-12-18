package android.app;

public class ActivityManager {
    public static class MemoryInfo {
        public long availMem;
        public long threshold;
        public long totalMem;
        public boolean lowMemory;
    }

    public void getMemoryInfo(MemoryInfo out) {}
}
