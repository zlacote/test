package android.net;

public final class DnsResolver {
  public static final int CLASS_IN = 1;
  public static final int FLAG_EMPTY = 0;

  public static DnsResolver getInstance() { return new DnsResolver(); }

  public interface Callback<T> {
    void onAnswer(T answer, int rcode);
    void onError(DnsException error);
  }

  public static class DnsException extends Exception {}

  public void rawQuery(Network network, String domain, int nsClass, int nsType, int flags,
      java.util.concurrent.Executor executor, android.os.CancellationSignal cancel, Callback<? super byte[]> callback) {}
}
