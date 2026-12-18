package android.app;
public class Notification {
  public static class Builder {
    public Builder(android.content.Context c, String channel) {}
    public Builder setContentTitle(CharSequence t) { return this; }
    public Builder setSmallIcon(int icon) { return this; }
    public Notification build() { return new Notification(); }
  }
}
