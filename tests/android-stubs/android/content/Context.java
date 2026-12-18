package android.content;
public class Context {
  public java.io.File getFilesDir() { return null; }
  public java.io.File getCacheDir() { return null; }
  public android.content.res.AssetManager getAssets() { return null; }
  public android.content.pm.ApplicationInfo getApplicationInfo() { return null; }
  public ContentResolver getContentResolver() { return null; }
  public static final String ACTIVITY_SERVICE = "activity";
  public <T> T getSystemService(Class<T> c) { return null; }
  public Object getSystemService(String name) { return null; }
  public ComponentName startService(Intent i) { return null; }
  public ComponentName startForegroundService(Intent i) { return null; }
  public static final String NOTIFICATION_SERVICE = "notification";
}
