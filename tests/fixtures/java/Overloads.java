import android.app.PendingIntent;
class Holder {
  static Holder create(int u, PendingIntent pi, String p) { return null; }
  static Holder create(int u, ComponentName c, String p) { return null; }
  static Holder create(int u, ComponentName c) { return null; }
  static void log(String fmt, Object... a) {}
}
class S {
  private PendingIntent mPi; int mUserId; String mPkg;
  void f(ComponentName cn, java.util.List<String> xs) {
    var holder = Holder.create(mUserId, mPi, mPkg);
    Holder.create(mUserId, cn, "x");
    Holder.create(mUserId, cn);
    Holder.create(1, null, mPkg);
    Object o = cn;
    Holder.create(mUserId, (PendingIntent) o, mPkg + 1);
    for (String s : xs) { Holder.log("a %s", s, 3L, this); }
    Holder.log("only");
    long n = 5; Holder.create((int) n, mPi, getName());
  }
  String getName() { return ""; }
}
