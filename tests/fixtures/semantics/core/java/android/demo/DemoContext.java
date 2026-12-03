package android.demo;

public class DemoContext {
    public void enforceCallingPermission(String permission, String message) {}
    public int checkCallingPermission(String permission) { return 0; }
    public int checkPermission(String permission, int pid, int uid) { return 0; }
    public int handleIncomingUser(int callingPid, int callingUid, int userId, String name) { return userId; }
}
