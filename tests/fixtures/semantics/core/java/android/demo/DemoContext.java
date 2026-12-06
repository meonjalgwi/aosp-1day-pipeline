package android.demo;

public class DemoContext {
    public void enforceCallingPermission(String permission, String message) {
        if (checkCallingPermission(permission) != 0) throw new SecurityException(message);
    }
    public int checkCallingPermission(String permission) { return 0; }
    public int checkPermission(String permission, int pid, int uid) { return 0; }
    public int handleIncomingUser(int callingPid, int callingUid, int userId, String name) { return userId; }
    public void enforceSystemOrRoot(String message) { log(message); }    // void 인데 throw 근거 없음
    public void enforceShell(String message) { fail(message); }           // 같은 파일의 throw 하는 메서드 호출
    private void fail(String m) { throw new SecurityException(m); }
    private void log(String m) {}
}
