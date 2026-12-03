class GuardUse {
    void discarded(Context ctx, String pkg) {
        ctx.checkCallingPermission("android.permission.X");      // 결과를 버림: 보호 아님
        doSink(pkg);
    }
    void checked(Context ctx, int pid, int uid) {
        if (ctx.checkPermission("android.permission.X", pid, uid) != 0) { return; }
        doSink(uid);
    }
    void enforced(Context ctx) {
        ctx.enforceCallingPermission("android.permission.X", "msg");
        doSink(1);
    }
    void sanitized(ActivityManagerInternal am, int pid, int uid, int userId) {
        int resolved = am.handleIncomingUser(pid, uid, userId, false, 0, "x", null);
        doSink(resolved);
    }
}
