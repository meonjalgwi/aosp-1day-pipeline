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
class GuardUse2 {
    void identity(int uid) {
        if (Binder.getCallingUid() != uid) { return; }   // 조기 종료하는 조건: 보호
        doSink(uid);
    }
    void identityNoExit(int uid) {
        if (Binder.getCallingUid() == uid) { log(); }     // 막지 않음
        doSink(uid);
    }
    void sanitizerDiscarded(ActivityManagerInternal am, int pid, int uid, int userId) {
        am.handleIncomingUser(pid, uid, userId, false, 0, "x", null);   // 결과 버림
        doSink(userId);
    }
    void checkAsValue(Context ctx, int pid, int uid) {
        int r = ctx.checkPermission("p", pid, uid);       // 값으로만 씀: 흐름 확인 전
        doSink(uid);
    }
}
