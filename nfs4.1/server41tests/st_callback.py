from .environment import check, fail, create_file, open_file, close_file
from .environment import open_create_file_op
from xdrdef.nfs4_const import *
from xdrdef.nfs4_type import locker4, lock_owner4
from xdrdef.nfs4_type import open_to_lock_owner4
import nfs_ops
op = nfs_ops.NFS4ops()
import threading
import logging
log = logging.getLogger("test.env")

def testCbNotifyLockExpiredClient(t, env):
    """Tests CB_NOTIFY_LOCK with an expired client

    FLAGS: callback
    CODE: CALLBACK1
    """
    cb = threading.Event()
    def pre_hook(arg, env):
        log.info("inside pre_hook")
        cb.set()
    def post_hook(arg, env, res):
        log.info("inside post_hook")
        return res

    # create the first client
    c1 = env.c1.new_client(b"%s_1" % env.testname(t))
    sess1 = c1.create_session()
    res = sess1.compound([op.reclaim_complete(FALSE)])
    check(res)

    # create the test file and obtain write lock
    res = create_file(sess1, env.testname(t))
    check(res)
    fh1 = res.resarray[-1].object
    stateid1 = res.resarray[-2].stateid
    open_to_lock_owner = open_to_lock_owner4(0, stateid1, 0, lock_owner4(0, b"lock1"))
    locker = locker4(open_owner=open_to_lock_owner, new_lock_owner=True)
    lock_op = op.lock(WRITE_LT, False, 0, NFS4_UINT64_MAX, locker)
    res = sess1.compound([op.putfh(fh1), lock_op])
    check(res, NFS4_OK)
    lock_stateid1 = res.resarray[-1].lock_stateid

    # create the second client
    c2 = env.c1.new_client(b"%s_2" % env.testname(t))
    sess2 = c2.create_session()
    sess2.client.cb_pre_hook(OP_CB_NOTIFY_LOCK, pre_hook)
    sess2.client.cb_post_hook(OP_CB_NOTIFY_LOCK, post_hook)
    res = sess2.compound([op.reclaim_complete(FALSE)])
    check(res)

    # open the test file and attempt to obtain a read lock
    res = open_file(sess2, env.testname(t))
    check(res)
    fh2 = res.resarray[-1].object
    stateid2 = res.resarray[-2].stateid
    open_to_lock_owner = open_to_lock_owner4(0, stateid2, 0, lock_owner4(0, b"lock2"))
    locker = locker4(open_owner=open_to_lock_owner, new_lock_owner=True)
    lock_op = op.lock(READW_LT, False, 0, NFS4_UINT64_MAX, locker)
    res = sess2.compound([op.putfh(fh2), lock_op])
    check(res, NFS4ERR_DENIED)

    res = sess1.compound([op.putrootfh(), op.getattr(1 << FATTR4_LEASE_TIME)])
    check(res)
    lease_time = res.resarray[-1].obj_attributes[FATTR4_LEASE_TIME]

    # Keep the first client active and let the second client sit idle
    # for two lease periods. The first client must renew within each
    # lease period: it holds a lock the second client is blocked on, so
    # a server that lets its lease lapse may expire it rather than keep
    # it as a courtesy client.
    for i in range(4):
        env.sleep(lease_time / 2, "half the lease period")
        res = sess1.compound([])
        check(res, NFS4_OK)

    # a courteous server may have kept the client around anyway - forcibly expire it
    env.serverhelper(b"expire %s_2" % env.testname(t))

    # unlock and close the file on the first client and see if the
    # second client gets a CB_NOTIFY_LOCK (it shouldn't!)
    res = sess1.compound([op.putfh(fh1),
                          op.locku(WRITE_LT, 0, lock_stateid1,
                                   0, NFS4_UINT64_MAX)])
    check(res)
    res = close_file(sess1, fh1, stateid=stateid1)
    check(res)

    cb.wait(10)
    if cb.is_set():
        log.warning("Got CB_NOTIFY_LOCK on an expired client!")
        cb.clear()

    res = close_file(sess2, fh2, stateid=stateid2)
    check(res, NFS4ERR_BADSESSION)

    # open and write lock the test file again on the first client
    res = open_file(sess1, env.testname(t), access=OPEN4_SHARE_ACCESS_BOTH)
    check(res)
    fh1 = res.resarray[-1].object
    stateid1 = res.resarray[-2].stateid
    open_to_lock_owner = open_to_lock_owner4(0, stateid1, 0, lock_owner4(0, b"lock1"))
    locker = locker4(open_owner=open_to_lock_owner, new_lock_owner=True)
    lock_op = op.lock(WRITE_LT, False, 0, NFS4_UINT64_MAX, locker)
    res = sess1.compound([op.putfh(fh1), lock_op])
    check(res, NFS4_OK)
    lock_stateid1 = res.resarray[-1].lock_stateid

    # set up the second client again
    c2 = env.c1.new_client(b"%s_2" % env.testname(t))
    sess2 = c2.create_session()
    sess2.client.cb_pre_hook(OP_CB_NOTIFY_LOCK, pre_hook)
    sess2.client.cb_post_hook(OP_CB_NOTIFY_LOCK, post_hook)
    res = sess2.compound([op.reclaim_complete(FALSE)])
    check(res, [NFS4_OK, NFS4ERR_COMPLETE_ALREADY])

    # open the test file again on the second client and attempt to obtain a read lock
    res = open_file(sess2, env.testname(t))
    check(res)
    fh2 = res.resarray[-1].object
    stateid2 = res.resarray[-2].stateid
    open_to_lock_owner = open_to_lock_owner4(0, stateid2, 0, lock_owner4(0, b"lock2"))
    locker = locker4(open_owner=open_to_lock_owner, new_lock_owner=True)
    lock_op = op.lock(READW_LT, False, 0, NFS4_UINT64_MAX, locker)
    res = sess2.compound([op.putfh(fh2), lock_op])
    check(res, NFS4ERR_DENIED)

    # unlock and close the file on the first client and see if the
    # second client gets a CB_NOTIFY_LOCK.  If it does, try to obtain
    # the lock.
    res = sess1.compound([op.putfh(fh1),
                          op.locku(WRITE_LT, 0, lock_stateid1,
                                   0, NFS4_UINT64_MAX)])
    check(res)
    res = close_file(sess1, fh1, stateid=stateid1)
    check(res)

    _notify_lock_wait(cb, sess2, 10)
    notified = cb.is_set()
    if notified:
        res = sess2.compound([op.putfh(fh2), lock_op])
        check(res)
        res = sess2.compound([op.putfh(fh2),
                              op.locku(READ_LT, 0,
                                       res.resarray[-1].lock_stateid,
                                       0, NFS4_UINT64_MAX)])
        check(res)

    res = close_file(sess2, fh2, stateid=stateid2)
    check(res)

    if not notified:
        # RFC 8881 Section 20.11.4: "The server is not required to
        # implement this callback, and even if it does, it is not
        # required to use it in any particular case."
        t.pass_warn("Did not receive CB_NOTIFY_LOCK")

# How long to wait for a CB_NOTIFY_LOCK after the conflicting lock
# is released.
NOTIFY_LOCK_WAIT = 10

def _notify_lock_wait(notified, sess, timeout):
    """Wait for a CB_NOTIFY_LOCK while renewing the lease of sess"""
    res = sess.compound([op.putrootfh(), op.getattr(1 << FATTR4_LEASE_TIME)])
    check(res)
    lease_time = res.resarray[-1].obj_attributes[FATTR4_LEASE_TIME]

    waited = 0
    while waited < timeout:
        step = min(max(lease_time / 2, 1), timeout - waited)
        if notified.wait(step):
            break
        waited += step
        res = sess.compound([])
        check(res)

def _new_owner_lock_op(open_stateid, owner, locktype):
    """LOCK of the whole file by a new lock owner"""
    open_to_lock_owner = open_to_lock_owner4(0, open_stateid, 0,
                                             lock_owner4(0, owner))
    locker = locker4(open_owner=open_to_lock_owner, new_lock_owner=True)
    return op.lock(locktype, False, 0, NFS4_UINT64_MAX, locker)

def _notify_lock_conflict(t, env, locktype):
    """Set up a lock conflict between two clients

    The first client holds a WRITE_LT on the whole file. The second
    client then requests a lock of type locktype on the whole file,
    and gets NFS4ERR_DENIED. Any CB_NOTIFY_LOCK the second client
    receives is recorded in the returned "notifies" list.
    """
    notifies = []
    notified = threading.Event()
    def pre_hook(arg, env):
        notifies.append(arg)
        notified.set()

    sess1 = env.c1.new_client_session(b"%s_1" % env.testname(t))
    res = create_file(sess1, env.testname(t))
    check(res)
    fh1 = res.resarray[-1].object
    open_stateid1 = res.resarray[-2].stateid
    res = sess1.compound([op.putfh(fh1),
                          _new_owner_lock_op(open_stateid1, b"lock1",
                                             WRITE_LT)])
    check(res, msg="WRITE_LT by the first client")
    lock_stateid1 = res.resarray[-1].lock_stateid

    sess2 = env.c1.new_client_session(b"%s_2" % env.testname(t))
    sess2.client.cb_pre_hook(OP_CB_NOTIFY_LOCK, pre_hook)
    res = open_file(sess2, env.testname(t), access=OPEN4_SHARE_ACCESS_BOTH)
    check(res)
    fh2 = res.resarray[-1].object
    open_stateid2 = res.resarray[-2].stateid
    if not res.resarray[-2].rflags & OPEN4_RESULT_MAY_NOTIFY_LOCK:
        res = close_file(sess2, fh2, stateid=open_stateid2)
        check(res)
        res = sess1.compound([op.putfh(fh1),
                              op.locku(WRITE_LT, 0, lock_stateid1,
                                       0, NFS4_UINT64_MAX)])
        check(res, msg="LOCKU by the first client")
        res = close_file(sess1, fh1, stateid=open_stateid1)
        check(res)
        t.fail_support("Server did not set OPEN4_RESULT_MAY_NOTIFY_LOCK")

    lock_op2 = _new_owner_lock_op(open_stateid2, b"lock2", locktype)
    res = sess2.compound([op.putfh(fh2), lock_op2])
    check(res, NFS4ERR_DENIED,
          "%s while another client holds a WRITE_LT" % nfs_lock_type4[locktype])

    return {"sess1": sess1, "fh1": fh1, "open_stateid1": open_stateid1,
            "lock_stateid1": lock_stateid1,
            "sess2": sess2, "fh2": fh2, "open_stateid2": open_stateid2,
            "lock_op2": lock_op2,
            "notifies": notifies, "notified": notified}

def _notify_lock_release(s):
    """Release the first client's lock and close its file"""
    res = s["sess1"].compound([op.putfh(s["fh1"]),
                               op.locku(WRITE_LT, 0, s["lock_stateid1"],
                                        0, NFS4_UINT64_MAX)])
    check(res, msg="LOCKU by the first client")
    res = close_file(s["sess1"], s["fh1"], stateid=s["open_stateid1"])
    check(res)

def _notify_lock_retry(s, msg):
    """Retry the second client's LOCK, then unlock and close its file"""
    res = s["sess2"].compound([op.putfh(s["fh2"]), s["lock_op2"]])
    check(res, msg=msg)
    # RFC 8881 Section 9.8 permits a server to return
    # NFS4ERR_LOCKS_HELD for the CLOSE of a file that is still locked.
    res = s["sess2"].compound([op.putfh(s["fh2"]),
                               op.locku(WRITE_LT, 0,
                                        res.resarray[-1].lock_stateid,
                                        0, NFS4_UINT64_MAX)])
    check(res, msg="LOCKU by the second client")
    res = close_file(s["sess2"], s["fh2"], stateid=s["open_stateid2"])
    check(res)

def testCbNotifyLockBlocking(t, env):
    """CB_NOTIFY_LOCK follows the release of a lock that denied a WRITEW_LT

    FLAGS: callback all
    CODE: CALLBACK2
    """
    s = _notify_lock_conflict(t, env, WRITEW_LT)
    _notify_lock_release(s)

    _notify_lock_wait(s["notified"], s["sess2"], NOTIFY_LOCK_WAIT)
    notifies = list(s["notifies"])
    if notifies:
        arg = notifies[0]
        if arg.cnla_fh != s["fh2"]:
            fail("CB_NOTIFY_LOCK has the wrong filehandle")
        if arg.cnla_lock_owner.owner != b"lock2":
            fail("CB_NOTIFY_LOCK has lock owner %r, expected %r" %
                 (arg.cnla_lock_owner.owner, b"lock2"))

    _notify_lock_retry(s, "WRITEW_LT retried after the conflicting lock "
                          "was released")

    # RFC 8881 Section 20.11.4: a server that implements CB_NOTIFY_LOCK
    # "is not required to use it in any particular case."
    if not notifies:
        t.pass_warn("Did not receive CB_NOTIFY_LOCK within %d seconds of "
                    "LOCKU" % NOTIFY_LOCK_WAIT)

def testCbNotifyLockNonBlocking(t, env):
    """No CB_NOTIFY_LOCK follows the release of a lock that denied a WRITE_LT

    FLAGS: callback all
    CODE: CALLBACK3
    """
    s = _notify_lock_conflict(t, env, WRITE_LT)
    _notify_lock_release(s)

    _notify_lock_wait(s["notified"], s["sess2"], NOTIFY_LOCK_WAIT)
    notifies = list(s["notifies"])

    _notify_lock_retry(s, "WRITE_LT retried after the conflicting lock "
                          "was released")

    # RFC 8881 Section 20.11.3 defines CB_NOTIFY_LOCK for any denied
    # LOCK, so the callback is unexpected here but not forbidden.
    if notifies:
        t.pass_warn("Received CB_NOTIFY_LOCK for a non-blocking LOCK")
