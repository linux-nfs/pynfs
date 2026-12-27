from .environment import check, create_file, close_file
from xdrdef.nfs4_const import *
from xdrdef.nfs4_type import locker4, lock_owner4
from xdrdef.nfs4_type import open_to_lock_owner4
import nfs_ops
op = nfs_ops.NFS4ops()

def _new_owner_lock_op(open_stateid, owner):
    """WRITE_LT of the whole file by a new lock owner"""
    open_to_lock_owner = open_to_lock_owner4(0, open_stateid, 0,
                                             lock_owner4(0, owner))
    locker = locker4(open_owner=open_to_lock_owner, new_lock_owner=True)
    return op.lock(WRITE_LT, False, 0, NFS4_UINT64_MAX, locker)

def testLockOwnerConflict(t, env):
    """LOCK conflicts with a lock held by another lock owner of the client

    FLAGS: lock all
    CODE: LOCK1
    """
    sess = env.c1.new_client_session(env.testname(t))
    res = create_file(sess, env.testname(t))
    check(res)
    fh = res.resarray[-1].object
    open_stateid = res.resarray[-2].stateid

    res = sess.compound([op.putfh(fh),
                         _new_owner_lock_op(open_stateid, b"lock1")])
    check(res, msg="WRITE_LT by the first lock owner")
    lock_stateid = res.resarray[-1].lock_stateid

    # RFC 8881 Section 9.1.1: a state-owner, "when concatenated with
    # the current client ID, uniquely defines the owner of a lock
    # managed by the client." Two lock owners of one client are
    # therefore distinct owners. Section 9.1.2 describes WRITE_LT as
    # an "exclusive (WRITE_LT) byte-range lock", so their WRITE_LT
    # locks conflict.
    res = sess.compound([op.putfh(fh),
                         _new_owner_lock_op(open_stateid, b"lock2")])
    check(res, NFS4ERR_DENIED,
          "WRITE_LT by a second lock owner of the same client")

    res = sess.compound([op.putfh(fh),
                         op.locku(WRITE_LT, 0, lock_stateid,
                                  0, NFS4_UINT64_MAX)])
    check(res, msg="LOCKU by the first lock owner")
    res = close_file(sess, fh, stateid=open_stateid)
    check(res)
