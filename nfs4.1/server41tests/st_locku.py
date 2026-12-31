from .st_create_session import create_session
from xdrdef.nfs4_const import *

from .environment import check, create_file, close_file
from xdrdef.nfs4_type import locker4, lock_owner4, open_to_lock_owner4
from xdrdef.nfs4_type import exist_lock_owner4
import nfs_ops
op = nfs_ops.NFS4ops()

def testOldLockStateid(t, env):
    """LOCKU with a lock stateid older than the current one
    should return NFS4ERR_OLD_STATEID

    RFC 8881 section 8.2.2: a stateid whose seqid is older than the
    current one for its "other" field is NFS4ERR_OLD_STATEID.

    FLAGS: locku oldid all
    CODE: LKU1
    """
    sess1 = env.c1.new_client_session(env.testname(t))
    res = create_file(sess1, env.testname(t))
    check(res)
    fh = res.resarray[-1].object
    open_stateid = res.resarray[-2].stateid

    # A lock from a new lock owner creates the lock stateid, at seqid 1
    open_to_lock_owner = open_to_lock_owner4(0, open_stateid, 0,
                                             lock_owner4(0, b"lock1"))
    locker = locker4(open_owner=open_to_lock_owner, new_lock_owner=True)
    res = sess1.compound([op.putfh(fh),
                          op.lock(WRITE_LT, False, 0, 1, locker)])
    check(res)
    old = res.resarray[-1].lock_stateid

    # A second lock under that stateid advances it to seqid 2
    locker = locker4(lock_owner=exist_lock_owner4(old, 0), new_lock_owner=False)
    res = sess1.compound([op.putfh(fh),
                          op.lock(WRITE_LT, False, 10, 1, locker)])
    check(res)
    current = res.resarray[-1].lock_stateid

    res = sess1.compound([op.putfh(fh), op.locku(WRITE_LT, 0, old, 0, 1)])
    check(res, NFS4ERR_OLD_STATEID, "LOCKU with old lock stateid")
    # The lock stateid must have survived
    res = sess1.compound([op.putfh(fh), op.locku(WRITE_LT, 0, current, 0, 1)])
    check(res)
    current = res.resarray[-1].lock_stateid

    # A server may fail a CLOSE while byte-range locks are held
    res = sess1.compound([op.putfh(fh), op.locku(WRITE_LT, 0, current, 10, 1)])
    check(res)

    res = close_file(sess1, fh, stateid=open_stateid)
    check(res)
