from xdrdef.nfs4_const import *
from xdrdef.nfs4_type import state_protect4_a, state_protect_ops4
from xdrdef.nfs4_type import locker4, lock_owner4, open_to_lock_owner4
from .environment import check, open_create_file_op, use_obj
from rpc.security import AuthGss
from rpc.gss_const import rpc_gss_svc_integrity, rpc_gss_svc_privacy
import rpc.rpc as rpc
import nfs_ops
op = nfs_ops.NFS4ops()

def _privacy_cred(env):
    """Return a krb5p credential for the principal behind env.cred1"""
    c1 = env.c1
    call = c1.make_call_function(c1.c1, 0, c1.default_prog, c1.default_vers)
    cred = AuthGss().init_cred(call, target="nfs@%s" % env.opts.server)
    cred.service = rpc_gss_svc_privacy
    return cred

def _mach_cred_session(t, env, allow, need):
    """Create a session whose client ID uses SP4_MACH_CRED

    The machine credential is env.cred1, so the test has to run
    with --security=krb5i.
    """
    if env.opts.krb5pdir is None:
        t.fail_support("Needs --krb5pdir")
    if env.opts.flavor != rpc.RPCSEC_GSS or \
       env.opts.service != rpc_gss_svc_integrity:
        t.fail_support("Needs --security=krb5i")

    enforce = 1 << OP_CREATE_SESSION
    protect = state_protect4_a(SP4_MACH_CRED,
                               spa_mach_ops=state_protect_ops4(enforce, allow))
    c = env.c1.new_client(env.testname(t), protect=protect)
    if c.protect.type != SP4_MACH_CRED:
        # The state protection method of a client ID is set by spa_how,
        # and the spo_must_enforce result MUST include a requested
        # CREATE_SESSION (RFC 8881 Section 18.35.3). A reply with
        # another spr_how does not carry spo_must_enforce.
        t.fail("EXCHANGE_ID returned spr_how %d, expected SP4_MACH_CRED" %
               c.protect.type)
    for opnum in need:
        if not c.protect.must_allow & (1 << opnum):
            t.fail_support("Server does not allow %s with the machine "
                           "credential" % nfs_opnum4[opnum])
    sess = c.create_session()
    sess.compound([op.reclaim_complete(FALSE)])
    return sess

def _close(stateid):
    return op.close(0, stateid)

def _open_downgrade(stateid):
    return op.open_downgrade(stateid, 0, OPEN4_SHARE_ACCESS_READ,
                             OPEN4_SHARE_DENY_NONE)

def _locku(stateid):
    return op.locku(WRITE_LT, 0, stateid, 0, NFS4_UINT64_MAX)

def _delegreturn(stateid):
    return op.delegreturn(stateid)

_mach_opnum = {_close: OP_CLOSE, _open_downgrade: OP_OPEN_DOWNGRADE,
               _locku: OP_LOCKU, _delegreturn: OP_DELEGRETURN}

def _got_deleg(deleg):
    return deleg.delegation_type not in (OPEN_DELEGATE_NONE,
                                         OPEN_DELEGATE_NONE_EXT)

def _io_with_mach_op(t, env, io_op, io_name, mach_op=_close, mach_name="CLOSE"):
    """Send PUTFH, io_op(stateid), mach_op(stateid) with the machine
    credential

    The client ID uses SP4_MACH_CRED with CLOSE, OPEN_DOWNGRADE, LOCKU,
    and DELEGRETURN in spo_must_allow. The file is on an export that
    permits only krb5p, and the machine credential is krb5i. RFC 8881
    Section 2.6.3.1.1.7 requires PUTFH to return NFS4ERR_WRONGSEC on
    a security tuple mismatch. READ, WRITE, and SETATTR are not in
    spo_must_allow, so the machine credential does not exempt the
    COMPOUND. NFSD accepts PUTFH, mach_op(stateid) alone with the
    machine credential even though krb5i is not in the export's sec=
    list, and the test expects NFS4_OK. Section 2.6.3.1.1.7 does not
    exempt a spo_must_allow operation from the NFS4ERR_WRONGSEC
    requirement, so another server can return NFS4ERR_WRONGSEC
    instead.
    For LOCKU, a LOCK sent with krb5p supplies the lock stateid. For
    DELEGRETURN, the krb5p OPEN asks for a delegation.
    """
    sess = _mach_cred_session(t, env,
                              (1 << OP_CLOSE) | (1 << OP_OPEN_DOWNGRADE) |
                              (1 << OP_LOCKU) | (1 << OP_DELEGRETURN),
                              {OP_CLOSE, _mach_opnum[mach_op]})
    cred_p = _privacy_cred(env)

    name = env.testname(t)
    owner = b"owner_%s" % name
    path = env.opts.krb5pdir + [name]
    access = OPEN4_SHARE_ACCESS_BOTH
    if mach_op is _delegreturn:
        access |= OPEN4_SHARE_ACCESS_WANT_ANY_DELEG
    ops = open_create_file_op(sess, owner, path, access=access,
                              open_create=OPEN4_CREATE)
    res = sess.compound(ops, credinfo=cred_p)
    check(res, msg="OPEN of a file in --krb5pdir with krb5p")
    fh = res.resarray[-1].object
    stateid = res.resarray[-2].stateid

    mach_stateid = stateid
    if mach_op is _delegreturn:
        deleg = res.resarray[-2].delegation
        if not _got_deleg(deleg):
            # The server may not have probed the callback channel yet.
            ops = open_create_file_op(sess, owner, path, access=access)
            res = sess.compound(ops, credinfo=cred_p)
            check(res, msg="Second OPEN of the test file with krb5p")
            stateid = res.resarray[-2].stateid
            deleg = res.resarray[-2].delegation
        if deleg.delegation_type == OPEN_DELEGATE_WRITE:
            mach_stateid = deleg.write.stateid
        elif deleg.delegation_type == OPEN_DELEGATE_READ:
            mach_stateid = deleg.read.stateid
        else:
            t.fail_support("Server did not grant a delegation")
    elif mach_op is _open_downgrade:
        # OPEN_DOWNGRADE to READ needs an OPEN for READ by the same
        # open-owner (RFC 8881 Section 18.18.3).
        ops = open_create_file_op(sess, owner, path,
                                  access=OPEN4_SHARE_ACCESS_READ)
        res = sess.compound(ops, credinfo=cred_p)
        check(res, msg="OPEN for READ of the test file with krb5p")
        stateid = res.resarray[-2].stateid
        mach_stateid = stateid
    elif mach_op is _locku:
        locker = locker4(open_owner=open_to_lock_owner4(0, stateid, 0,
                                        lock_owner4(0, b"lock_%s" % name)),
                         new_lock_owner=True)
        res = sess.compound([op.putfh(fh),
                             op.lock(WRITE_LT, False, 0, NFS4_UINT64_MAX,
                                     locker)],
                            credinfo=cred_p)
        check(res, msg="LOCK of the test file with krb5p")
        mach_stateid = res.resarray[-1].lock_stateid

    res = sess.compound([op.putfh(fh), io_op(stateid), mach_op(mach_stateid)])
    check(res, NFS4ERR_WRONGSEC,
          msg="PUTFH, %s, %s with the krb5i machine credential" %
          (io_name, mach_name))
    if res.resarray[-1].resop != OP_PUTFH:
        t.fail("%s returned NFS4ERR_WRONGSEC, expected PUTFH to return it" %
               nfs_opnum4[res.resarray[-1].resop])

    res = sess.compound([op.putfh(fh), mach_op(mach_stateid)])
    check(res, msg="PUTFH, %s with the krb5i machine credential" % mach_name)

    if mach_op is not _close:
        if mach_op is _open_downgrade:
            stateid = res.resarray[-1].open_stateid
        res = sess.compound([op.putfh(fh), _close(stateid)])
        check(res, msg="PUTFH, CLOSE with the krb5i machine credential")

    res = sess.compound(use_obj(env.opts.krb5pdir) + [op.remove(name)],
                        credinfo=cred_p)
    check(res, msg="REMOVE of the test file with krb5p")

def testWriteClose(t, env):
    """A spo_must_allow CLOSE does not exempt a WRITE in its COMPOUND

    FLAGS: nfsd
    CODE: MACHCRED1
    """
    _io_with_mach_op(t, env,
              lambda stateid: op.write(stateid, 0, FILE_SYNC4, b"machcred"),
              "WRITE")

def testReadClose(t, env):
    """A spo_must_allow CLOSE does not exempt a READ in its COMPOUND

    FLAGS: nfsd
    CODE: MACHCRED2
    """
    _io_with_mach_op(t, env, lambda stateid: op.read(stateid, 0, 4096), "READ")

def testWriteOpenDowngrade(t, env):
    """A spo_must_allow OPEN_DOWNGRADE does not exempt a WRITE in its
    COMPOUND

    FLAGS: nfsd
    CODE: MACHCRED3
    """
    _io_with_mach_op(t, env,
              lambda stateid: op.write(stateid, 0, FILE_SYNC4, b"machcred"),
              "WRITE", _open_downgrade, "OPEN_DOWNGRADE")

def testReadOpenDowngrade(t, env):
    """A spo_must_allow OPEN_DOWNGRADE does not exempt a READ in its
    COMPOUND

    FLAGS: nfsd
    CODE: MACHCRED4
    """
    _io_with_mach_op(t, env, lambda stateid: op.read(stateid, 0, 4096),
                     "READ", _open_downgrade, "OPEN_DOWNGRADE")

def testWriteLocku(t, env):
    """A spo_must_allow LOCKU does not exempt a WRITE in its COMPOUND

    FLAGS: nfsd
    CODE: MACHCRED5
    """
    _io_with_mach_op(t, env,
              lambda stateid: op.write(stateid, 0, FILE_SYNC4, b"machcred"),
              "WRITE", _locku, "LOCKU")

def testReadLocku(t, env):
    """A spo_must_allow LOCKU does not exempt a READ in its COMPOUND

    FLAGS: nfsd
    CODE: MACHCRED6
    """
    _io_with_mach_op(t, env, lambda stateid: op.read(stateid, 0, 4096),
                     "READ", _locku, "LOCKU")

def testWriteDelegreturn(t, env):
    """A spo_must_allow DELEGRETURN does not exempt a WRITE in its
    COMPOUND

    FLAGS: nfsd
    CODE: MACHCRED7
    """
    _io_with_mach_op(t, env,
              lambda stateid: op.write(stateid, 0, FILE_SYNC4, b"machcred"),
              "WRITE", _delegreturn, "DELEGRETURN")

def testReadDelegreturn(t, env):
    """A spo_must_allow DELEGRETURN does not exempt a READ in its
    COMPOUND

    FLAGS: nfsd
    CODE: MACHCRED8
    """
    _io_with_mach_op(t, env, lambda stateid: op.read(stateid, 0, 4096),
                     "READ", _delegreturn, "DELEGRETURN")

def testSetattrClose(t, env):
    """A spo_must_allow CLOSE does not exempt a SETATTR in its COMPOUND

    FLAGS: nfsd
    CODE: MACHCRED9
    """
    _io_with_mach_op(t, env,
                     lambda stateid: op.setattr(stateid, {FATTR4_SIZE: 0}),
                     "SETATTR")

def _krb5p_open(env, sess, cred_p, owner, name, open_create=OPEN4_NOCREATE):
    """OPEN name in --krb5pdir with krb5p, return its filehandle and
    open stateid
    """
    ops = open_create_file_op(sess, owner, env.opts.krb5pdir + [name],
                              open_create=open_create)
    res = sess.compound(ops, credinfo=cred_p)
    check(res, msg="OPEN of a file in --krb5pdir with krb5p")
    return res.resarray[-1].object, res.resarray[-2].stateid

def testCloseWrite(t, env):
    """A spo_must_allow CLOSE does not exempt a WRITE that follows it

    Two open-owners open a file on an export that permits only krb5p.
    PUTFH, CLOSE(first stateid), WRITE(second stateid) arrives with
    the krb5i machine credential. WRITE is not in spo_must_allow, so
    PUTFH returns NFS4ERR_WRONGSEC (RFC 8881 Section 2.6.3.1.1.7).
    NFSD accepts PUTFH, CLOSE alone with the machine credential, and
    the test expects NFS4_OK for each stateid. Section 2.6.3.1.1.7
    does not exempt a spo_must_allow operation, so another server can
    return NFS4ERR_WRONGSEC instead.

    FLAGS: nfsd
    CODE: MACHCRED10
    """
    sess = _mach_cred_session(t, env, 1 << OP_CLOSE, {OP_CLOSE})
    cred_p = _privacy_cred(env)

    name = env.testname(t)
    fh, stateid1 = _krb5p_open(env, sess, cred_p, b"owner1_%s" % name, name,
                               OPEN4_CREATE)
    fh, stateid2 = _krb5p_open(env, sess, cred_p, b"owner2_%s" % name, name)

    res = sess.compound([op.putfh(fh), _close(stateid1),
                         op.write(stateid2, 0, FILE_SYNC4, b"machcred")])
    check(res, NFS4ERR_WRONGSEC,
          msg="PUTFH, CLOSE, WRITE with the krb5i machine credential")
    if res.resarray[-1].resop != OP_PUTFH:
        t.fail("%s returned NFS4ERR_WRONGSEC, expected PUTFH to return it" %
               nfs_opnum4[res.resarray[-1].resop])

    for stateid in (stateid1, stateid2):
        res = sess.compound([op.putfh(fh), _close(stateid)])
        check(res, msg="PUTFH, CLOSE with the krb5i machine credential")

    res = sess.compound(use_obj(env.opts.krb5pdir) + [op.remove(name)],
                        credinfo=cred_p)
    check(res, msg="REMOVE of the test file with krb5p")

def testGetattrClose(t, env):
    """NFSD accepts a GETATTR ahead of a spo_must_allow CLOSE

    The Linux NFS client sends PUTFH, GETATTR, CLOSE with the machine
    credential, and asks for the change, size, and timestamp
    attributes. NFSD accepts that COMPOUND for a file on an export
    that permits only krb5p even though the machine credential is
    krb5i, and the test expects NFS4_OK. GETATTR is not in
    spo_must_allow and RFC 8881 Section 2.6.3.1.1.7 does not exempt
    the COMPOUND, so another server can return NFS4ERR_WRONGSEC
    instead.

    FLAGS: nfsd
    CODE: MACHCRED11
    """
    sess = _mach_cred_session(t, env, 1 << OP_CLOSE, {OP_CLOSE})
    cred_p = _privacy_cred(env)

    name = env.testname(t)
    fh, stateid = _krb5p_open(env, sess, cred_p, b"owner_%s" % name, name,
                              OPEN4_CREATE)

    attrs = (1 << FATTR4_CHANGE) | (1 << FATTR4_SIZE) | \
            (1 << FATTR4_TIME_METADATA) | (1 << FATTR4_TIME_MODIFY)
    res = sess.compound([op.putfh(fh), op.getattr(attrs), _close(stateid)])
    check(res, msg="PUTFH, GETATTR, CLOSE with the krb5i machine credential")

    res = sess.compound(use_obj(env.opts.krb5pdir) + [op.remove(name)],
                        credinfo=cred_p)
    check(res, msg="REMOVE of the test file with krb5p")
