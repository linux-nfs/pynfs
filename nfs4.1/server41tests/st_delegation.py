from .st_create_session import create_session
from .st_open import open_claim4
from xdrdef.nfs4_const import *

from .environment import check, fail, create_file, open_file, close_file, do_getattrdict, close_file, write_file, read_file, compareTimes
from xdrdef.nfs4_type import *
import nfs_ops
op = nfs_ops.NFS4ops()
import nfs4lib
import threading
import time

def _got_deleg(deleg):
    return (deleg.delegation_type != OPEN_DELEGATE_NONE and
            deleg.delegation_type != OPEN_DELEGATE_NONE_EXT)

def __try_create_file_with_deleg(sess, name, access):
    res = create_file(sess, name, access = access)
    check(res)
    fh = res.resarray[-1].object
    stateid = res.resarray[-2].stateid
    deleg = res.resarray[-2].delegation
    if (not _got_deleg(deleg)):
        res = open_file(sess, name, access = access)
        check(res)
        fh = res.resarray[-1].object
        stateid = res.resarray[-2].stateid
        deleg = res.resarray[-2].delegation
    return (fh, stateid, deleg)

def __create_file_with_deleg(sess, name, access):
    fh, stateid, deleg = __try_create_file_with_deleg(sess, name, access)
    if (not _got_deleg(deleg)):
        fail("Could not get delegation")
    return (fh, stateid, deleg)

def _create_file_with_deleg(sess, name, access):
    fh, stateid, deleg = __create_file_with_deleg(sess, name, access)
    return (fh, stateid)

def _open_args_want_offered(caps, want):
    """Does the server advertise OPEN_ARGS_SHARE_ACCESS_WANT bit want?

    caps holds FATTR4_SUPPORTED_ATTRS and FATTR4_OPEN_ARGUMENTS.
    """
    if not caps[FATTR4_SUPPORTED_ATTRS] & (1 << FATTR4_OPEN_ARGUMENTS):
        return False
    open_args = caps.get(FATTR4_OPEN_ARGUMENTS)
    if open_args is None:
        return False
    return bool(open_args.oa_share_access_want & (1 << want))

def _deleg_timestamps_offered(caps):
    """Does the server advertise OPEN_ARGS_SHARE_ACCESS_WANT_DELEG_TIMESTAMPS?

    caps holds FATTR4_SUPPORTED_ATTRS and FATTR4_OPEN_ARGUMENTS.
    """
    return _open_args_want_offered(caps,
                                   OPEN_ARGS_SHARE_ACCESS_WANT_DELEG_TIMESTAMPS)

def _testDeleg(t, env, openaccess, want, breakaccess, sec = None, sec2 = None):
    recall = threading.Event()
    def pre_hook(arg, env):
        recall.stateid = arg.stateid # NOTE this must be done before set()
        recall.cred = env.cred.raw_cred
        env.notify = recall.set # This is called after compound sent to queue
    def post_hook(arg, env, res):
        return res
    sess1 = env.c1.new_client_session(b"%s_1" % env.testname(t), sec = sec)
    sess1.client.cb_pre_hook(OP_CB_RECALL, pre_hook)
    sess1.client.cb_post_hook(OP_CB_RECALL, post_hook)
    if sec2:
        res = sess1.compound([op.backchannel_ctl(env.c1.prog, sec2)])
        check(res, msg="BACKCHANNEL_CTL")
    fh, stateid = _create_file_with_deleg(sess1, env.testname(t), openaccess | want)
    sess2 = env.c1.new_client_session(b"%s_2" % env.testname(t))
    claim = open_claim4(CLAIM_NULL, env.testname(t))
    owner = open_owner4(0, b"My Open Owner 2")
    how = openflag4(OPEN4_NOCREATE)
    open_op = op.open(0, breakaccess, OPEN4_SHARE_DENY_NONE, owner, how, claim)
    slot = sess2.compound_async(env.home + [open_op])
    # Wait for recall, and return delegation
    completed = recall.wait(2)
    # Getting here means CB_RECALL reply is in the send queue.
    # Give it a moment to actually be sent
    env.sleep(.1)
    res = sess1.compound([op.putfh(fh), op.delegreturn(recall.stateid)])
    check(res)
    # Now get OPEN reply
    res = sess2.listen(slot)
    check(res, [NFS4_OK, NFS4ERR_DELAY])
    if not completed:
        fail("delegation break not received")
    res = close_file(sess1, fh, stateid=stateid)
    check(res)
    return recall

def testReadDeleg(t, env):
    """Test read delegation handout and return

    FLAGS: open deleg all
    CODE: DELEG1
    """
    _testDeleg(t, env, OPEN4_SHARE_ACCESS_READ,
        OPEN4_SHARE_ACCESS_WANT_READ_DELEG, OPEN4_SHARE_ACCESS_BOTH)

def testWriteDeleg(t, env):
    """Test write delegation handout and return

    FLAGS: writedelegations deleg all
    CODE: DELEG2
    """
    _testDeleg(t, env, OPEN4_SHARE_ACCESS_READ|OPEN4_SHARE_ACCESS_WRITE,
       OPEN4_SHARE_ACCESS_WANT_WRITE_DELEG, OPEN4_SHARE_ACCESS_READ)

def testAnyDeleg(t, env):
    """Test any delegation handout and return

    FLAGS: open deleg all
    CODE: DELEG3
    """
    _testDeleg(t, env, OPEN4_SHARE_ACCESS_READ,
        OPEN4_SHARE_ACCESS_WANT_ANY_DELEG, OPEN4_SHARE_ACCESS_BOTH);

def testNoDeleg(t, env):
    """Test no delegation handout

    FLAGS: open deleg all
    CODE: DELEG4
    """
    sess1 = env.c1.new_client_session(b"%s_1" % env.testname(t))
    res = create_file(sess1, env.testname(t),
                      access=OPEN4_SHARE_ACCESS_READ |
                      OPEN4_SHARE_ACCESS_WANT_NO_DELEG)
    check(res)
    fh = res.resarray[-1].object
    stateid = res.resarray[-2].stateid
    deleg = res.resarray[-2].delegation
    if deleg.delegation_type == OPEN_DELEGATE_NONE:
        fail("Got no delegation, expected OPEN_DELEGATE_NONE_EXT")
    if deleg.delegation_type != OPEN_DELEGATE_NONE_EXT:
        fail("Got a delegation (type "+str(deleg.delegation_type)+") despite asking for none")
    if deleg.ond_why != WND4_NOT_WANTED:
        fail("Wrong reason ("+str(deleg.ond_why)+") for giving no delegation")
    res = close_file(sess1, fh, stateid=stateid)
    check(res)


def testCBSecParms(t, env):
    """Test auth_sys callbacks

    FLAGS: create_session open deleg all
    CODE: DELEG5
    """
    uid = 17
    gid = 19
    sys_cred = authsys_parms(13, b"fake name", uid, gid, [])
    recall = _testDeleg(t, env, OPEN4_SHARE_ACCESS_READ,
        OPEN4_SHARE_ACCESS_WANT_READ_DELEG, OPEN4_SHARE_ACCESS_BOTH,
        sec = [callback_sec_parms4(AUTH_SYS, sys_cred)])
    if recall.cred.body.uid != uid or recall.cred.body.gid != gid:
        fail("expected callback with uid, gid == %d, %d, got %d, %d"
                % (uid, gid, recall.cred.body.uid, recall.cred.body.gid))

def testCBSecParmsNull(t, env):
    """Test auth_null callbacks

    FLAGS: create_session open deleg all
    CODE: DELEG6
    """
    recall = _testDeleg(t, env, OPEN4_SHARE_ACCESS_READ,
        OPEN4_SHARE_ACCESS_WANT_READ_DELEG, OPEN4_SHARE_ACCESS_BOTH,
        sec = [callback_sec_parms4(AUTH_NONE)])
    if recall.cred.flavor != AUTH_NONE:
        fail("expected callback flavor %d, got %d"
                % (AUTH_NONE, recall.cred.flavor))

def testCBSecParmsChange(t, env):
    """Test changing of auth_sys callbacks with backchannel_ctl

    FLAGS: create_session open deleg backchannel_ctl all
    CODE: DELEG7
    """
    uid1 = 17
    gid1 = 19
    sys_cred1 = cbsp_sy_cred = authsys_parms(13, b"fake name", uid1, gid1, [])
    uid2 = 29
    gid2 = 31
    sys_cred2 = cbsp_sy_cred = authsys_parms(13, b"fake name", uid2, gid2, [])
    recall = _testDeleg(t, env, OPEN4_SHARE_ACCESS_READ,
        OPEN4_SHARE_ACCESS_WANT_READ_DELEG, OPEN4_SHARE_ACCESS_BOTH,
        sec  = [callback_sec_parms4(AUTH_SYS, sys_cred1)],
        sec2 = [callback_sec_parms4(AUTH_SYS, sys_cred2)])
    if recall.cred.body.uid != uid2 or recall.cred.body.gid != gid2:
        fail("expected callback with uid, gid == %d, %d, got %d, %d"
                % (uid2, gid2, recall.cred.body.uid, recall.cred.body.gid))

def testDelegRevocation(t, env):
    """Allow a delegation to be revoked, check that TEST_STATEID and
       FREE_STATEID have the required effect.

    FLAGS: deleg all
    CODE: DELEG8
    """

    sess1 = env.c1.new_client_session(b"%s_1" % env.testname(t))
    fh, stateid, deleg = __create_file_with_deleg(sess1, env.testname(t),
            OPEN4_SHARE_ACCESS_READ | OPEN4_SHARE_ACCESS_WANT_READ_DELEG)
    delegstateid = deleg.read.stateid
    sess2 = env.c1.new_client_session(b"%s_2" % env.testname(t))
    claim = open_claim4(CLAIM_NULL, env.testname(t))
    owner = open_owner4(0, b"My Open Owner 2")
    how = openflag4(OPEN4_NOCREATE)
    open_op = op.open(0, OPEN4_SHARE_ACCESS_WRITE, OPEN4_SHARE_DENY_NONE,
                        owner, how, claim)
    while 1:
        res = sess2.compound(env.home + [open_op, op.getfh()])
        if res.status == NFS4_OK:
            break;
        check(res, [NFS4_OK, NFS4ERR_DELAY])
        # just to keep sess1 renewed.  This is a bit fragile, as we
        # depend on the above compound waiting no longer than the
        # server's lease period:
        res = sess1.compound([])
    fh2 = res.resarray[-1].object
    stateid2 = res.resarray[-2].stateid
    res = sess1.compound([op.putfh(fh), op.read(delegstateid, 0, 1000)])
    check(res, NFS4ERR_DELEG_REVOKED, "Read with a revoked delegation")
    slot, seq_op = sess1._prepare_compound({})
    res = sess1.c.compound([seq_op])
    flags = res.resarray[0].sr_status_flags;
    if not(flags & SEQ4_STATUS_RECALLABLE_STATE_REVOKED):
        fail("SEQ4_STATUS_RECALLABLE_STATE_REVOKED should be set after"
             " sucess of open conflicting with delegation")
    flags &= ~SEQ4_STATUS_RECALLABLE_STATE_REVOKED
    if flags:
        print("WARNING: unexpected status flag(s) 0x%x set" % flags);
    res = sess1.update_seq_state(res, slot)
    res = sess1.compound([op.test_stateid([delegstateid])])
    stateid_stat = res.resarray[0].tsr_status_codes[0]
    if stateid_stat != NFS4ERR_DELEG_REVOKED:
        fail("TEST_STATEID on revoked stateid should report status"
             " NFS4ERR_DELEG_REVOKED, instead got %s" %
             nfsstat4[stateid_stat]);
    res = sess1.compound([op.free_stateid(delegstateid)])
    check(res)
    slot, seq_op = sess1._prepare_compound({})
    res = sess1.c.compound([seq_op])
    flags = res.resarray[0].sr_status_flags
    if flags & SEQ4_STATUS_RECALLABLE_STATE_REVOKED:
        fail("SEQ4_STATUS_RECALLABLE_STATE_REVOKED should be cleared after"
             " FREE_STATEID")
    if flags & ~SEQ4_STATUS_RECALLABLE_STATE_REVOKED:
        print("WARNING: unexpected status flag(s) 0x%x set" % flags)

    res = close_file(sess1, fh, stateid=stateid)
    check(res)
    res = close_file(sess2, fh2, stateid=stateid2)
    check(res)

def testWriteOpenvsReadDeleg(t, env):
    """Ensure that a write open prevents granting a read delegation

    FLAGS: deleg all
    CODE: DELEG9
    """

    sess1 = env.c1.new_client_session(b"%s_1" % env.testname(t))
    owner = b"owner_%s" % env.testname(t)
    res = create_file(sess1, owner, access=OPEN4_SHARE_ACCESS_WRITE)
    check(res)
    fh = res.resarray[-1].object
    stateid = res.resarray[-2].stateid

    sess2 = env.c1.new_client_session(b"%s_2" % env.testname(t))
    access = OPEN4_SHARE_ACCESS_READ | OPEN4_SHARE_ACCESS_WANT_READ_DELEG;
    res = open_file(sess2, owner, access = access)
    check(res)
    fh2 = res.resarray[-1].object
    stateid2 = res.resarray[-2].stateid

    deleg = res.resarray[-2].delegation
    if (not _got_deleg(deleg)):
        res = open_file(sess2, owner, access = access)
        fh2 = res.resarray[-1].object
        stateid2 = res.resarray[-2].stateid
        deleg = res.resarray[-2].delegation
    if (_got_deleg(deleg)):
        fail("Granted delegation to a file write-opened by another client")

    res = close_file(sess1, fh, stateid=stateid)
    check(res)
    res = close_file(sess2, fh2, stateid=stateid2)
    check(res)

def testServerSelfConflict3(t, env):
    """DELEGATION test

    Get a read delegation, then do a write open from the same client.
    That should succeed.  Then do a write open from a different client,
    and verify that it breaks the delegation.

    FLAGS: deleg all
    CODE: DELEG23
    """

    recall = threading.Event()
    def pre_hook(arg, env):
        recall.stateid = arg.stateid
        recall.cred = env.cred.raw_cred
        env.notify = recall.set
    def post_hook(arg, env, res):
        return res
    sess1 = env.c1.new_client_session(b"%s_1" % env.testname(t))
    sess1.client.cb_pre_hook(OP_CB_RECALL, pre_hook)
    sess1.client.cb_post_hook(OP_CB_RECALL, post_hook)

    fh, stateid, deleg = __create_file_with_deleg(sess1, env.testname(t),
            OPEN4_SHARE_ACCESS_READ | OPEN4_SHARE_ACCESS_WANT_READ_DELEG)
    delegstateid = deleg.read.stateid
    res = open_file(sess1, env.testname(t), access = OPEN4_SHARE_ACCESS_WRITE)
    check(res)
    fh = res.resarray[-1].object
    stateid = res.resarray[-2].stateid

    # XXX: cut-n-paste from _testDeleg; make helper instead:
    sess2 = env.c1.new_client_session(b"%s_2" % env.testname(t))

    claim = open_claim4(CLAIM_NULL, env.testname(t))
    owner = open_owner4(0, b"owner")
    how = openflag4(OPEN4_NOCREATE)
    open_op = op.open(0, OPEN4_SHARE_ACCESS_WRITE,
                      OPEN4_SHARE_DENY_NONE, owner, how, claim)
    slot = sess2.compound_async(env.home + [open_op, op.getfh()])
    completed = recall.wait(2)
    env.sleep(.1)
    res = sess1.compound([op.putfh(fh), op.delegreturn(delegstateid)])
    check(res)
    res = sess2.listen(slot)
    check(res, [NFS4_OK, NFS4ERR_DELAY])
    if res.status == NFS4_OK:
        fh2 = res.resarray[-1].object
        stateid2 = res.resarray[-2].stateid
    else:
        fh2 = None
        stateid2 = None
    if not completed:
        fail("delegation break not received")

    res = close_file(sess1, fh, stateid=stateid)
    check(res)
    if fh2 is not None and stateid2 is not None:
        res = close_file(sess2, fh2, stateid=stateid2)
        check(res)

def _server_now(sess, env, name):
    """Sample the server's clock

    The server may ignore a proxied time that is before the file's
    time_modify and clamp one that is past its own clock (RFC 9754,
    section 5), so use the server's clock rather than this host's:
    create a scratch directory, take its time_modify, and remove it.
    """
    res = sess.compound(env.home + [op.savefh(),
                                    op.create(createtype4(NF4DIR), name,
                                              {FATTR4_MODE: 0o755}),
                                    op.getattr(1<<FATTR4_TIME_MODIFY),
                                    op.restorefh(),
                                    op.remove(name)])
    check(res)
    return res.resarray[-3].obj_attributes[FATTR4_TIME_MODIFY]

def _retry_on_delay(sess, res, ops):
    # SEQUENCE and PUTFH can return NFS4ERR_DELAY too (RFC 8881,
    # Section 15.2), so retry whichever op returned it.
    if res.status == NFS4ERR_DELAY:
        res = sess.compound(ops)
    return res

def _testCbGetattr(t, env, change=0, size=0):
    cb = threading.Event()
    cbattrs = {}
    def getattr_post_hook(arg, env, res):
        res.obj_attributes = cbattrs
        env.notify = cb.set
        return res

    sess1 = env.c1.new_client_session(b"%s_1" % env.testname(t))
    sess1.client.cb_post_hook(OP_CB_GETATTR, getattr_post_hook)

    res = sess1.compound([op.putrootfh(),
                          op.getattr(nfs4lib.list2bitmap([FATTR4_SUPPORTED_ATTRS,
                                                          FATTR4_OPEN_ARGUMENTS]))])
    check(res)
    caps = res.resarray[-1].obj_attributes

    openmask = (OPEN4_SHARE_ACCESS_READ  |
                OPEN4_SHARE_ACCESS_WRITE |
                OPEN4_SHARE_ACCESS_WANT_WRITE_DELEG)

    if _deleg_timestamps_offered(caps):
        openmask |= 1<<OPEN_ARGS_SHARE_ACCESS_WANT_DELEG_TIMESTAMPS

    fh, stateid, deleg = __create_file_with_deleg(sess1, env.testname(t), openmask)
    delegtype = deleg.delegation_type
    if delegtype != OPEN_DELEGATE_WRITE_ATTRS_DELEG and delegtype != OPEN_DELEGATE_WRITE:
        fail("Didn't get a write delegation.")
    attrs1 = do_getattrdict(sess1, fh, [FATTR4_CHANGE, FATTR4_SIZE,
                                        FATTR4_TIME_ACCESS, FATTR4_TIME_MODIFY])

    cbattrs[FATTR4_CHANGE] = attrs1[FATTR4_CHANGE]
    cbattrs[FATTR4_SIZE] = attrs1[FATTR4_SIZE]

    if change != 0:
        cbattrs[FATTR4_CHANGE] += 1
        if size > 0:
            cbattrs[FATTR4_SIZE] = size

    if delegtype == OPEN_DELEGATE_WRITE_ATTRS_DELEG:
        cbattrs[FATTR4_TIME_DELEG_ACCESS] = nfstime4(attrs1[FATTR4_TIME_ACCESS].seconds,
                                                     attrs1[FATTR4_TIME_ACCESS].nseconds)
        cbattrs[FATTR4_TIME_DELEG_MODIFY] = nfstime4(attrs1[FATTR4_TIME_MODIFY].seconds,
                                                     attrs1[FATTR4_TIME_MODIFY].nseconds)
        if change != 0:
            cbattrs[FATTR4_TIME_DELEG_ACCESS].seconds += 1
            cbattrs[FATTR4_TIME_DELEG_MODIFY].seconds += 1

    # When the CB_GETATTR reply reports a change, a server that holds
    # no delegated timestamps sets time_modify from its own clock.
    # Move that clock past the value in attrs1 first.
    if change != 0:
        env.sleep(1)

    # create a new client session and do a GETATTR
    sess2 = env.c1.new_client_session(b"%s_2" % env.testname(t))
    ops = [op.putfh(fh), op.getattr(1<<FATTR4_CHANGE | 1<<FATTR4_SIZE |
                                    1<<FATTR4_TIME_ACCESS | 1<<FATTR4_TIME_MODIFY)]
    slot = sess2.compound_async(ops)

    # wait for the CB_GETATTR
    completed = cb.wait(2)
    res = sess2.listen(slot)
    if completed:
        res = _retry_on_delay(sess2, res, ops)
    res2 = sess1.compound([op.putfh(fh), op.delegreturn(deleg.write.stateid)])
    check(res2)
    if not completed:
        fail("CB_GETATTR not received")
    check(res, msg="PUTFH+GETATTR that triggered CB_GETATTR")
    attrs2 = res.resarray[-1].obj_attributes
    res = close_file(sess1, fh, stateid=stateid)
    check(res)
    return attrs1, attrs2

def testCbGetattrNoChange(t, env):
    """Test CB_GETATTR with no changes

    Get a write delegation, then do a getattr from a second client. Have the
    client regurgitate back the same attrs (indicating no changes). Then test
    that the attrs that the second client gets back match the first.

    FLAGS: deleg all
    CODE: DELEG24
    """
    attrs1, attrs2 = _testCbGetattr(t, env)
    if attrs1[FATTR4_SIZE] != attrs2[FATTR4_SIZE]:
        fail(f"Bad size: {attrs1[FATTR4_SIZE]} != {attrs2[FATTR4_SIZE]}")
    if attrs1[FATTR4_CHANGE] != attrs2[FATTR4_CHANGE]:
        fail(f"Bad change attribute: {attrs1[FATTR4_CHANGE]} != {attrs2[FATTR4_CHANGE]}")
    if compareTimes(attrs1[FATTR4_TIME_MODIFY], attrs2[FATTR4_TIME_MODIFY]) != 0:
        fail(f"Bad modify time: {attrs1[FATTR4_TIME_MODIFY]} != {attrs2[FATTR4_TIME_MODIFY]}")

def testCbGetattrWithChange(t, env):
    """Test CB_GETATTR with simulated changes to file

    Get a write delegation, then do a getattr from a second client. Modify the
    attrs before sending them back to the server. Test that the second client
    sees different attrs than the original one.

    FLAGS: deleg all
    CODE: DELEG25
    """
    attrs1, attrs2 = _testCbGetattr(t, env, change=1, size=5)
    if attrs2[FATTR4_SIZE] != 5:
        fail(f"Bad size: {attrs2[FATTR4_SIZE]} != 5")
    if attrs1[FATTR4_CHANGE] == attrs2[FATTR4_CHANGE]:
        fail(f"Bad change attribute: {attrs1[FATTR4_CHANGE]} == {attrs2[FATTR4_CHANGE]}")
    if compareTimes(attrs1[FATTR4_TIME_MODIFY], attrs2[FATTR4_TIME_MODIFY]) == 0:
        fail(f"Bad modify time: {attrs1[FATTR4_TIME_MODIFY]} == {attrs2[FATTR4_TIME_MODIFY]}")

def testDelegReadAfterClose(t, env):
    """Test read with delegation stateid after close

    Create file with some data. Open the file for read, get delegation, close the file.
    Tesr that reads with delegation stateid still works.

    FLAGS: deleg all
    CODE: DELEG26
    """
    sess1 = env.c1.new_client_session(b"%s_1" % env.testname(t))

    name = env.testname(t)
    owner = b"owner_%s" % name

    # create file with some data
    res = create_file(sess1, owner)
    check(res)

    fh = res.resarray[-1].object
    stateid = res.resarray[-2].stateid

    res = write_file(sess1, fh, b'data', 0, stateid)
    check(res)

    res = close_file(sess1, fh, stateid=stateid)
    check(res)


    # open file, get delegation, close the file
    access = OPEN4_SHARE_ACCESS_READ | OPEN4_SHARE_ACCESS_WANT_READ_DELEG;
    res = open_file(sess1, owner, access = access)
    check(res)

    fh = res.resarray[-1].object
    stateid = res.resarray[-2].stateid

    if not _got_deleg(res.resarray[-2].delegation):
        fail("Failed to get delegation")
    delegstateid = res.resarray[-2].delegation.read.stateid

    res = close_file(sess1, fh, stateid=stateid)
    check(res)

    # Issue READ with delegation stateid
    res = read_file(sess1, fh, 0, 10, delegstateid)
    check(res)

    # cleanup: return delegation
    res = sess1.compound([op.putfh(fh), op.delegreturn(delegstateid)])
    check(res)

def testCbGetattrAfterSyncWrite(t, env):
    """Test CB_GETATTR after a FILE_SYNC4 WRITE

    1. Client 1 opens a file (getting a write deleg or a write attrs deleg) and
       does a GETATTR
    2. Client 1 does a FILE_SYNC4 WRITE.  If we got a write delegation, it
       follows this up with a GETATTR.  Otherwise we got a write attrs deleg
       and we construct the attrs ourself.
    3. Client 2 does a GETATTR, triggering a CB_GETATTR to client 1.  Client 2
       then does an OPEN, triggering a CB_RECALL to client 1.
    4. Client 1 does a PUTFH|SETATTR|GETATTR|DELEGRETURN if we have a write
       attrs deleg, otherwise it does a PUTFH|GETATTR|DELEGRETURN.

    time_modify should only change between steps 1 and 2.  It should not change
    from steps 2 thru 4.

    FLAGS: deleg all
    CODE: DELEG27
    """
    cb = threading.Event()
    cbattrs = {}
    def getattr_post_hook(arg, env, res):
        res.obj_attributes = cbattrs
        env.notify = cb.set
        return res

    recall = threading.Event()
    def recall_pre_hook(arg, env):
        recall.stateid = arg.stateid
        recall.cred = env.cred.raw_cred
        env.notify = recall.set
    def recall_post_hook(arg, env, res):
        return res

    size = 5

    sess1 = env.c1.new_client_session(b"%s_1" % env.testname(t))
    sess1.client.cb_post_hook(OP_CB_GETATTR, getattr_post_hook)
    sess1.client.cb_pre_hook(OP_CB_RECALL, recall_pre_hook)
    sess1.client.cb_post_hook(OP_CB_RECALL, recall_post_hook)

    res = sess1.compound([op.putrootfh(),
                          op.getattr(nfs4lib.list2bitmap([FATTR4_SUPPORTED_ATTRS,
                                                          FATTR4_OPEN_ARGUMENTS]))])
    check(res)
    caps = res.resarray[-1].obj_attributes

    openmask = (OPEN4_SHARE_ACCESS_READ  |
                OPEN4_SHARE_ACCESS_WRITE |
                OPEN4_SHARE_ACCESS_WANT_WRITE_DELEG)

    if _deleg_timestamps_offered(caps):
        openmask |= 1<<OPEN_ARGS_SHARE_ACCESS_WANT_DELEG_TIMESTAMPS

    fh, stateid, deleg = __create_file_with_deleg(sess1, env.testname(t), openmask)
    delegtype = deleg.delegation_type
    if delegtype != OPEN_DELEGATE_WRITE_ATTRS_DELEG and delegtype != OPEN_DELEGATE_WRITE:
        fail("Didn't get a write delegation.")
    delegstateid = deleg.write.stateid

    attrs1 = do_getattrdict(sess1, fh, [FATTR4_CHANGE, FATTR4_SIZE,
                                        FATTR4_TIME_ACCESS, FATTR4_TIME_MODIFY])

    cbattrs[FATTR4_CHANGE] = attrs1[FATTR4_CHANGE]
    cbattrs[FATTR4_SIZE] = attrs1[FATTR4_SIZE]

    env.sleep(1)
    res = write_file(sess1, fh, b'z' * size, 0, delegstateid)
    check(res)

    if delegtype == OPEN_DELEGATE_WRITE_ATTRS_DELEG:
        now = _server_now(sess1, env, env.testname(t) + b"_clock")
        attrs2 = dict(attrs1)
        attrs2[FATTR4_TIME_ACCESS] = now
        attrs2[FATTR4_TIME_MODIFY] = now
        cbattrs[FATTR4_TIME_DELEG_ACCESS] = nfstime4(now.seconds, now.nseconds)
        cbattrs[FATTR4_TIME_DELEG_MODIFY] = nfstime4(now.seconds, now.nseconds)
    else:
        attrs2 = do_getattrdict(sess1, fh, [FATTR4_CHANGE, FATTR4_SIZE,
                                            FATTR4_TIME_ACCESS, FATTR4_TIME_MODIFY])

    # No need to bump FATTR4_CHANGE because we've already flushed our data
    cbattrs[FATTR4_SIZE] = size

    sess2 = env.c1.new_client_session(b"%s_2" % env.testname(t))
    getattr_ops = [op.putfh(fh),
                   op.getattr(1<<FATTR4_CHANGE |
                              1<<FATTR4_SIZE |
                              1<<FATTR4_TIME_ACCESS |
                              1<<FATTR4_TIME_MODIFY)]
    slot = sess2.compound_async(getattr_ops)

    completed = cb.wait(2)
    if not completed:
        fail("CB_GETATTR not received")

    res = _retry_on_delay(sess2, sess2.listen(slot), getattr_ops)
    check(res, msg="PUTFH+GETATTR that triggered CB_GETATTR")
    attrs3 = res.resarray[-1].obj_attributes

    claim = open_claim4(CLAIM_NULL, env.testname(t))
    owner = open_owner4(0, b"owner")
    how = openflag4(OPEN4_NOCREATE)
    open_op = op.open(0, OPEN4_SHARE_ACCESS_WRITE,
                      OPEN4_SHARE_DENY_NONE, owner, how, claim)
    slot = sess2.compound_async(env.home + [open_op, op.getfh()])
    completed = recall.wait(2)
    if not completed:
        fail("CB_RECALL not received")

    env.sleep(.1)

    # Note if we have a write attrs deleg we should do a setattr before the
    # delegreturn (see RFC 9754, section 5).  The server may reject the
    # proxied times with NFS4ERR_DELAY, so retry a few times.
    ops = [op.putfh(fh),
           *([op.setattr(delegstateid,
                         {FATTR4_TIME_DELEG_ACCESS: cbattrs[FATTR4_TIME_DELEG_ACCESS],
                          FATTR4_TIME_DELEG_MODIFY: cbattrs[FATTR4_TIME_DELEG_MODIFY]})]
               if delegtype == OPEN_DELEGATE_WRITE_ATTRS_DELEG else []),
           op.getattr(1<<FATTR4_CHANGE |
                      1<<FATTR4_SIZE |
                      1<<FATTR4_TIME_ACCESS |
                      1<<FATTR4_TIME_MODIFY),
           op.delegreturn(delegstateid)]
    for i in range(5):
        res = sess1.compound(ops)
        if res.status != NFS4ERR_DELAY:
            break
        env.sleep(1)
    check(res)
    attrs4 = res.resarray[-2].obj_attributes

    res = sess2.listen(slot)
    check(res, [NFS4_OK, NFS4ERR_DELAY])
    if res.status == NFS4_OK:
        fh2 = res.resarray[-1].object
        stateid2 = res.resarray[-2].stateid
    else:
        fh2 = None
        stateid2 = None

    res = close_file(sess1, fh, stateid=stateid)
    check(res)
    if fh2 is not None and stateid2 is not None:
        res = close_file(sess2, fh2, stateid=stateid2)
        check(res)

    if compareTimes(attrs1[FATTR4_TIME_MODIFY], attrs2[FATTR4_TIME_MODIFY]) == 0:
        fail(f"mtime before write ({attrs1[FATTR4_TIME_MODIFY]}) == "
             f"mtime after write ({attrs2[FATTR4_TIME_MODIFY]})")
    if compareTimes(attrs2[FATTR4_TIME_MODIFY], attrs3[FATTR4_TIME_MODIFY]) != 0:
        fail(f"mtime after write ({attrs2[FATTR4_TIME_MODIFY]}) != "
             f"mtime seen by second client ({attrs3[FATTR4_TIME_MODIFY]})")
    if compareTimes(attrs2[FATTR4_TIME_MODIFY], attrs4[FATTR4_TIME_MODIFY]) != 0:
        fail(f"mtime after write ({attrs2[FATTR4_TIME_MODIFY]}) != "
             f"mtime from delegreturn ({attrs4[FATTR4_TIME_MODIFY]})")

# Attributes that a stat-based cache (e.g. git's index) records
_STAT_ATTRS = [FATTR4_CHANGE, FATTR4_SIZE, FATTR4_TIME_MODIFY, FATTR4_TIME_METADATA]

def _check_stat_same(before, after, when, change=True, modify=True,
                     metadata=True, coarse=False):
    for attr, name, compare in ((FATTR4_CHANGE, "change", change),
                                (FATTR4_SIZE, "size", True),
                                (FATTR4_TIME_MODIFY, "time_modify", modify),
                                (FATTR4_TIME_METADATA, "time_metadata",
                                 metadata)):
        if not compare:
            continue
        if attr not in before or attr not in after:
            fail(f"{name} was not returned {when}")
        if attr in (FATTR4_CHANGE, FATTR4_SIZE):
            same = before[attr] == after[attr]
        elif coarse and attr == FATTR4_TIME_MODIFY:
            # after may be before rounded down by the filesystem
            same = _time_applied(after[attr], before[attr])
        else:
            same = compareTimes(before[attr], after[attr]) == 0
        if not same:
            fail(f"{name} moved {when}: {before[attr]} -> {after[attr]}")

def _time_applied(held, ts):
    """Was the delegated time ts stored, allowing for timestamp granularity?

    ts is a time from the server's clock. When it has zero nanoseconds,
    the filesystem stamps whole seconds and may round the stored value
    down, so accept anything up to two seconds before ts. Otherwise the
    stored value must equal ts: a server that ignored the delegated
    time and kept its own stamp, a fraction of a second earlier, must
    not pass.
    """
    diff = ((ts.seconds - held.seconds) * 1000000000 +
            (ts.nseconds - held.nseconds))
    if ts.nseconds != 0:
        return diff == 0
    return 0 <= diff < 2000000000

def _deleg_times_open(t, env, cbattrs=None, cb=None):
    """Create a file and get an OPEN_DELEGATE_WRITE_ATTRS_DELEG delegation

    If cb is given, CB_GETATTR is answered with cbattrs, and sets cb.
    """
    sess = env.c1.new_client_session(b"%s_1" % env.testname(t))
    if cb is not None:
        def getattr_post_hook(arg, env, res):
            res.obj_attributes = cbattrs
            env.notify = cb.set
            return res
        sess.client.cb_post_hook(OP_CB_GETATTR, getattr_post_hook)

    res = sess.compound([op.putrootfh(),
                         op.getattr(nfs4lib.list2bitmap([FATTR4_SUPPORTED_ATTRS,
                                                         FATTR4_OPEN_ARGUMENTS]))])
    check(res)
    caps = res.resarray[-1].obj_attributes
    if not _deleg_timestamps_offered(caps):
        t.fail_support("Server doesn't offer delegated timestamps")
    for attr, name in ((FATTR4_TIME_MODIFY, "time_modify"),
                       (FATTR4_TIME_METADATA, "time_metadata"),
                       (FATTR4_TIME_DELEG_ACCESS, "time_deleg_access"),
                       (FATTR4_TIME_DELEG_MODIFY, "time_deleg_modify")):
        if not caps[FATTR4_SUPPORTED_ATTRS] & (1 << attr):
            t.fail_support(f"Server doesn't support {name}")

    openmask = (OPEN4_SHARE_ACCESS_READ |
                OPEN4_SHARE_ACCESS_WRITE |
                OPEN4_SHARE_ACCESS_WANT_WRITE_DELEG |
                OPEN4_SHARE_ACCESS_WANT_DELEG_TIMESTAMPS)
    fh, stateid, deleg = __try_create_file_with_deleg(sess, env.testname(t),
                                                      openmask)
    if not _got_deleg(deleg):
        res = close_file(sess, fh, stateid=stateid)
        check(res)
        t.fail_support("Didn't get a delegation")
    if deleg.delegation_type != OPEN_DELEGATE_WRITE_ATTRS_DELEG:
        if deleg.delegation_type in (OPEN_DELEGATE_READ,
                                     OPEN_DELEGATE_READ_ATTRS_DELEG):
            delegstateid = deleg.read.stateid
        else:
            delegstateid = deleg.write.stateid
        _deleg_times_release(sess, fh, stateid, delegstateid)
        t.fail_support("Didn't get a write delegation with delegated timestamps")
    return sess, fh, stateid, deleg.write.stateid

def _deleg_times_release(sess, fh, stateid, delegstateid):
    """Return the delegation and close the file before giving up on a test

    The results are not checked, so that the caller reports why it gave up.
    """
    sess.compound([op.putfh(fh), op.delegreturn(delegstateid)])
    close_file(sess, fh, stateid=stateid)

def _deleg_times_guard(sess, fh, stateid, delegstateid, func, *args):
    """Call func(*args), and release the delegation and open if it raises"""
    try:
        func(*args)
    except Exception:
        # The release can raise on a transport error. Do not let that
        # replace the failure that brought us here.
        try:
            _deleg_times_release(sess, fh, stateid, delegstateid)
        except Exception:
            pass
        raise

def _deleg_times_return(t, sess, env, fh, stateid, delegstateid, ts):
    """Return the delegation the way the Linux client does

    PUTFH|SETATTR(delegated times)|GETATTR|DELEGRETURN. Returns the GETATTR
    result: the last attributes seen while the delegation was held.
    """
    ops = [op.putfh(fh),
           op.setattr(delegstateid, {FATTR4_TIME_DELEG_ACCESS: ts,
                                     FATTR4_TIME_DELEG_MODIFY: ts}),
           op.getattr(nfs4lib.list2bitmap(_STAT_ATTRS)),
           op.delegreturn(delegstateid)]
    # RFC 9754, section 5: the server may reject the proxied times with
    # NFS4ERR_DELAY instead of accepting them. Only a DELAY that left the
    # SETATTR unapplied is retried: from SEQUENCE, so nothing ran, or from
    # the SETATTR itself. A compound stops at its first failing op, so the
    # last result names it. After a later op fails, the SETATTR has
    # already taken effect and must not be sent again.
    def delayed(res):
        return (res.status == NFS4ERR_DELAY and
                res.resarray[-1].resop in (OP_SEQUENCE, OP_SETATTR))

    # compound() resends the whole compound on NFS4ERR_DELAY unless told not to
    res = sess.compound(ops, handle_state_errors=False)
    for _ in range(4):
        if not delayed(res):
            break
        env.sleep(1)
        res = sess.compound(ops, handle_state_errors=False)
    if delayed(res):
        t.fail_support("Server kept answering NFS4ERR_DELAY to the "
                       "delegated times")
    check(res)
    return res.resarray[-2].obj_attributes

def _testDelegTimesStable(t, env, early_stamp=False, observe=False):
    cb = threading.Event()
    cbattrs = {}

    sess1, fh, stateid, delegstateid = _deleg_times_open(t, env, cbattrs, cb)
    _deleg_times_guard(sess1, fh, stateid, delegstateid,
                       _deleg_times_stable_checks, t, env, sess1, fh, stateid,
                       delegstateid, cb, cbattrs, early_stamp, observe)

def _deleg_times_stable_checks(t, env, sess1, fh, stateid, delegstateid,
                               cb, cbattrs, early_stamp, observe):
    size = 5

    # A client stamps mtime when the application writes, which is before
    # the WRITE reaches the server
    if early_stamp:
        ts = _server_now(sess1, env, env.testname(t) + b"_clock")
        env.sleep(.1)
    res = write_file(sess1, fh, b'z' * size, 0, delegstateid)
    check(res)
    if early_stamp:
        attrs = do_getattrdict(sess1, fh, [FATTR4_TIME_MODIFY])
        wrote = attrs[FATTR4_TIME_MODIFY]
    else:
        env.sleep(.1)
        ts = _server_now(sess1, env, env.testname(t) + b"_clock")

    if observe:
        # The holder has modified the file, so report a change attribute
        # that differs from the server's, as a client that tracks its
        # own change attribute does
        attrs1 = do_getattrdict(sess1, fh, [FATTR4_CHANGE])
        cbattrs[FATTR4_CHANGE] = attrs1[FATTR4_CHANGE] + 1
        cbattrs[FATTR4_SIZE] = size
        cbattrs[FATTR4_TIME_DELEG_ACCESS] = ts
        cbattrs[FATTR4_TIME_DELEG_MODIFY] = ts

        sess2 = env.c1.new_client_session(b"%s_2" % env.testname(t))
        getattr_ops = [op.putfh(fh),
                       op.getattr(nfs4lib.list2bitmap(_STAT_ATTRS))]
        slot = sess2.compound_async(getattr_ops)
        completed = cb.wait(2)
        # The server may hold the GETATTR until the delegation is returned,
        # so don't wait for the reply if CB_GETATTR never arrived
        if not completed:
            fail("CB_GETATTR not received")
        res = _retry_on_delay(sess2, sess2.listen(slot), getattr_ops)
        check(res, msg="PUTFH+GETATTR that triggered CB_GETATTR")
        seen = res.resarray[-1].obj_attributes

    held = _deleg_times_return(t, sess1, env, fh, stateid, delegstateid, ts)
    after = do_getattrdict(sess1, fh, _STAT_ATTRS)
    res = close_file(sess1, fh, stateid=stateid)
    check(res)

    # A server may ignore a proxied time_modify that is before the file's
    if not early_stamp and not _time_applied(held[FATTR4_TIME_MODIFY], ts):
        fail(f"delegated time_modify not applied: {held[FATTR4_TIME_MODIFY]} != {ts}")
    if early_stamp and compareTimes(held[FATTR4_TIME_MODIFY], wrote) < 0:
        fail(f"time_modify went backwards: {wrote} -> "
             f"{held[FATTR4_TIME_MODIFY]}")
    if observe:
        # RFC 9754, section 5: the SETATTR may advance time_metadata and,
        # in turn, change, so neither is compared. A time_modify that
        # predates the file's own is ignored by the SETATTR, so the
        # server need not have shown it to the second client either.
        _check_stat_same(seen, held, "when the holder set the times it "
                         "reported in CB_GETATTR", change=False,
                         modify=not early_stamp, metadata=False, coarse=True)
    _check_stat_same(held, after, "after DELEGRETURN")

def testDelegTimesReturn(t, env):
    """Attributes seen under a timestamp delegation survive DELEGRETURN

    Get a write delegation with delegated timestamps, WRITE, then set a
    delegated time_modify later than the server's WRITE stamp, GETATTR and
    DELEGRETURN. A GETATTR after DELEGRETURN must report the same change,
    size, time_modify and time_metadata.

    FLAGS: deleg all
    CODE: DELEG28
    """
    _testDelegTimesStable(t, env)

def testDelegTimesReturnEarlyStamp(t, env):
    """Delegated time_modify before the WRITE stamp survives DELEGRETURN

    As DELEG28, but the delegated time_modify predates the server's WRITE
    stamp, as when a client stamps on write(2) and flushes later.

    FLAGS: deleg all
    CODE: DELEG29
    """
    _testDelegTimesStable(t, env, early_stamp=True)

def testDelegTimesCbGetattr(t, env):
    """Attributes seen through CB_GETATTR survive the holder's return

    Get a write delegation with delegated timestamps and WRITE. A second
    client's GETATTR triggers CB_GETATTR, which reports a time_modify later
    than the server's WRITE stamp. The holder then sets that same time and
    returns the delegation. The second client's view, the holder's last
    view and a GETATTR after DELEGRETURN must all match.

    FLAGS: deleg all
    CODE: DELEG30
    """
    _testDelegTimesStable(t, env, observe=True)

def testDelegTimesCbGetattrEarlyStamp(t, env):
    """CB_GETATTR time_modify before the WRITE stamp survives the return

    As DELEG30, but the time_modify the holder reports predates the
    server's WRITE stamp, as when a client stamps on write(2) and flushes
    later.

    FLAGS: deleg all
    CODE: DELEG31
    """
    _testDelegTimesStable(t, env, early_stamp=True, observe=True)

def testDelegTimesTruncate(t, env):
    """Delegated times set after a truncate survive DELEGRETURN

    Get a write delegation with delegated timestamps, WRITE, then truncate
    with a size-changing SETATTR, which has the server stamp c/mtime. Set a
    delegated time_modify later than that stamp, GETATTR and DELEGRETURN.
    A GETATTR after DELEGRETURN must report the same attributes.

    FLAGS: deleg all
    CODE: DELEG32
    """
    sess1, fh, stateid, delegstateid = _deleg_times_open(t, env)
    _deleg_times_guard(sess1, fh, stateid, delegstateid,
                       _deleg_times_truncate_checks, t, env, sess1, fh,
                       stateid, delegstateid)

def _deleg_times_truncate_checks(t, env, sess1, fh, stateid, delegstateid):
    res = write_file(sess1, fh, b'z' * 5, 0, delegstateid)
    check(res)
    res = sess1.compound([op.putfh(fh), op.setattr(delegstateid, {FATTR4_SIZE: 0})])
    check(res)
    env.sleep(.1)
    ts = _server_now(sess1, env, env.testname(t) + b"_clock")

    held = _deleg_times_return(t, sess1, env, fh, stateid, delegstateid, ts)
    after = do_getattrdict(sess1, fh, _STAT_ATTRS)
    res = close_file(sess1, fh, stateid=stateid)
    check(res)

    if held[FATTR4_SIZE] != 0:
        fail(f"Bad size: {held[FATTR4_SIZE]} != 0")
    if not _time_applied(held[FATTR4_TIME_MODIFY], ts):
        fail(f"delegated time_modify not applied: {held[FATTR4_TIME_MODIFY]} != {ts}")
    _check_stat_same(held, after, "after DELEGRETURN")

def _open_claim_fh(sess, fh, owner, access):
    """OPEN by filehandle. No GETFH follows, so OPEN is the last result."""
    open_op = op.open(0, access, OPEN4_SHARE_DENY_NONE, open_owner4(0, owner),
                      openflag4(OPEN4_NOCREATE), open_claim4(CLAIM_FH))
    return sess.compound([op.putfh(fh), open_op])

def _open_claim_fh_retry(sess, fh, owner, access, opens=()):
    """Send OPEN(CLAIM_FH) again if the first reply carries no delegation

    The first OPEN after CREATE_SESSION can race the server's backchannel
    probe. When an OPEN fails, the opens and any open made by the first
    OPEN are closed before the test fails.
    """
    opens = list(opens)
    res = _open_claim_fh(sess, fh, owner, access)
    if res.status != NFS4_OK:
        _close_unchecked(sess, fh, opens)
    check(res)
    if not _got_deleg(res.resarray[-1].delegation):
        opens.append(res.resarray[-1].stateid)
        res = _open_claim_fh(sess, fh, owner, access)
        if res.status != NFS4_OK:
            _close_unchecked(sess, fh, opens)
        check(res)
    return res

def _delegreturn(sess, fh, deleg, opens=()):
    """Return the delegation, if OPEN granted one

    A failed DELEGRETURN closes the opens before it fails the test.
    """
    if _got_deleg(deleg):
        res = sess.compound([op.putfh(fh), op.delegreturn(deleg.stateid)])
        if res.status != NFS4_OK:
            _close_unchecked(sess, fh, opens)
        check(res)

def _delegreturn_unchecked(sess, fh, deleg):
    """Return the delegation on a failure path

    The DELEGRETURN status is ignored, so that it does not replace the
    failure being reported.
    """
    if _got_deleg(deleg):
        sess.compound([op.putfh(fh), op.delegreturn(deleg.stateid)])

def _close_unchecked(sess, fh, opens):
    """Close the opens on a failure path, ignoring the CLOSE status"""
    others = []
    for stateid in opens:
        if stateid.other in others:
            continue
        others.append(stateid.other)
        # A seqid of zero names the current open stateid (RFC 8881
        # Section 8.2.2), so an earlier copy of the stateid works too
        close_file(sess, fh, stateid=stateid4(0, stateid.other))

def _fail_deleg(sess, fh, deleg, msg, opens=()):
    """Return the delegation, close the opens, then fail

    A delegation left behind blocks the removal of the test file. The
    CLOSE status is ignored, like the DELEGRETURN status.
    """
    _delegreturn_unchecked(sess, fh, deleg)
    _close_unchecked(sess, fh, opens)
    fail(msg)

def _check_deleg(sess, fh, deleg, res, opens=()):
    """check() a reply received while the delegation is held"""
    if res.status != NFS4_OK:
        _delegreturn_unchecked(sess, fh, deleg)
        _close_unchecked(sess, fh, opens)
    check(res)

def _want_offered(sess, want):
    """Does the server advertise OPEN_ARGS_SHARE_ACCESS_WANT bit want?"""
    res = sess.compound([op.putrootfh(),
                         op.getattr(nfs4lib.list2bitmap([FATTR4_SUPPORTED_ATTRS,
                                                         FATTR4_OPEN_ARGUMENTS]))])
    check(res)
    return _open_args_want_offered(res.resarray[-1].obj_attributes, want)

def _deleg_kind(delegation_type):
    """Map an attribute delegation type onto the type it extends

    RFC 9754 Section 5 has the server report a read or write
    delegation that also delegates timestamps as
    OPEN_DELEGATE_READ_ATTRS_DELEG or OPEN_DELEGATE_WRITE_ATTRS_DELEG.
    """
    return {OPEN_DELEGATE_READ_ATTRS_DELEG: OPEN_DELEGATE_READ,
            OPEN_DELEGATE_WRITE_ATTRS_DELEG: OPEN_DELEGATE_WRITE,
            }.get(delegation_type, delegation_type)

def _deleg_desc(deleg):
    desc = "%s" % open_delegation_type4.get(deleg.delegation_type,
                                            deleg.delegation_type)
    if deleg.delegation_type == OPEN_DELEGATE_NONE_EXT:
        desc += ", ond_why %s" % why_no_delegation4.get(deleg.ond_why,
                                                        deleg.ond_why)
    return desc

def _recall_event(sess):
    """Return an Event that is set when sess receives CB_RECALL"""
    recall = threading.Event()
    def pre_hook(arg, env):
        env.notify = recall.set
    def post_hook(arg, env, res):
        return res
    sess.client.cb_pre_hook(OP_CB_RECALL, pre_hook)
    sess.client.cb_post_hook(OP_CB_RECALL, post_hook)
    return recall

def testClaimFHReadDeleg(t, env):
    """OPEN(CLAIM_FH) with WANT_READ_DELEG on a file with no open state

    FLAGS: open deleg all
    CODE: DELEG33
    """
    name = env.testname(t)
    sess1 = env.c1.new_client_session(b"%s_1" % name)
    res = create_file(sess1, name, access=OPEN4_SHARE_ACCESS_BOTH |
                      OPEN4_SHARE_ACCESS_WANT_NO_DELEG)
    check(res)
    fh = res.resarray[-1].object
    res = close_file(sess1, fh, stateid=res.resarray[-2].stateid)
    check(res)

    res = _open_claim_fh_retry(sess1, fh, name, OPEN4_SHARE_ACCESS_READ |
                               OPEN4_SHARE_ACCESS_WANT_READ_DELEG)
    stateid = res.resarray[-1].stateid
    deleg = res.resarray[-1].delegation
    if _deleg_kind(deleg.delegation_type) != OPEN_DELEGATE_READ:
        _fail_deleg(sess1, fh, deleg,
                    "Expected a read delegation, got %s" % _deleg_desc(deleg),
                    [stateid])

    _delegreturn(sess1, fh, deleg, [stateid])
    res = close_file(sess1, fh, stateid=stateid)
    check(res)

def testClaimFHUpgradeReadDeleg(t, env):
    """OPEN(CLAIM_FH) with WANT_READ_DELEG from an open-owner that
       already has the file open

    FLAGS: open deleg all
    CODE: DELEG34
    """
    name = env.testname(t)
    sess1 = env.c1.new_client_session(b"%s_1" % name)
    res = create_file(sess1, name, access=OPEN4_SHARE_ACCESS_READ |
                      OPEN4_SHARE_ACCESS_WANT_NO_DELEG)
    check(res)
    fh = res.resarray[-1].object
    stateid = res.resarray[-2].stateid

    # The second pass is the retry that _open_claim_fh_retry() makes.
    # Each OPEN bumps the seqid, so count them here.
    seqid = stateid.seqid
    for attempt in range(2):
        res = _open_claim_fh(sess1, fh, name, OPEN4_SHARE_ACCESS_READ |
                             OPEN4_SHARE_ACCESS_WANT_READ_DELEG)
        if res.status != NFS4_OK:
            _close_unchecked(sess1, fh, [stateid])
        check(res)
        seqid += 1
        upgraded = res.resarray[-1].stateid
        deleg = res.resarray[-1].delegation
        if upgraded.other != stateid.other:
            _fail_deleg(sess1, fh, deleg,
                        "OPEN by the same open-owner returned a different stateid",
                        [stateid, upgraded])
        if upgraded.seqid != seqid:
            _fail_deleg(sess1, fh, deleg,
                        "Expected open stateid seqid %i, got %i" %
                        (seqid, upgraded.seqid), [upgraded])
        if _got_deleg(deleg):
            break
    if _deleg_kind(deleg.delegation_type) != OPEN_DELEGATE_READ:
        _fail_deleg(sess1, fh, deleg,
                    "Expected a read delegation, got %s" % _deleg_desc(deleg),
                    [upgraded])

    _delegreturn(sess1, fh, deleg, [upgraded])
    res = close_file(sess1, fh, stateid=upgraded)
    check(res)

def testClaimFHAfterRecall(t, env):
    """OPEN(CLAIM_FH) with WANT_READ_DELEG after the delegation was
       recalled and the conflicting open has been closed

    The request is made three times, at 0, 65, and 100 seconds after
    the conflicting open is closed. A server can
    refuse a delegation on a recently recalled file for a while, and
    it can age that refusal only when a request arrives. A server is
    never required to grant a delegation. The test passes when each
    reply carries a delegation or WND4_CONTENTION, and warns on any
    other refusal. It prints the three outcomes to show whether the
    refusal ends.

    FLAGS: open deleg
    CODE: DELEG35
    """
    name = env.testname(t)
    sess1 = env.c1.new_client_session(b"%s_1" % name)
    recall = _recall_event(sess1)
    access = OPEN4_SHARE_ACCESS_READ | OPEN4_SHARE_ACCESS_WANT_READ_DELEG
    fh, stateid, deleg = __create_file_with_deleg(sess1, name, access)

    sess2 = env.c1.new_client_session(b"%s_2" % name)
    # sess2 has no CB_RECALL hook, so it asks for no delegation, and
    # returns any delegation it gets anyway before it closes
    open_op = op.open(0, OPEN4_SHARE_ACCESS_BOTH |
                      OPEN4_SHARE_ACCESS_WANT_NO_DELEG, OPEN4_SHARE_DENY_NONE,
                      open_owner4(0, b"My Open Owner 2"),
                      openflag4(OPEN4_NOCREATE), open_claim4(CLAIM_NULL, name))
    slot = sess2.compound_async(env.home + [open_op])
    completed = recall.wait(2)
    env.sleep(.1)
    # Collect sess2's OPEN reply before failing on the DELEGRETURN
    # status, so that sess2's open can be cleaned up too
    dres = None
    if _got_deleg(deleg):
        dres = sess1.compound([op.putfh(fh), op.delegreturn(deleg.stateid)])
    res = sess2.listen(slot)
    returned = dres is None or dres.status == NFS4_OK
    if not completed or not returned:
        if res.status == NFS4_OK:
            _delegreturn_unchecked(sess2, fh, res.resarray[-1].delegation)
            _close_unchecked(sess2, fh, [res.resarray[-1].stateid])
        _close_unchecked(sess1, fh, [stateid])
        if not completed:
            fail("delegation break not received")
        check(dres, msg="DELEGRETURN after the recall")
    for i in range(5):
        if res.status != NFS4ERR_DELAY:
            break
        env.sleep(1)
        res = sess2.compound(env.home + [open_op])
    if res.status != NFS4_OK:
        _close_unchecked(sess1, fh, [stateid])
    check(res)
    open2 = res.resarray[-1].stateid
    deleg2 = res.resarray[-1].delegation
    if _got_deleg(deleg2):
        res = sess2.compound([op.putfh(fh), op.delegreturn(deleg2.stateid)])
        if res.status != NFS4_OK:
            _close_unchecked(sess2, fh, [open2])
            _close_unchecked(sess1, fh, [stateid])
        check(res)
    res = close_file(sess2, fh, stateid=open2)
    if res.status != NFS4_OK:
        _close_unchecked(sess1, fh, [stateid])
    check(res)

    passed = True
    results = []
    elapsed = 0
    for delay in (0, 65, 100):
        # Sleep in short steps so that the lease does not expire
        while elapsed < delay:
            env.sleep(5)
            elapsed += 5
            res = sess1.compound([])
            if res.status != NFS4_OK:
                _close_unchecked(sess1, fh, [stateid])
            check(res)
        res = _open_claim_fh(sess1, fh, name, access)
        if res.status != NFS4_OK:
            _close_unchecked(sess1, fh, [stateid])
        check(res)
        stateid = res.resarray[-1].stateid
        deleg = res.resarray[-1].delegation
        _delegreturn(sess1, fh, deleg, [stateid])
        if (not _got_deleg(deleg) and
            (deleg.delegation_type != OPEN_DELEGATE_NONE_EXT or
             deleg.ond_why != WND4_CONTENTION)):
            passed = False
        results.append("after %i seconds: %s" % (delay, _deleg_desc(deleg)))
    results = "; ".join(results)
    res = close_file(sess1, fh, stateid=stateid)
    check(res)
    print(results)
    if not passed:
        t.pass_warn(results)

def _check_deleg_stateid(sess, fh, deleg, opens=()):
    res = sess.compound([op.test_stateid([deleg.stateid])])
    _check_deleg(sess, fh, deleg, res, opens)
    status = res.resarray[0].tsr_status_codes[0]
    if status != NFS4_OK:
        _fail_deleg(sess, fh, deleg,
                    "TEST_STATEID on the delegation stateid returned %s" %
                    nfsstat4[status], opens)

def _delegreturn_recalled(env, sess, fh, deleg, opens):
    """Return a recalled delegation, closing the opens if that fails

    The recall Event is set when the CB_RECALL reply is queued, so the
    DELEGRETURN can reach the server before that reply does. Wait
    briefly first, as _testDeleg does.
    """
    env.sleep(.1)
    res = sess.compound([op.putfh(fh), op.delegreturn(deleg.stateid)])
    if res.status != NFS4_OK:
        _close_unchecked(sess, fh, opens)
    check(res, msg="DELEGRETURN after the recall")

def _testHolderSetattr(t, env, access, deleg_type):
    name = env.testname(t)
    sess1 = env.c1.new_client_session(b"%s_1" % name)
    recall = _recall_event(sess1)

    fh, stateid, deleg = __create_file_with_deleg(sess1, name, access)
    if _deleg_kind(deleg.delegation_type) != deleg_type:
        _delegreturn_unchecked(sess1, fh, deleg)
        _close_unchecked(sess1, fh, [stateid])
        t.fail_support("Wanted %s, got %s" %
                       (open_delegation_type4[deleg_type], _deleg_desc(deleg)))

    # The server MUST accept the delegation stateid, but only SHOULD
    # notice the delegation behind a special stateid (RFC 8881 Section
    # 8.2.6), so send the delegation stateid.
    #
    # A server that recalls the delegation can hold the SETATTR reply
    # until the delegation is returned. Send SETATTR without waiting
    # for its reply, so that the delegation goes back when the recall
    # arrives.
    setattr_ops = [op.putfh(fh),
                   op.setattr(deleg.stateid, {FATTR4_MODE: 0o600})]
    slot = sess1.compound_async(setattr_ops)
    returned = recall.wait(2)
    if returned:
        try:
            _delegreturn_recalled(env, sess1, fh, deleg, [stateid])
        except Exception:
            # Collect the SETATTR reply, so that its slot is not left
            # busy with the request outstanding
            sess1.listen(slot)
            raise
    res = sess1.listen(slot)
    if res.status == NFS4ERR_DELAY and not recall.is_set():
        # The CB_RECALL can arrive after the NFS4ERR_DELAY reply
        recall.wait(2)
    if recall.is_set():
        # RFC 8881 Section 10.4.4 does not list a SETATTR by the holder
        # among the events that require a recall, but does not forbid
        # one either
        if not returned:
            _delegreturn_recalled(env, sess1, fh, deleg, [stateid])
        # The delegation stateid went back with the delegation. A server
        # that held the SETATTR until the DELEGRETURN can then reject
        # that stateid instead of replying NFS4ERR_DELAY.
        if res.status in (NFS4ERR_DELAY, NFS4ERR_BAD_STATEID,
                          NFS4ERR_OLD_STATEID, NFS4ERR_DELEG_REVOKED):
            res = sess1.compound([op.putfh(fh),
                                  op.setattr(stateid, {FATTR4_MODE: 0o600})])
        res2 = close_file(sess1, fh, stateid=stateid)
        check(res, msg="SETATTR after the recall")
        check(res2)
        t.pass_warn("SETATTR by the delegation holder recalled its delegation")
    # compound_async() does not retry NFS4ERR_DELAY as compound() does
    if res.status == NFS4ERR_DELAY:
        res = sess1.compound(setattr_ops)
    _check_deleg(sess1, fh, deleg, res, [stateid])
    _check_deleg_stateid(sess1, fh, deleg, [stateid])

    _delegreturn(sess1, fh, deleg, [stateid])
    res = close_file(sess1, fh, stateid=stateid)
    check(res)

def testWriteDelegHolderSetattr(t, env):
    """SETATTR by the holder of a write delegation should not recall it

    FLAGS: writedelegations deleg all
    CODE: DELEG36
    """
    _testHolderSetattr(t, env, OPEN4_SHARE_ACCESS_BOTH |
                       OPEN4_SHARE_ACCESS_WANT_WRITE_DELEG,
                       OPEN_DELEGATE_WRITE)

def testReadDelegHolderSetattr(t, env):
    """SETATTR by the holder of a read delegation should not recall it

    FLAGS: deleg all
    CODE: DELEG37
    """
    _testHolderSetattr(t, env, OPEN4_SHARE_ACCESS_READ |
                       OPEN4_SHARE_ACCESS_WANT_READ_DELEG,
                       OPEN_DELEGATE_READ)

def testClaimFHXorDeleg(t, env):
    """OPEN(CLAIM_FH) with WANT_OPEN_XOR_DELEGATION from a second
       open-owner returns a delegation

    RFC 9754 Section 4 makes WANT_OPEN_XOR_DELEGATION a hint, so the
    server may return an open stateid along with the delegation. The
    test warns in that case. When OPEN4_RESULT_NO_OPEN_STATEID is set,
    the open stateid has to be the all-zero stateid.

    FLAGS: open deleg all
    CODE: DELEG38
    """
    name = env.testname(t)
    sess1 = env.c1.new_client_session(b"%s_1" % name)
    if not _want_offered(sess1, OPEN_ARGS_SHARE_ACCESS_WANT_OPEN_XOR_DELEGATION):
        t.fail_support("Server does not advertise WANT_OPEN_XOR_DELEGATION")

    res = create_file(sess1, name, access=OPEN4_SHARE_ACCESS_READ |
                      OPEN4_SHARE_ACCESS_WANT_NO_DELEG)
    check(res)
    fh = res.resarray[-1].object
    stateid = res.resarray[-2].stateid

    owner2 = b"%s_2" % name
    access = (OPEN4_SHARE_ACCESS_READ | OPEN4_SHARE_ACCESS_WANT_READ_DELEG |
              OPEN4_SHARE_ACCESS_WANT_OPEN_XOR_DELEGATION)
    res = _open_claim_fh(sess1, fh, owner2, access)
    if res.status != NFS4_OK:
        _close_unchecked(sess1, fh, [stateid])
    check(res)
    if not _got_deleg(res.resarray[-1].delegation):
        # Close first, so that the retry is not an upgrade of this open.
        # OPEN4_RESULT_NO_OPEN_STATEID means there is no open to close.
        if not res.resarray[-1].rflags & OPEN4_RESULT_NO_OPEN_STATEID:
            res = close_file(sess1, fh, stateid=res.resarray[-1].stateid)
            if res.status != NFS4_OK:
                _close_unchecked(sess1, fh, [stateid])
            check(res)
        res = _open_claim_fh(sess1, fh, owner2, access)
        if res.status != NFS4_OK:
            _close_unchecked(sess1, fh, [stateid])
        check(res)
    deleg = res.resarray[-1].delegation
    open2 = res.resarray[-1].stateid
    both = not res.resarray[-1].rflags & OPEN4_RESULT_NO_OPEN_STATEID
    if _deleg_kind(deleg.delegation_type) != OPEN_DELEGATE_READ:
        _fail_deleg(sess1, fh, deleg,
                    "Expected a read delegation, got %s" % _deleg_desc(deleg),
                    [stateid, open2] if both else [stateid])
    if both:
        res = close_file(sess1, fh, stateid=open2)
        _check_deleg(sess1, fh, deleg, res, [stateid])
    elif open2.seqid != 0 or open2.other != nfs4lib.state00.other:
        _fail_deleg(sess1, fh, deleg,
                    "OPEN4_RESULT_NO_OPEN_STATEID is set, but the open "
                    "stateid is not the all-zero stateid", [stateid])

    # An OPEN by the first open-owner bumps its seqid once. Any other
    # seqid means the second open-owner's OPEN changed that stateid.
    res = _open_claim_fh(sess1, fh, name, OPEN4_SHARE_ACCESS_READ |
                         OPEN4_SHARE_ACCESS_WANT_NO_DELEG)
    _check_deleg(sess1, fh, deleg, res, [stateid])
    upgraded = res.resarray[-1].stateid
    if upgraded.other != stateid.other:
        _fail_deleg(sess1, fh, deleg,
                    "OPEN by the same open-owner returned a different stateid",
                    [stateid, upgraded])
    if upgraded.seqid != stateid.seqid + 1:
        _fail_deleg(sess1, fh, deleg,
                    "Expected open stateid seqid %i, got %i" %
                    (stateid.seqid + 1, upgraded.seqid), [upgraded])

    _delegreturn(sess1, fh, deleg, [upgraded])
    res = close_file(sess1, fh, stateid=upgraded)
    check(res)
    if both:
        t.pass_warn("Got both an open and a delegation stateid")

def testClaimFHDelegAfterClose(t, env):
    """A delegation from OPEN(CLAIM_FH) by a second open-owner outlives
       the CLOSE of that owner's open

    FLAGS: open deleg all
    CODE: DELEG39
    """
    name = env.testname(t)
    sess1 = env.c1.new_client_session(b"%s_1" % name)
    res = create_file(sess1, name, access=OPEN4_SHARE_ACCESS_READ |
                      OPEN4_SHARE_ACCESS_WANT_NO_DELEG)
    check(res)
    fh = res.resarray[-1].object
    stateid = res.resarray[-2].stateid

    res = _open_claim_fh_retry(sess1, fh, b"%s_2" % name,
                               OPEN4_SHARE_ACCESS_READ |
                               OPEN4_SHARE_ACCESS_WANT_READ_DELEG, [stateid])
    deleg = res.resarray[-1].delegation
    open2 = res.resarray[-1].stateid
    if _deleg_kind(deleg.delegation_type) != OPEN_DELEGATE_READ:
        _fail_deleg(sess1, fh, deleg,
                    "Expected a read delegation, got %s" % _deleg_desc(deleg),
                    [stateid, open2])
    res = close_file(sess1, fh, stateid=open2)
    _check_deleg(sess1, fh, deleg, res, [stateid])
    _check_deleg_stateid(sess1, fh, deleg, [stateid])

    _delegreturn(sess1, fh, deleg, [stateid])
    res = close_file(sess1, fh, stateid=stateid)
    check(res)

def _testDelegXgrade(t, env, access, held_type, want_access, want_type, why):
    name = env.testname(t)
    sess1 = env.c1.new_client_session(b"%s_1" % name)
    fh, stateid, deleg = __create_file_with_deleg(sess1, name, access)
    if _deleg_kind(deleg.delegation_type) != held_type:
        _delegreturn_unchecked(sess1, fh, deleg)
        _close_unchecked(sess1, fh, [stateid])
        t.fail_support("Wanted %s, got %s" %
                       (open_delegation_type4[held_type], _deleg_desc(deleg)))

    res = _open_claim_fh(sess1, fh, b"%s_2" % name, want_access)
    _check_deleg(sess1, fh, deleg, res, [stateid])
    stateid2 = res.resarray[-1].stateid
    xgrade = res.resarray[-1].delegation
    if _got_deleg(xgrade):
        # A new delegation stateid can replace the held delegation or
        # sit beside it, so the held one may already be gone
        if xgrade.stateid.other != deleg.stateid.other:
            res = sess1.compound([op.putfh(fh),
                                  op.delegreturn(deleg.stateid)])
            # NFS4ERR_BAD_STATEID means the new delegation replaced it
            if res.status not in (NFS4_OK, NFS4ERR_BAD_STATEID):
                _fail_deleg(sess1, fh, xgrade,
                            "DELEGRETURN of the held delegation returned %s" %
                            nfsstat4[res.status], [stateid, stateid2])
        deleg = xgrade

    # Return the delegation first, so that a failure does not leave it
    # behind to block the removal of the test file
    _delegreturn(sess1, fh, deleg, [stateid, stateid2])
    res = close_file(sess1, fh, stateid=stateid2)
    if res.status != NFS4_OK:
        _close_unchecked(sess1, fh, [stateid])
    check(res)
    res = close_file(sess1, fh, stateid=stateid)
    check(res)

    if _deleg_kind(xgrade.delegation_type) == want_type:
        return
    if _deleg_kind(xgrade.delegation_type) == held_type:
        # RFC 8881 Section 18.16.3 treats a delegation type different
        # from the one held as an upgrade or downgrade, but does not
        # forbid a reply that carries the type already held
        t.pass_warn("Expected %s, got %s, which the client already holds" %
                    (open_delegation_type4[want_type], _deleg_desc(xgrade)))
    if xgrade.delegation_type == OPEN_DELEGATE_NONE:
        # RFC 8881 Section 18.16.3 requires OPEN_DELEGATE_NONE_EXT only
        # from a server that supports the WANT flags. RFC 9754 has no
        # bit for WANT_READ_DELEG or WANT_WRITE_DELEG, so WANT_ANY_DELEG
        # stands in for them.
        if _want_offered(sess1, OPEN_ARGS_SHARE_ACCESS_WANT_ANY_DELEG):
            fail("Got OPEN_DELEGATE_NONE, expected OPEN_DELEGATE_NONE_EXT")
        t.pass_warn("Got OPEN_DELEGATE_NONE; the server does not "
                    "advertise WANT_ANY_DELEG")
    if xgrade.delegation_type != OPEN_DELEGATE_NONE_EXT:
        fail("Expected %s or OPEN_DELEGATE_NONE_EXT, got %s" %
             (open_delegation_type4[want_type], _deleg_desc(xgrade)))
    # RFC 8881 Section 18.16.3 names the reason a server without atomic
    # upgrade or downgrade gives, but does not require it
    if xgrade.ond_why != why:
        t.pass_warn("Expected %s, got %s" %
                    (why_no_delegation4[why], _deleg_desc(xgrade)))

def testReadDelegUpgrade(t, env):
    """WANT_WRITE_DELEG from the holder of a read delegation gets a
       write delegation or OPEN_DELEGATE_NONE_EXT

    A read delegation in the reply, or a refusal reason other than
    WND4_NOT_SUPP_UPGRADE, draws a warning.

    FLAGS: open deleg all
    CODE: DELEG40
    """
    _testDelegXgrade(t, env, OPEN4_SHARE_ACCESS_READ |
                     OPEN4_SHARE_ACCESS_WANT_READ_DELEG, OPEN_DELEGATE_READ,
                     OPEN4_SHARE_ACCESS_BOTH |
                     OPEN4_SHARE_ACCESS_WANT_WRITE_DELEG, OPEN_DELEGATE_WRITE,
                     WND4_NOT_SUPP_UPGRADE)

def testWriteDelegDowngrade(t, env):
    """WANT_READ_DELEG from the holder of a write delegation gets a
       read delegation or OPEN_DELEGATE_NONE_EXT

    A write delegation in the reply, or a refusal reason other than
    WND4_NOT_SUPP_DOWNGRADE, draws a warning.

    FLAGS: writedelegations deleg all
    CODE: DELEG41
    """
    _testDelegXgrade(t, env, OPEN4_SHARE_ACCESS_BOTH |
                     OPEN4_SHARE_ACCESS_WANT_WRITE_DELEG, OPEN_DELEGATE_WRITE,
                     OPEN4_SHARE_ACCESS_READ |
                     OPEN4_SHARE_ACCESS_WANT_READ_DELEG, OPEN_DELEGATE_READ,
                     WND4_NOT_SUPP_DOWNGRADE)

def testWantCancel(t, env):
    """OPEN with WANT_CANCEL gets OPEN_DELEGATE_NONE_EXT

    RFC 8881 Section 18.16.3 requires OPEN_DELEGATE_NONE_EXT when the
    server returns no delegation, and names WND4_CANCELLED as the reason
    without requiring it. Another reason draws a warning. WANT_CANCEL
    states what the client wants, and no text forbids a grant, so a
    delegation draws a warning too.

    FLAGS: open deleg all
    CODE: DELEG42
    """
    sess1 = env.c1.new_client_session(b"%s_1" % env.testname(t))
    if not _want_offered(sess1, OPEN_ARGS_SHARE_ACCESS_WANT_CANCEL):
        t.fail_support("Server does not advertise WANT_CANCEL")
    res = create_file(sess1, env.testname(t),
                      access=OPEN4_SHARE_ACCESS_READ |
                      OPEN4_SHARE_ACCESS_WANT_CANCEL)
    check(res)
    fh = res.resarray[-1].object
    deleg = res.resarray[-2].delegation
    stateid = res.resarray[-2].stateid
    _delegreturn(sess1, fh, deleg, [stateid])
    res = close_file(sess1, fh, stateid=stateid)
    check(res)
    if deleg.delegation_type == OPEN_DELEGATE_NONE:
        fail("Got OPEN_DELEGATE_NONE, expected OPEN_DELEGATE_NONE_EXT")
    if deleg.delegation_type != OPEN_DELEGATE_NONE_EXT:
        t.pass_warn("Got %s despite WANT_CANCEL" % _deleg_desc(deleg))
    if deleg.ond_why != WND4_CANCELLED:
        t.pass_warn("Got ond_why %s, expected WND4_CANCELLED" %
                    why_no_delegation4.get(deleg.ond_why, deleg.ond_why))

def _testDelegRecallRejected(t, env, reject_status):
    """Reject a CB_RECALL with reject_status and wait for the server to
    reap the delegation.  The recall should not leave the delegation
    behind as revoked state that the client is expected to free.
    """
    recalls = 0
    def pre_hook(arg, env):
        # Runs before the CB_RECALL reply is built, so the count is
        # current by the time the server can act on the rejection.
        nonlocal recalls
        recalls += 1
    def post_hook(arg, env, res):
        return reject_status

    sess1 = env.c1.new_client_session(b"%s_1" % env.testname(t))
    res = sess1.compound([op.putrootfh(), op.getattr(1 << FATTR4_LEASE_TIME)])
    check(res)
    lease_time = res.resarray[-1].obj_attributes[FATTR4_LEASE_TIME]

    sess1.client.cb_pre_hook(OP_CB_RECALL, pre_hook)
    sess1.client.cb_post_hook(OP_CB_RECALL, post_hook)
    fh, stateid, deleg = __create_file_with_deleg(sess1, env.testname(t),
            OPEN4_SHARE_ACCESS_READ | OPEN4_SHARE_ACCESS_WANT_READ_DELEG)
    delegstateid = deleg.read.stateid

    # A CB_RECALL can outrun the OPEN reply that granted the delegation,
    # so a rejection is meaningful only once the client has seen the
    # grant. Reusing the slot that carried the OPEN reply shows that it
    # has (RFC 8881 Section 2.10.6.3).
    res = sess1.compound([])
    check(res)

    sess2 = env.c1.new_client_session(b"%s_2" % env.testname(t))
    claim = open_claim4(CLAIM_NULL, env.testname(t))
    owner = open_owner4(0, b"My Open Owner 2")
    how = openflag4(OPEN4_NOCREATE)
    open_op = op.open(0, OPEN4_SHARE_ACCESS_WRITE, OPEN4_SHARE_DENY_NONE,
                      owner, how, claim)
    deadline = time.monotonic() + 3 * lease_time
    while 1:
        # handle_state_errors=False: retry NFS4ERR_DELAY here, not inside
        # compound(), so sess1 is renewed every pass even with a short
        # lease.
        res = sess2.compound(env.home + [open_op, op.getfh()],
                             handle_state_errors=False)
        if res.status == NFS4_OK:
            break
        check(res, [NFS4_OK, NFS4ERR_DELAY])
        if time.monotonic() > deadline:
            # Best effort: release what sess1 still holds.
            sess1.compound([op.putfh(fh), op.delegreturn(delegstateid)])
            close_file(sess1, fh, stateid=stateid)
            if recalls == 0:
                # RFC 8881 Section 10.4.4: a conflicting OPEN
                # necessitates a recall.
                fail("Conflicting OPEN still delayed %d seconds and no"
                     " CB_RECALL arrived" % (3 * lease_time))
            # RFC 8881 Section 10.4.5 only says the server SHOULD resolve
            # an unreturned delegation within a lease period.
            t.pass_warn("Conflicting OPEN still delayed %d seconds after"
                        " the recall was rejected" % (3 * lease_time))
        # keep sess1's lease alive while the server reaps the delegation
        res = sess1.compound([])
        check(res)
        env.sleep(1)
    fh2 = res.resarray[-1].object
    stateid2 = res.resarray[-2].stateid

    # RFC 8881 Section 20.2.4: a CB_RECALL reply that is neither NFS4_OK
    # nor NFS4ERR_DELAY completes the recall. The client has told the
    # server it holds no such delegation, so it will never send the
    # FREE_STATEID that clears revoked state. Leaving the delegation
    # revoked keeps SEQ4_STATUS_RECALLABLE_STATE_REVOKED set, and a
    # client chasing that flag with TEST_STATEID loops forever.
    #
    # The RFC does not say what becomes of the delegation once the
    # recall completes, so revoking it is permitted (Section 10.4.5
    # then requires the status bit). That outcome is a warning, not a
    # failure.
    slot, seq_op = sess1._prepare_compound({})
    res = sess1.c.compound([seq_op])
    sess1.update_seq_state(res, slot)
    slot.inuse = False
    check(res)
    flags = res.resarray[0].sr_status_flags
    res = sess1.compound([op.test_stateid([delegstateid])])
    check(res)
    stateid_stat = res.resarray[0].tsr_status_codes[0]
    revoked = bool(flags & SEQ4_STATUS_RECALLABLE_STATE_REVOKED)

    # Clean up before judging, without asserting, so that later tests
    # don't inherit revoked state and a cleanup error cannot hide the
    # verdict below.
    if stateid_stat == NFS4_OK:
        sess1.compound([op.putfh(fh), op.delegreturn(delegstateid)])
    elif stateid_stat != NFS4ERR_BAD_STATEID:
        sess1.compound([op.free_stateid(delegstateid)])
    close1 = close_file(sess1, fh, stateid=stateid)
    if close1.status != NFS4_OK:
        # Section 10.4.6: the open "may remain valid" when the
        # delegation is revoked, and names no error for when it does
        # not. Free it in case it was revoked.
        sess1.compound([op.free_stateid(stateid)])
    close2 = close_file(sess2, fh2, stateid=stateid2)

    if recalls == 0:
        fail("Conflicting OPEN succeeded without a CB_RECALL")
    if revoked and stateid_stat == NFS4ERR_DELEG_REVOKED:
        t.pass_warn("Server revoked the delegation after the client"
                    " rejected CB_RECALL with %s; a client that holds no"
                    " such delegation never frees it, so"
                    " SEQ4_STATUS_RECALLABLE_STATE_REVOKED stays set" %
                    nfsstat4[reject_status])
    if revoked or stateid_stat != NFS4ERR_BAD_STATEID:
        fail("After the client rejected CB_RECALL with %s (%d CB_RECALL(s)"
             " seen), SEQ4_STATUS_RECALLABLE_STATE_REVOKED is %s but"
             " TEST_STATEID on the delegation reports %s" %
             (nfsstat4[reject_status], recalls,
              "set" if revoked else "clear", nfsstat4[stateid_stat]))
    check(close1, msg="CLOSE of the holder's open")
    check(close2, msg="CLOSE of the conflicting open")

def testDelegRecallBadHandle(t, env):
    """A delegation whose CB_RECALL the client rejects with
       NFS4ERR_BADHANDLE should be destroyed, not revoked

    FLAGS: deleg all
    CODE: DELEG43
    """
    _testDelegRecallRejected(t, env, NFS4ERR_BADHANDLE)

def testDelegRecallBadStateid(t, env):
    """A delegation whose CB_RECALL the client rejects with
       NFS4ERR_BAD_STATEID should be destroyed, not revoked

    FLAGS: deleg all
    CODE: DELEG44
    """
    _testDelegRecallRejected(t, env, NFS4ERR_BAD_STATEID)
