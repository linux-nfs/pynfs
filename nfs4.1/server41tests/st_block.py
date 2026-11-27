from xdrdef.nfs4_const import *
from xdrdef.nfs4_type import *
import nfs_ops
op = nfs_ops.NFS4ops()
from .environment import check, fail, create_file, use_obj, \
    get_blocksize
from block import Packer as BlockPacker, Unpacker as BlockUnpacker, \
    PNFS_BLOCK_READWRITE_DATA, PNFS_BLOCK_READ_DATA, \
    PNFS_BLOCK_NONE_DATA, PNFS_BLOCK_INVALID_DATA, \
    pnfs_block_layoutupdate4, pnfs_block_extent4
from nfs4lib import FancyNFS4Packer, get_nfstime


def testStateid1(t, env):
    """Check for proper sequence handling in layout stateids.

    FLAGS: block
    CODE: BLOCK1
    """
    sess = env.c1.new_pnfs_client_session(env.testname(t))
    # Create the file
    res = create_file(sess, env.testname(t))
    check(res)
    # Get layout 1
    fh = res.resarray[-1].object
    open_stateid = res.resarray[-2].stateid
    print(open_stateid)
    ops = [op.putfh(fh),
           op.layoutget(False, LAYOUT4_BLOCK_VOLUME, LAYOUTIOMODE4_RW,
                        0, 8192, 8192, open_stateid, 0xffff)]
    res = sess.compound(ops)
    check(res)
    lo_stateid = res.resarray[-1].logr_stateid
    print(lo_stateid)
    if lo_stateid.seqid != 1:
        # From draft23 12.5.2 "The first successful LAYOUTGET processed by
        # the server using a non-layout stateid as an argument MUST have the
        # "seqid" field of the layout stateid in the response set to one."
        fail("Expected stateid.seqid==1, got %i" % lo_stateid.seqid)
    for i in range(6):
        # Get subsequent layouts
        ops = [op.putfh(fh),
               op.layoutget(False, LAYOUT4_BLOCK_VOLUME, LAYOUTIOMODE4_RW,
                            (i+1)*8192, 8192, 8192, lo_stateid, 0xffff)]
        res = sess.compound(ops)
        check(res)
        lo_stateid = res.resarray[-1].logr_stateid
        print(lo_stateid)
        if lo_stateid.seqid != i + 2:
            # From draft23 12.5.3 "After the layout stateid is established,
            # the server increments by one the value of the "seqid" in each
            # subsequent LAYOUTGET and LAYOUTRETURN response,
            fail("Expected stateid.seqid==%i, got %i" % (i+2, lo_stateid.seqid))

def testStateid2(t, env):
    """Check for proper sequence handling in layout stateids.

    FLAGS: block
    CODE: BLOCK2
    """
    sess = env.c1.new_pnfs_client_session(env.testname(t))
    # Create the file
    res = create_file(sess, env.testname(t))
    check(res)
    # Get layout 1
    fh = res.resarray[-1].object
    open_stateid = res.resarray[-2].stateid
    print(open_stateid)
    ops = [op.putfh(fh),
           op.layoutget(False, LAYOUT4_BLOCK_VOLUME, LAYOUTIOMODE4_RW,
                        0, 8192, 8192, open_stateid, 0xffff)]
    res = sess.compound(ops)
    check(res)
    # Get layout 2
    lo_stateid1 = res.resarray[-1].logr_stateid
    print(lo_stateid1)
    ops = [op.putfh(fh),
           op.layoutget(False, LAYOUT4_BLOCK_VOLUME, LAYOUTIOMODE4_RW,
                        8192, 8192, 8192, lo_stateid1, 0xffff)]
    res = sess.compound(ops)
    check(res)
    # Get layout 3 (merge of prior two)
    lo_stateid2 = res.resarray[-1].logr_stateid
    print(lo_stateid2)
    ops = [op.putfh(fh),
           op.layoutget(False, LAYOUT4_BLOCK_VOLUME, LAYOUTIOMODE4_RW,
                        0, 2*8192, 2*8192, lo_stateid2, 0xffff)]
    res = sess.compound(ops)
    check(res)
    lo_stateid3 = res.resarray[-1].logr_stateid
    print(lo_stateid3)
    # lo_stateid3.seqid = 3 # BUG - work around emc problem
    # Parse opaque to get info for commit
    # STUB not very general
    layout = res.resarray[-1].logr_layout[-1]
    p = BlockUnpacker(layout.loc_body)
    opaque = p.unpack_pnfs_block_layout4()
    p.done()
    extent = opaque.blo_extents[-1]
    extent.bex_state = PNFS_BLOCK_READWRITE_DATA
    p = BlockPacker()
    p.pack_pnfs_block_layoutupdate4(pnfs_block_layoutupdate4([extent]))
    time = newtime4(True, get_nfstime())
    ops = [op.putfh(fh),
           op.layoutcommit(extent.bex_file_offset,
                           extent.bex_length,
                           False, lo_stateid3,
                           newoffset4(True, 2 * 8192 - 1),
                           time,
                           layoutupdate4(LAYOUT4_BLOCK_VOLUME, p.get_buffer()))]
    res = sess.compound(ops)
    check(res)

def testEmptyCommit(t, env):
    """Check for proper handling of empty LAYOUTCOMMIT.

    FLAGS: block
    CODE: BLOCK3
    """
    sess = env.c1.new_pnfs_client_session(env.testname(t))
    # Create the file
    res = create_file(sess, env.testname(t))
    check(res)
    # Get layout 1
    fh = res.resarray[-1].object
    open_stateid = res.resarray[-2].stateid
    print(open_stateid)
    ops = [op.putfh(fh),
           op.layoutget(False, LAYOUT4_BLOCK_VOLUME, LAYOUTIOMODE4_RW,
                        0, 8192, 8192, open_stateid, 0xffff)]
    res = sess.compound(ops)
    check(res)
    # Get layout 2
    lo_stateid1 = res.resarray[-1].logr_stateid
    print(lo_stateid1)
    ops = [op.putfh(fh),
           op.layoutget(False, LAYOUT4_BLOCK_VOLUME, LAYOUTIOMODE4_RW,
                        8192, 8192, 8192, lo_stateid1, 0xffff)]
    res = sess.compound(ops)
    check(res)
    lo_stateid2 = res.resarray[-1].logr_stateid
    print(lo_stateid2)
    # Parse opaque to get info for commit
    # STUB not very general
    layout = res.resarray[-1].logr_layout[-1]
    p = BlockUnpacker(layout.loc_body)
    opaque = p.unpack_pnfs_block_layout4()
    p.done()
    extent = opaque.blo_extents[-1]
    extent.bex_state = PNFS_BLOCK_READWRITE_DATA
    p = BlockPacker()
    p.pack_pnfs_block_layoutupdate4(pnfs_block_layoutupdate4([extent]))
    time = newtime4(True, get_nfstime())
    ops = [op.putfh(fh),
           op.layoutcommit(extent.bex_file_offset,
                           extent.bex_length,
                           False, lo_stateid2,
                           newoffset4(True, 2 * 8192 - 1),
                           time,
                           layoutupdate4(LAYOUT4_BLOCK_VOLUME, p.get_buffer()))]
    res = sess.compound(ops)
    check(res)
    # Send another LAYOUTCOMMIT, with an empty extent list
    p = BlockPacker()
    p.pack_pnfs_block_layoutupdate4(pnfs_block_layoutupdate4([]))
    time = newtime4(True, get_nfstime())
    ops = [op.putfh(fh),
           op.layoutcommit(extent.bex_file_offset,
                           extent.bex_length,
                           False, lo_stateid2,
                           newoffset4(True, 2 * 8192 - 1),
                           time,
                           layoutupdate4(LAYOUT4_BLOCK_VOLUME, p.get_buffer()))]
    res = sess.compound(ops)
    check(res)

def testSplitCommit(t, env):
    """Check for proper handling of disjoint LAYOUTCOMMIT.opaque

    FLAGS: block
    CODE: BLOCK4
    """
    sess = env.c1.new_pnfs_client_session(env.testname(t))
    # Create the file
    res = create_file(sess, env.testname(t))
    check(res)
    # Get layout 1
    fh = res.resarray[-1].object
    open_stateid = res.resarray[-2].stateid
    print(open_stateid)
    ops = [op.putfh(fh),
           op.layoutget(False, LAYOUT4_BLOCK_VOLUME, LAYOUTIOMODE4_RW,
                        0, 2*8192, 2*8192, open_stateid, 0xffff)]
    res = sess.compound(ops)
    check(res)

    lo_stateid1 = res.resarray[-1].logr_stateid
    print(lo_stateid1)
    # Parse opaque to get info for commit
    # STUB not very general
    layout = res.resarray[-1].logr_layout[-1]
    p = BlockUnpacker(layout.loc_body)
    opaque = p.unpack_pnfs_block_layout4()
    p.done()
    dev = opaque.blo_extents[-1].bex_vol_id
    extent1 = pnfs_block_extent4(dev, 0, 8192, 0, PNFS_BLOCK_READWRITE_DATA)
    extent2 = pnfs_block_extent4(dev, 8192, 8192, 0, PNFS_BLOCK_READWRITE_DATA)

    p = BlockPacker()
    p.pack_pnfs_block_layoutupdate4(pnfs_block_layoutupdate4([extent1,
                                                              extent2]))
    time = newtime4(True, get_nfstime())
    ops = [op.putfh(fh),
           op.layoutcommit(0,
                           2*8192,
                           False, lo_stateid1,
                           newoffset4(True, 2 * 8192 - 1),
                           time,
                           layoutupdate4(LAYOUT4_BLOCK_VOLUME, p.get_buffer()))]
    res = sess.compound(ops)
    check(res)

def testRWExtentsContiguous(t, env):
    """RW layout over a hole between allocated blocks has contiguous extents

    The server allocates the hole for the layout.  Check four of the
    rules in RFC 5663 section 2.3.1: no extent is PNFS_BLOCK_NONE_DATA,
    the extents are ordered by offset, the writable extents (all but
    PNFS_BLOCK_READ_DATA) are logically contiguous, and the first extent
    contains the requested offset.  These rules are checked per layout,
    so check also that successive layouts in logr_layout leave no gap
    or overlap (RFC 8881 section 18.43.3).  A server that maps each
    extent in full can return the extent that the allocation merges
    with the ones before it, overlapping them.  The minimum length is
    one block, so that a server that returns one extent per LAYOUTGET
    does not have to refuse the request.  Warn if DEALLOCATE reduces
    space_used by less than a block, if the layout does not cover the
    three blocks, or if they are not contiguous on the volume, as then
    no merge could be seen.

    FLAGS: block
    CODE: BLOCK5
    VERS: 2-
    """
    sess = env.c1.new_pnfs_client_session(env.testname(t))
    bs = get_blocksize(sess, use_obj(env.opts.path))
    if bs <= 0:
        fail("layout_blksize is %d" % bs)
    res = create_file(sess, env.testname(t))
    check(res)
    fh = res.resarray[-1].object
    open_stateid = res.resarray[-2].stateid
    # Allocate three blocks, then deallocate the middle one: the block
    # the server allocates for the hole is likely to be that one, and to
    # merge with both neighbours.  (On Linux nfsd over XFS the freed block
    # can be reused at once on a sync export, where DEALLOCATE commits.)
    res = sess.compound([op.putfh(fh), op.allocate(open_stateid, 0, 3*bs),
                         op.getattr(1 << FATTR4_SPACE_USED)])
    if res.status == NFS4ERR_NOTSUPP:
        t.fail_support("ALLOCATE is not supported")
    check(res)
    used = res.resarray[-1].obj_attributes.get(FATTR4_SPACE_USED)
    res = sess.compound([op.putfh(fh), op.deallocate(open_stateid, bs, bs),
                         op.getattr(1 << FATTR4_SPACE_USED)])
    if res.status == NFS4ERR_NOTSUPP:
        t.fail_support("DEALLOCATE is not supported")
    check(res)
    # A server that cannot deallocate the block zeroes it instead
    # (RFC 7862 section 15.4.3), and then there is no hole to allocate.
    freed = None
    attrs = res.resarray[-1].obj_attributes
    if used is not None and FATTR4_SPACE_USED in attrs:
        freed = used - attrs[FATTR4_SPACE_USED]
    ops = [op.putfh(fh),
           op.layoutget(False, LAYOUT4_BLOCK_VOLUME, LAYOUTIOMODE4_RW,
                        0, 3*bs, bs, open_stateid, 0xffff)]
    res = sess.compound(ops)
    check(res)
    found = False
    blocks = {}
    layouts = res.resarray[-1].logr_layout
    for a, b in zip(layouts, layouts[1:]):
        if b.lo_offset != a.lo_offset + a.lo_length:
            fail("Layouts %d+%d and %d+%d leave a gap or overlap" %
                 (a.lo_offset, a.lo_length, b.lo_offset, b.lo_length))
    for layout in layouts:
        p = BlockUnpacker(layout.loc_body)
        opaque = p.unpack_pnfs_block_layout4()
        p.done()
        ext = [(e.bex_file_offset, e.bex_length, e.bex_state)
               for e in opaque.blo_extents]
        if not ext:
            fail("No extents in layout %d+%d" %
                 (layout.lo_offset, layout.lo_length))
        for e in ext:
            if e[2] == PNFS_BLOCK_NONE_DATA:
                fail("Extent %s in an RW layout is PNFS_BLOCK_NONE_DATA" %
                     (e,))
        for a, b in zip(ext, ext[1:]):
            if b[0] < a[0] or (b[0] == a[0] and
                               a[2] != PNFS_BLOCK_READ_DATA and
                               b[2] == PNFS_BLOCK_READ_DATA):
                fail("Extents %s and %s are not in order" % (a, b))
        writable = [e for e in ext if e[2] != PNFS_BLOCK_READ_DATA]
        for a, b in zip(writable, writable[1:]):
            if b[0] != a[0] + a[1]:
                fail("Writable extents %s and %s are not logically "
                     "contiguous" % (a, b))
        if layout.lo_offset <= 0 < layout.lo_offset + layout.lo_length:
            found = True
            if not ext[0][0] <= 0 < ext[0][0] + ext[0][1]:
                fail("First extent %s does not contain offset 0" %
                     (ext[0],))
        for e in opaque.blo_extents:
            if e.bex_state == PNFS_BLOCK_READ_DATA:
                continue
            off = e.bex_file_offset
            for i in range(3):
                if off <= i*bs < off + e.bex_length:
                    blocks[i] = (e.bex_vol_id,
                                 e.bex_storage_offset + i*bs - off)
    if not found:
        fail("No layout contains offset 0")
    # pass_warn() raises, so collect every warning and report them together.
    warnings = []
    if freed is not None and freed < 0:
        warnings.append("Space used grew by %d bytes across DEALLOCATE, so "
                        "there was no hole to allocate" % -freed)
    elif freed is not None and freed < bs:
        warnings.append("DEALLOCATE freed %d bytes, less than a block, so "
                        "there was no hole to allocate" % freed)
    if len(blocks) < 3:
        warnings.append("The layout does not cover all three blocks, so a "
                        "merge could not be seen")
    elif blocks[0][0] != blocks[1][0] or blocks[1][0] != blocks[2][0] or \
         blocks[1][1] != blocks[0][1] + bs or blocks[2][1] != blocks[1][1] + bs:
        warnings.append("The three blocks are not contiguous on the volume, "
                        "so there were no extents to merge")
    if warnings:
        t.pass_warn("; ".join(warnings))

def _commit_extent(vol_id, file_offset, length, storage_offset):
    return pnfs_block_extent4(vol_id, file_offset, length, storage_offset,
                              PNFS_BLOCK_READWRITE_DATA)

def _commit_setup(t, env, hole=True):
    """Make a 2 MiB file without blocks and get an RW layout for its
    first 64 KiB, which makes the server allocate those blocks.

    Returns the session, the file handle, the layout stateid, the block
    size and a commit list covering the first 64 KiB.  With hole, the
    layout must also stop at or before 1 MiB, so that no layout covers
    the rest of the file.
    """
    sess = env.c1.new_pnfs_client_session(env.testname(t))
    bs = get_blocksize(sess, use_obj(env.opts.path))
    if bs <= 0:
        fail("layout_blksize is %d" % bs)
    if 65536 % bs:
        t.fail_support("Block size %d does not divide 64 KiB" % bs)
    res = create_file(sess, env.testname(t), access=OPEN4_SHARE_ACCESS_BOTH)
    check(res)
    fh = res.resarray[-1].object
    open_stateid = res.resarray[-2].stateid
    res = sess.compound([op.putfh(fh),
                         op.setattr(open_stateid, {FATTR4_SIZE: 2 << 20})])
    check(res, msg="SETATTR of the size to 2 MiB")
    res = sess.compound([op.putfh(fh),
                         op.layoutget(False, LAYOUT4_BLOCK_VOLUME,
                                      LAYOUTIOMODE4_RW, 0, 65536, 65536,
                                      open_stateid, 0xffff)])
    # RFC 8881 section 18.43.3: a server that cannot return a layout of
    # at least loga_minlength bytes returns NFS4ERR_BADLAYOUT.
    if res.status == NFS4ERR_BADLAYOUT:
        t.fail_support("No RW layout of at least 64 KiB")
    check(res, msg="RW LAYOUTGET of the first 64 KiB")
    layout_stateid = res.resarray[-1].logr_stateid
    extents = []
    end = 0
    for layout in res.resarray[-1].logr_layout:
        p = BlockUnpacker(layout.loc_body)
        extents += p.unpack_pnfs_block_layout4().blo_extents
        p.done()
        end = max(end, layout.lo_offset + layout.lo_length)
    committable = []
    pos = 0
    for e in sorted(extents, key=lambda e: e.bex_file_offset):
        end = max(end, e.bex_file_offset + e.bex_length)
        if e.bex_state != PNFS_BLOCK_INVALID_DATA or pos >= 65536:
            continue
        if e.bex_file_offset <= pos < e.bex_file_offset + e.bex_length:
            next_pos = min(e.bex_file_offset + e.bex_length, 65536)
            committable.append(_commit_extent(
                e.bex_vol_id, pos, next_pos - pos,
                e.bex_storage_offset + pos - e.bex_file_offset))
            pos = next_pos
    if pos < 65536:
        t.fail_support("The layout does not hand out the first 64 KiB as "
                       "PNFS_BLOCK_INVALID_DATA")
    if hole and end > 1 << 20:
        t.fail_support("The layout reaches past 1 MiB, so there is no hole "
                       "to commit")
    return sess, fh, layout_stateid, bs, committable

def _commit(sess, fh, layout_stateid, extents):
    """LAYOUTCOMMIT the extents as written, naming the first 64 KiB as
    the byte range of the layout"""
    p = BlockPacker()
    p.pack_pnfs_block_layoutupdate4(pnfs_block_layoutupdate4(extents))
    return sess.compound([op.putfh(fh),
                          op.layoutcommit(0, 65536, False, layout_stateid,
                                          newoffset4(False),
                                          newtime4(True, get_nfstime()),
                                          layoutupdate4(LAYOUT4_BLOCK_VOLUME,
                                                        p.get_buffer()))])

def _space_used(sess, fh):
    res = sess.compound([op.putfh(fh), op.getattr(1 << FATTR4_SPACE_USED)])
    check(res, msg="GETATTR after the LAYOUTCOMMIT")
    return res.resarray[-1].obj_attributes[FATTR4_SPACE_USED]

def _commit_refused(sess, fh, lo_stateid, extents, what):
    """The LAYOUTCOMMIT must fail, and the server must still be able to
    GETATTR the file and must not have allocated anything for it"""
    before = _space_used(sess, fh)
    res = _commit(sess, fh, lo_stateid, extents)
    if res.status == NFS4_OK:
        fail("LAYOUTCOMMIT of %s succeeded" % what)
    after = _space_used(sess, fh)
    if after > before:
        fail("Space used grew from %d to %d after the refused LAYOUTCOMMIT "
             "of %s" % (before, after, what))

def testCommitLaidOut(t, env):
    """LAYOUTCOMMIT of the range of an RW layout

    FLAGS: block
    CODE: BLOCK6
    """
    sess, fh, lo_stateid, bs, laid = _commit_setup(t, env, hole=False)
    res = _commit(sess, fh, lo_stateid, laid)
    check(res, msg="LAYOUTCOMMIT of the range of the layout")

def testCommitHole(t, env):
    """LAYOUTCOMMIT of a hole that no layout covered must fail

    Per RFC 5663 section 2.3.2, a LAYOUTCOMMIT commits extents that a
    layout handed out as PNFS_BLOCK_INVALID_DATA, so there is nothing
    the client could have written to a hole that it never got a layout
    for. The client writes nothing to the volume here. After the
    LAYOUTCOMMIT fails, the server must still be able to GETATTR the
    file, and its space used must not have grown.

    FLAGS: block
    CODE: BLOCK7
    DEPEND: BLOCK6
    """
    sess, fh, lo_stateid, bs, laid = _commit_setup(t, env)
    e = laid[0]
    _commit_refused(sess, fh, lo_stateid,
                    [_commit_extent(e.bex_vol_id, 1 << 20, 65536,
                                    e.bex_storage_offset)],
                    "a 64 KiB hole that no layout covered")

def testCommitLaidOutAndHole(t, env):
    """LAYOUTCOMMIT of the range of an RW layout and a hole must fail

    FLAGS: block
    CODE: BLOCK8
    DEPEND: BLOCK6
    """
    sess, fh, lo_stateid, bs, laid = _commit_setup(t, env)
    e = laid[-1]
    _commit_refused(sess, fh, lo_stateid,
                    laid + [_commit_extent(e.bex_vol_id, 1 << 20, 65536,
                                           e.bex_storage_offset +
                                           e.bex_length)],
                    "the laid out range and a hole that no layout covered")

def testCommitBlockHole(t, env):
    """LAYOUTCOMMIT of a one-block hole that no layout covered must fail

    FLAGS: block
    CODE: BLOCK9
    DEPEND: BLOCK6
    """
    sess, fh, lo_stateid, bs, laid = _commit_setup(t, env)
    e = laid[0]
    _commit_refused(sess, fh, lo_stateid,
                    [_commit_extent(e.bex_vol_id, 1 << 20, bs,
                                    e.bex_storage_offset)],
                    "a one-block hole that no layout covered")

def testCommitWrap(t, env):
    """LAYOUTCOMMIT of an extent whose offset + length wraps must fail

    The extent starts at the second block of the layout and runs past
    2^64. The server must not treat the length as if it ended below the
    offset, and the extent covers the hole after the layout.

    FLAGS: block
    CODE: BLOCK10
    DEPEND: BLOCK6
    """
    sess, fh, lo_stateid, bs, laid = _commit_setup(t, env)
    e = laid[0]
    _commit_refused(sess, fh, lo_stateid,
                    [_commit_extent(e.bex_vol_id, bs, 2**64 - bs,
                                    e.bex_storage_offset)],
                    "an extent that wraps around 2^64")
