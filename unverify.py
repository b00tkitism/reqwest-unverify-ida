"""
unverify - find and patch reqwest's NoVerifier cert check in IDA.

reqwest installs a NoVerifier certificate verifier (it accepts any server
certificate) when a client is built with danger_accept_invalid_certs(true).
This follows IDA's cross-references from the "NoVerifier" string to the branch
that picks that verifier, so there's nothing to hardcode per build.

Run it from IDA (Alt+F7) or use the console helpers:

    nv_locate()    show the chain, return the resolved addresses
    nv_accept()    always install NoVerifier (accept invalid certs)
    nv_verify()    force real verification instead
    nv_revert()    undo the patch
    nv_export(p)   write a patched copy of the input file

Headless:  ida -A -S"unverify.py" target.exe
"""

import ida_auto
import ida_bytes
import ida_funcs
import ida_gdl
import ida_idaapi
import ida_kernwin
import ida_lines
import ida_name
import ida_nalt
import ida_segment
import ida_ua
import idautils
from collections import deque

try:
    import ida_loader
except Exception:
    ida_loader = None

TARGET_STRING = "NoVerifier"
ANNOTATE = True
BADADDR = ida_idaapi.BADADDR

_last = None
_orig = {}


def out(s):
    ida_kernwin.msg("[unverify] %s\n" % s)


def is_exec(ea):
    seg = ida_segment.getseg(ea)
    return bool(seg and (seg.perm & ida_segment.SEGPERM_EXEC))


def mnem(ea):
    return (ida_ua.print_insn_mnem(ea) or "").lower()


def is_cond_jump(ea):
    m = mnem(ea)
    return m.startswith("j") and m != "jmp"


def op_text(ea, n):
    return ida_lines.tag_remove(ida_ua.print_operand(ea, n) or "")


def decode(ea):
    insn = ida_ua.insn_t()
    return insn if ida_ua.decode_insn(insn, ea) else None


def code_refs(ea):
    return [x.frm for x in idautils.XrefsTo(ea) if is_exec(x.frm)]


def data_refs(ea):
    return [x.frm for x in idautils.XrefsTo(ea) if not is_exec(x.frm)]


def find_string(needle):
    for s in idautils.Strings():
        i = str(s).find(needle)
        if i >= 0:
            return s.ea + i
    try:
        import ida_ida
        lo, hi = ida_ida.inf_get_min_ea(), ida_ida.inf_get_max_ea()
        if hasattr(ida_bytes, "find_bytes"):
            r = ida_bytes.find_bytes(needle.encode(), lo, range_end=hi)
            return r if r is not None and r != BADADDR else BADADDR
        import ida_search
        pat = " ".join("%02X" % b for b in needle.encode())
        return ida_search.find_binary(lo, hi, pat, 16, ida_search.SEARCH_DOWN)
    except Exception:
        return BADADDR


def thunk_from_string(s_ea):
    for frm in code_refs(s_ea):
        f = ida_funcs.get_func(frm)
        if f:
            return f.start_ea, frm
    for frm in code_refs(s_ea):
        ea = frm
        for _ in range(64):
            if list(idautils.XrefsTo(ea)) and ea != frm:
                return ea, frm
            ea = ida_bytes.prev_head(ea, 0)
            if ea == BADADDR:
                break
    return BADADDR, BADADDR


def vtable_and_sites(thunk_ea):
    for slot in data_refs(thunk_ea):
        ea = slot
        for _ in range(16):
            sites = code_refs(ea)
            if sites:
                return ea, slot, sites
            ea -= 8
    return BADADDR, BADADDR, []


def install_score(lea_ea):
    insn = decode(lea_ea)
    if not insn or insn.ops[0].type != ida_ua.o_reg:
        return 0
    dest = insn.ops[0].reg
    ea = lea_ea + insn.size
    for _ in range(4):
        i = decode(ea)
        if not i:
            break
        m = mnem(ea)
        if m == "call":
            return -2
        if m == "mov" and i.ops[0].type in (ida_ua.o_displ, ida_ua.o_phrase, ida_ua.o_mem) \
                and i.ops[1].type == ida_ua.o_reg and i.ops[1].reg == dest:
            return 2
        if i.ops[0].type == ida_ua.o_reg and i.ops[0].reg == dest:
            break
        ea += i.size
    return 0


def pick_install_site(sites):
    return max(sites, key=lambda s: (install_score(s), -s))


def last_insn(blk):
    return ida_bytes.prev_head(blk.end_ea, blk.start_ea)


def jump_target(ea):
    insn = decode(ea)
    return next((o.addr for o in insn.ops if o.type == ida_ua.o_near), BADADDR) if insn else BADADDR


def op_is_byte(op):
    dt = getattr(op, "dtype", None)
    if dt is None:
        dt = getattr(op, "dtyp", None)
    return dt == ida_ua.dt_byte


def is_flag_check(jcc_ea):
    if mnem(jcc_ea) not in ("je", "jne", "jz", "jnz"):
        return False
    insn = decode(ida_bytes.prev_head(jcc_ea, 0))
    if not insn:
        return False
    m = mnem(insn.ea)
    if m == "cmp":
        imm = next((o.value for o in insn.ops if o.type == ida_ua.o_imm), None)
        return op_is_byte(insn.ops[0]) and imm in (0, 1)
    if m == "test":
        ops = [o for o in insn.ops if o.type != ida_ua.o_void]
        return bool(ops) and all(op_is_byte(o) for o in ops)
    return False


def block_of(blocks, ea):
    for b in blocks:
        if b.start_ea <= ea < b.end_ea:
            return b
    return None


def preds(blocks, blk):
    found = {}
    for x in idautils.XrefsTo(blk.start_ea):
        if x.iscode:
            b = block_of(blocks, x.frm)
            if b:
                found[b.start_ea] = b
    prev = block_of(blocks, blk.start_ea - 1)
    if prev and prev.start_ea != blk.start_ea and prev.start_ea not in found:
        if mnem(last_insn(prev)) not in ("jmp", "ret", "retn", "int3", "ud2"):
            found[prev.start_ea] = prev
    return list(found.values())


def find_condition(site_ea):
    func = ida_funcs.get_func(site_ea)
    if not func:
        return None
    blocks = list(ida_gdl.FlowChart(func))
    site_blk = block_of(blocks, site_ea)
    if not site_blk:
        return None
    seen = {site_blk.start_ea}
    q = deque([(site_blk, 0)])
    fallback = None
    while q:
        blk, depth = q.popleft()
        if depth > 40:
            continue
        for pred in preds(blocks, blk):
            term = last_insn(pred)
            if is_cond_jump(term):
                toward = (jump_target(term) == blk.start_ea)
                cand = (func.start_ea, blk.start_ea, term, toward)
                if fallback is None:
                    fallback = cand
                if is_flag_check(term):
                    return cand
            if pred.start_ea not in seen:
                seen.add(pred.start_ea)
                q.append((pred, depth + 1))
    return fallback


def nv_locate(verbose=True):
    global _last
    ida_auto.auto_wait()

    s_ea = find_string(TARGET_STRING)
    if s_ea == BADADDR:
        out("string %r not found" % TARGET_STRING)
        return None

    thunk, lea = thunk_from_string(s_ea)
    if thunk == BADADDR:
        out("no code xref from the string to a thunk")
        return None

    vbase, slot, sites = vtable_and_sites(thunk)
    if vbase == BADADDR:
        out("could not reach the vtable / install site from the thunk")
        return None

    site = pick_install_site(sites)
    cond = guard = func = BADADDR
    toward = True
    res = find_condition(site)
    if res:
        func, guard, cond, toward = res

    r = {
        "string": s_ea,
        "lea_to_string": lea,
        "thunk": thunk,
        "vtable": vbase,
        "vtable_slot": slot,
        "install_site": site,
        "func": func,
        "guard_block": guard,
        "condition": cond,
        "toward": toward,
    }
    _last = r
    if verbose:
        _report(r)
    if ANNOTATE:
        _annotate(r)
    return r


def _report(r):
    out("-" * 60)
    out("[1] string  %r  @ %#x" % (TARGET_STRING, r["string"]))
    out("[2] xref @ %#x  ->  fmt thunk %s @ %#x"
        % (r["lea_to_string"], ida_funcs.get_func_name(r["thunk"]) or "?", r["thunk"]))
    out("[3] vtable slot @ %#x  ->  vtable @ %#x  (drop=%#x size=%d align=%d)"
        % (r["vtable_slot"], r["vtable"], ida_bytes.get_qword(r["vtable"]),
           ida_bytes.get_qword(r["vtable"] + 8), ida_bytes.get_qword(r["vtable"] + 0x10)))
    out("[4] install site @ %#x : %s %s, %s"
        % (r["install_site"], mnem(r["install_site"]),
           op_text(r["install_site"], 0), op_text(r["install_site"], 1)))
    if r["condition"] == BADADDR:
        out("[5] no conditional branch resolved at the install site")
        out("-" * 60)
        return
    fb, cond = r["func"], r["condition"]
    prev = ida_bytes.prev_head(cond, fb)
    out("[5] condition @ %#x  (+%#x in %s)" % (cond, cond - fb, ida_funcs.get_func_name(fb) or "?"))
    out("        %#x: %s %s, %s" % (prev, mnem(prev), op_text(prev, 0), op_text(prev, 1)))
    out("        %#x: %s %s" % (cond, mnem(cond), op_text(cond, 0)))
    out("    branch taken -> %s NoVerifier" % ("installs" if r["toward"] else "skips"))
    out("    nv_accept() = accept invalid certs   nv_verify() = force verification")
    out("-" * 60)


def _annotate(r):
    try:
        if r["thunk"] != BADADDR:
            ida_name.set_name(r["thunk"], "NoVerifier_fmt_thunk", ida_name.SN_NOCHECK)
        if r["vtable"] != BADADDR:
            ida_name.set_name(r["vtable"], "NoVerifier_vtable", ida_name.SN_NOCHECK)
        ida_bytes.set_cmt(r["install_site"], "NoVerifier installed here (cert verification off)", 0)
        if r["condition"] != BADADDR:
            ida_bytes.set_cmt(r["condition"], "accept_invalid_certs guard for NoVerifier", 0)
    except Exception as e:
        out("annotation skipped: %s" % e)


def _need():
    r = _last or nv_locate(verbose=False)
    if not r or r["condition"] == BADADDR:
        out("no condition resolved; run nv_locate() first")
        return None
    return r


def _make_jmp(cond, size, target):
    b0 = ida_bytes.get_byte(cond)
    if size == 2 and 0x70 <= b0 <= 0x7F:                  # short jcc -> short jmp
        return b"\xEB" + bytes([ida_bytes.get_byte(cond + 1)])
    if size == 6 and b0 == 0x0F and 0x80 <= ida_bytes.get_byte(cond + 1) <= 0x8F:
        rel = (target - (cond + 5)) & 0xFFFFFFFF          # near jcc -> near jmp + nop
        return b"\xE9" + rel.to_bytes(4, "little") + b"\x90"
    return None


def _patch(want_install, label):
    r = _need()
    if not r:
        return
    cond = r["condition"]
    insn = decode(cond)
    size = insn.size if insn else ida_bytes.get_item_size(cond)
    target = jump_target(cond)
    if want_install == r["toward"]:
        if target == BADADDR:
            out("could not read branch target at %#x; aborting" % cond)
            return
        new = _make_jmp(cond, size, target)
        if new is None:
            out("unexpected branch encoding at %#x (%s); aborting" % (cond, mnem(cond)))
            return
    else:
        new = b"\x90" * size
    if cond not in _orig:
        _orig[cond] = ida_bytes.get_bytes(cond, size) or b""
    ida_bytes.patch_bytes(cond, new)
    out("%s: %#x  %s -> %s" % (label, cond, _orig[cond].hex(), new.hex()))


def nv_accept():
    _patch(True, "accept")


def nv_verify():
    _patch(False, "verify")


def nv_revert():
    if not _orig:
        out("nothing to revert")
        return
    for ea, b in list(_orig.items()):
        if b:
            ida_bytes.patch_bytes(ea, b)
            out("reverted %#x -> %s" % (ea, b.hex()))
    _orig.clear()


def nv_export(out_path):
    r = _need()
    if not r:
        return
    src = ida_nalt.get_input_file_path()
    if not src:
        out("input file path unavailable")
        return
    try:
        data = bytearray(open(src, "rb").read())
    except Exception as e:
        out("cannot read input file %r: %s" % (src, e))
        return
    getoff = getattr(ida_loader, "get_fileregion_offset", None) if ida_loader else None
    if getoff is None:
        getoff = getattr(ida_idaapi, "get_fileregion_offset", None)
    cond = r["condition"]
    insn = decode(cond)
    size = insn.size if insn else ida_bytes.get_item_size(cond)
    foff = getoff(cond) if getoff else -1
    if foff is None or foff < 0:
        out("could not map %#x to a file offset" % cond)
        return
    data[foff:foff + size] = ida_bytes.get_bytes(cond, size)
    open(out_path, "wb").write(data)
    out("wrote %s  (file offset %#x, %d bytes)" % (out_path, foff, size))


def main():
    r = nv_locate(verbose=True)
    if not r or r["condition"] == BADADDR:
        return
    ida_kernwin.jumpto(r["condition"])
    choice = ida_kernwin.ask_buttons(
        "Always accept", None, "Cancel", ida_kernwin.ASKBTN_YES,
        "Patch the NoVerifier check at %#x so the client accepts any certificate?" % r["condition"])
    if choice == ida_kernwin.ASKBTN_YES:
        nv_accept()
    else:
        out("left unpatched; nv_accept() to accept invalid certs, nv_verify() to force verification")


if __name__ == "__main__":
    main()
