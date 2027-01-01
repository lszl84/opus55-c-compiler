"""GCC-style inline assembly support.

Operands are evaluated into frame slots, loaded into allocated registers, the
template is substituted and assembled (simple instructions are encoded
directly, anything else is assembled with the system assembler), and outputs
are stored back."""
import os
import re
import struct
import subprocess
import tempfile

from . import a64 as A
from .lexer import CompileError
from .ctype import FLOAT, DOUBLE, LDOUBLE, ARRAY, STRUCT, UNION, PTR, ty_long

_cache = {}

SIMPLE = {
    'nop': A.NOP, 'yield': A.YIELD, 'isb': A.ISB, 'isb sy': A.ISB, 'dmb ish': A.DMB_ISH,
    'dmb ishld': 0xD50339BF, 'dmb ishst': 0xD5033ABF, 'dmb sy': 0xD5033FBF, 'dsb sy': 0xD5033F9F,
    'dsb ish': 0xD5033B9F, 'wfe': 0xD503205F, 'wfi': 0xD503207F, 'sev': 0xD503209F, 'sevl': 0xD50320BF,
    'dmb ld': 0xD50331BF, 'dmb st': 0xD50332BF, 'dmb oshld': 0xD50331BF,
}


def _err(n, msg):
    raise CompileError('%s:%d: error: %s' % (n.tok.file, n.tok.line, msg))


def assemble(text, n):
    key = text
    r = _cache.get(key)
    if r is not None:
        return r
    words = []
    lines = []
    for raw in re.split(r'[\n;]', text):
        l = raw.split('//')[0].strip()
        if not l:
            continue
        lines.append(l)
    simple = True
    for l in lines:
        norm = ' '.join(l.lower().split())
        if norm in SIMPLE:
            words.append(SIMPLE[norm])
        else:
            simple = False
            break
    if simple:
        _cache[key] = words
        return words
    words = assemble_external(text, n)
    _cache[key] = words
    return words


def assemble_external(text, n):
    d = tempfile.mkdtemp(prefix='pycc-asm-')
    src = os.path.join(d, 'a.s')
    obj = os.path.join(d, 'a.o')
    with open(src, 'w') as f:
        f.write('.text\n' + text + '\n')
    try:
        p = subprocess.run(['as', '-arch', 'arm64', '-o', obj, src], capture_output=True, text=True)
        if p.returncode != 0:
            _err(n, 'inline assembly failed: %s\n%s' % (p.stderr.strip(), text))
        data = open(obj, 'rb').read()
    finally:
        for fn in (src, obj):
            try:
                os.unlink(fn)
            except OSError:
                pass
        try:
            os.rmdir(d)
        except OSError:
            pass
    # parse Mach-O: find __text section
    ncmds = struct.unpack_from('<I', data, 16)[0]
    off = 32
    for _ in range(ncmds):
        cmd, size = struct.unpack_from('<II', data, off)
        if cmd == 0x19:
            nsects = struct.unpack_from('<I', data, off + 64)[0]
            so = off + 72
            for _ in range(nsects):
                sectname = data[so:so + 16].rstrip(b'\0')
                segname = data[so + 16:so + 32].rstrip(b'\0')
                addr, ssize, foff, align, reloff, nreloc = struct.unpack_from('<QQIIII', data, so + 32)
                if sectname == b'__text':
                    if nreloc:
                        _err(n, 'inline assembly with relocations is not supported: %r' % text)
                    code = data[foff:foff + ssize]
                    return list(struct.unpack('<%dI' % (len(code) // 4), code))
                so += 80
        off += size
    return []


def reg_name(r, size, fp, mod=None):
    if fp:
        p = mod if mod in ('b', 'h', 's', 'd', 'q', 'v') else ('s' if size == 4 else 'd' if size <= 8 else 'q')
        if p == 'v':
            return 'v%d' % r
        return '%s%d' % (p, r)
    if mod == 'w':
        return 'w%d' % r if r != 31 else 'wzr'
    if mod == 'x':
        return 'x%d' % r if r != 31 else 'xzr'
    if size <= 4:
        return 'w%d' % r
    return 'x%d' % r


def gen_inline_asm(cg, n):
    tmpl, outputs, inputs, clobbers, labels, volatile = n.val
    if not tmpl.strip() and not outputs and not inputs:
        return
    if labels:
        _err(n, 'asm goto is not supported')
    clob_i = set()
    clob_f = set()
    for c in clobbers:
        c = c.strip()
        m = re.match(r'^[xw](\d+)$', c)
        if m:
            clob_i.add(int(m.group(1)))
            continue
        m = re.match(r'^[vdsqbh](\d+)$', c)
        if m:
            clob_f.add(int(m.group(1)))
    from .codegen import INT_TEMPS, FP_TEMPS, N_CALLEE_INT, N_CALLEE_FP, S0, S1
    # spill caller-saved temps; also callee-saved temps that are clobbered
    saved = cg.spill_live(cg.ni, cg.nf)
    extra = []
    for i in range(min(cg.ni, N_CALLEE_INT)):
        r = INT_TEMPS[i]
        if r in clob_i:
            slot = cg.alloc_slot(8, 8)
            cg.ldst('strx', r, A.FP, slot)
            extra.append(('x', r, slot))
    for i in range(min(cg.nf, N_CALLEE_FP)):
        r = FP_TEMPS[i]
        if r in clob_f:
            slot = cg.alloc_slot(8, 8)
            cg.ldst('strd', r, A.FP, slot)
            extra.append(('d', r, slot))
    if any(c in clob_i for c in (19, 20, 21, 22, 23, 24, 25, 26, 27, 28)):
        cg.fn.has_setjmp = True   # force saving callee-saved registers in prologue
    ipool = [r for r in [0, 1, 2, 3, 4, 5, 6, 7, 9, 10, 11, 12, 13, 14, 15] if r not in clob_i]
    fpool = [r for r in list(range(0, 8)) + list(range(16, 32)) if r not in clob_f]
    ops = []   # dicts: kind ('r','f','m','i'), reg, ty, slot (addr slot for outputs), is_out
    # outputs
    for (name, cons, e) in outputs:
        c = cons.replace('=', '').replace('+', '').replace('&', '')
        inout = '+' in cons
        op = {'name': name, 'ty': e.ty, 'out': True, 'inout': inout, 'expr': e}
        cg.gen_addr(e)
        slot = cg.alloc_slot(8, 8)
        cg.ldst('strx', cg.ipop(), A.FP, slot)
        op['aslot'] = slot
        if 'm' in c or 'Q' in c or 'o' in c:
            op['kind'] = 'm'
        elif 'w' in c and e.ty.kind in (FLOAT, DOUBLE, LDOUBLE, ARRAY):
            op['kind'] = 'f'
        elif 'w' in c and e.ty.kind not in (FLOAT, DOUBLE, LDOUBLE):
            op['kind'] = 'f'
        else:
            op['kind'] = 'r'
        ops.append(op)
    nout = len(ops)
    for (name, cons, e) in inputs:
        c = cons
        op = {'name': name, 'ty': e.ty, 'out': False, 'inout': False, 'expr': e}
        if c.isdigit() or (c.startswith('[') and c.endswith(']')):
            idx = int(c) if c.isdigit() else [i for i, o in enumerate(ops[:nout]) if o['name'] == c[1:-1]][0]
            op['match'] = idx
            op['kind'] = ops[idx]['kind']
        elif 'm' in c or 'Q' in c or 'o' in c:
            op['kind'] = 'm'
        elif ('i' in c or 'n' in c or 'I' in c or 'J' in c or 'K' in c or 'L' in c or 'M' in c or 'N' in c) and 'r' not in c:
            op['kind'] = 'i'
        elif 'w' in c:
            op['kind'] = 'f'
        else:
            op['kind'] = 'r'
        if op['kind'] == 'i':
            try:
                op['imm'] = cg.p.eval_int(e)
            except Exception:
                _err(n, "impossible constraint in 'asm'")
        elif op['kind'] == 'm':
            if e.ty.kind in (ARRAY, STRUCT, UNION) or e.kind in ('var', 'deref', 'member'):
                cg.gen_addr(e)
            else:
                cg.gen_addr(e)
            slot = cg.alloc_slot(8, 8)
            cg.ldst('strx', cg.ipop(), A.FP, slot)
            op['aslot'] = slot
        else:
            cg.gen_expr(e)
            slot = cg.alloc_slot(8, 8)
            from .codegen import is_fp
            if is_fp(e.ty):
                cg.ldst('strd', cg.fpop(), A.FP, slot)
                op['fpval'] = True
            else:
                cg.ldst('strx', cg.ipop(), A.FP, slot)
            op['vslot'] = slot
        ops.append(op)
    # allocate registers
    for op in ops:
        if op.get('match') is not None:
            continue
        if op['kind'] == 'r' or op['kind'] == 'm':
            if not ipool:
                _err(n, 'asm: out of registers')
            op['reg'] = ipool.pop(0)
        elif op['kind'] == 'f':
            if not fpool:
                _err(n, 'asm: out of registers')
            op['reg'] = fpool.pop(0)
    for op in ops:
        if op.get('match') is not None:
            op['reg'] = ops[op['match']]['reg']
    # load inputs / in-out values / memory addresses
    from .codegen import load_op, is_fp
    for op in ops:
        if op['kind'] == 'm':
            cg.ldst('ldrx', op['reg'], A.FP, op['aslot'])
        elif op['out'] and op['inout']:
            cg.ldst('ldrx', S0, A.FP, op['aslot'])
            ty = op['ty']
            lop = load_op(ty) if ty.kind not in (ARRAY, STRUCT, UNION) else 'ldrx'
            if op['kind'] == 'f' and not is_fp(ty):
                lop = {1: 'ldrb_f', 2: 'ldrh_f', 4: 'ldrs', 8: 'ldrd'}.get(ty.size, 'ldrq')
            cg.ldst(lop, op['reg'], S0, 0)
        elif not op['out'] and op['kind'] in ('r', 'f'):
            if op['kind'] == 'f':
                if op.get('fpval'):
                    cg.ldst('ldrd', op['reg'], A.FP, op['vslot'])
                    if op['ty'].kind == FLOAT:
                        pass
                else:
                    cg.ldst('ldrx', S0, A.FP, op['vslot'])
                    cg.e(A.fmov_from_gp(op['reg'], S0, True))
            else:
                if op.get('fpval'):
                    cg.ldst('ldrx', op['reg'], A.FP, op['vslot'])
                else:
                    cg.ldst('ldrx', op['reg'], A.FP, op['vslot'])
    if any(o.get('fpval') and o['ty'].kind == FLOAT and o['kind'] == 'f' for o in ops):
        # float inputs were stored as double (fcvt happened in gen) - values are in s regs already
        pass
    # substitute template
    def opsize(op):
        ty = op['ty']
        if ty.kind in (ARRAY, STRUCT, UNION):
            return 8
        return ty.size if ty.kind != PTR else 8

    def operand_text(idx, mod):
        if idx >= len(ops):
            _err(n, 'invalid operand number in inline asm string')
        op = ops[idx]
        k = op['kind']
        if k == 'i':
            return str(op['imm'])
        if k == 'm':
            return '[x%d]' % op['reg']
        if mod == 'a':
            return '[x%d]' % op['reg']
        return reg_name(op['reg'], opsize(op), k == 'f', mod)

    names = {}
    for i, op in enumerate(ops):
        if op['name']:
            names[op['name']] = i
    out = []
    i = 0
    t = tmpl
    while i < len(t):
        ch = t[i]
        if ch != '%':
            out.append(ch)
            i += 1
            continue
        i += 1
        if i >= len(t):
            break
        c = t[i]
        if c == '%':
            out.append('%')
            i += 1
            continue
        if c == '=':
            cg.anon += 1
            out.append(str(cg.anon))
            i += 1
            continue
        mod = None
        if c.isalpha() and (i + 1 < len(t)) and (t[i + 1].isdigit() or t[i + 1] == '['):
            mod = c
            i += 1
            c = t[i]
        if c == '[':
            j = t.index(']', i)
            nm = t[i + 1:j]
            i = j + 1
            if nm not in names:
                _err(n, "undefined named operand '%s'" % nm)
            out.append(operand_text(names[nm], mod))
            continue
        if c.isdigit():
            j = i
            while j < len(t) and t[j].isdigit():
                j += 1
            out.append(operand_text(int(t[i:j]), mod))
            i = j
            continue
        out.append('%' + c)
        i += 1
    text = ''.join(out)
    for w in assemble(text, n):
        cg.e(w)
    # store outputs
    from .codegen import store_op
    for op in ops[:nout]:
        if op['kind'] == 'm':
            continue
        ty = op['ty']
        cg.ldst('ldrx', S1, A.FP, op['aslot'])
        if op['kind'] == 'f':
            if is_fp(ty):
                sop = store_op(ty)
            else:
                sop = {1: 'strb_f', 2: 'strh_f', 4: 'strs', 8: 'strd'}.get(ty.size, 'strq')
        else:
            sop = store_op(ty) if ty.kind != PTR else 'strx'
        cg.ldst(sop, op['reg'], S1, 0)
    for k, r, slot in extra:
        cg.ldst('ldrx' if k == 'x' else 'ldrd', r, A.FP, slot)
    cg.restore_live(saved)


def toplevel_asm(cg, chunks):
    text = '\n'.join(chunks).strip()
    if not text:
        return
    import sys
    sys.stderr.write('pycc: warning: file-scope asm ignored\n')
