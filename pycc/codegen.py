"""AArch64 (Apple arm64 ABI) code generator producing Mach-O object files."""
import struct as _struct
from . import a64 as A
from .a64 import SP, ZR, FP, LR
from .ctype import *
from .ast import Node, Obj
from .lexer import CompileError
from .macho import (ObjectFile, ARM64_RELOC_UNSIGNED, ARM64_RELOC_BRANCH26, ARM64_RELOC_PAGE21,
                    ARM64_RELOC_PAGEOFF12, ARM64_RELOC_GOT_LOAD_PAGE21, ARM64_RELOC_GOT_LOAD_PAGEOFF12,
                    ARM64_RELOC_TLVP_LOAD_PAGE21, ARM64_RELOC_TLVP_LOAD_PAGEOFF12,
                    S_ZEROFILL, S_MOD_INIT_FUNC_POINTERS, S_MOD_TERM_FUNC_POINTERS, S_THREAD_LOCAL_VARIABLES,
                    S_THREAD_LOCAL_REGULAR, S_THREAD_LOCAL_ZEROFILL, S_CSTRING_LITERALS)

INT_TEMPS = [19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 9, 10, 11, 12, 13, 14, 15]
N_CALLEE_INT = 10
FP_TEMPS = [8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31]
N_CALLEE_FP = 8
S0 = 16  # scratch int regs
S1 = 17
S2 = 8
S3 = 30
FS0 = 7  # scratch fp regs
FS1 = 6


def is_fp(ty):
    return ty.kind in (FLOAT, DOUBLE, LDOUBLE) and not ty.complex


def is_dbl(ty):
    return ty.kind != FLOAT


def is_agg(ty):
    return ty.kind in (STRUCT, UNION, ARRAY) or (ty.complex or ty.kind == INT128)


def load_op(ty):
    k = ty.kind
    sz = ty.size
    if k == FLOAT:
        return 'ldrs'
    if k in (DOUBLE, LDOUBLE):
        return 'ldrd'
    if sz == 1:
        return 'ldrb' if ty.unsigned else 'ldrsbw'
    if sz == 2:
        return 'ldrh' if ty.unsigned else 'ldrshw'
    if sz == 4:
        return 'ldrw'
    return 'ldrx'


def store_op(ty):
    k = ty.kind
    sz = ty.size
    if k == FLOAT:
        return 'strs'
    if k in (DOUBLE, LDOUBLE):
        return 'strd'
    return {1: 'strb', 2: 'strh', 4: 'strw', 8: 'strx'}.get(sz, 'strx')


class FuncCode:
    def __init__(self):
        self.code = []
        self.labels = []
        self.fixups = []
        self.relocs = []
        self.tables = []
        self.label_syms = {}

    def new_label(self):
        self.labels.append(None)
        return len(self.labels) - 1


class ArgPlan:
    __slots__ = ('kind', 'regs', 'stack_off', 'size', 'ty', 'hfa', 'node', 'byref_slot')


class CodeGen:
    def __init__(self, parser, opts):
        self.p = parser
        self.opts = opts
        self.obj = ObjectFile(opts.get('min_os', (11, 0)))
        self.emitted_funcs = []
        self.worklist = []
        self.queued = set()
        self.label_syms = {}
        self.anon = 0

    def error(self, msg, tok=None):
        if tok is not None:
            raise CompileError('%s:%d: error: %s' % (tok.file, tok.line, msg))
        raise CompileError('error: ' + msg)

    # ------------------------------------------------------------------
    # emission of the whole translation unit
    def is_defined_here(self, o):
        if o.is_func:
            return o.is_def and self.func_emitted_kind(o) is not None
        return o.is_def or o.tentative

    def func_emitted_kind(self, o):
        """Return 'global', 'local' or None (not emitted) for a function definition."""
        if not o.is_def:
            return None
        if o.is_static:
            return 'local'
        if o.is_inline:
            if o.gnu_inline and o.has_extern_decl:
                return 'local'   # gnu extern inline: we don't inline, so emit a private copy
            if o.gnu_inline and not o.has_extern_decl:
                return 'global'
            if o.all_inline and not o.has_extern_decl:
                return 'local'   # C99 inline definition: emit a private copy if used
        return 'global'

    def ref(self, o):
        if o.uid in self.queued:
            return
        self.queued.add(o.uid)
        self.worklist.append(o)

    def run(self):
        p = self.p
        for o in p.globals:
            if o.is_func:
                k = self.func_emitted_kind(o)
                if k == 'global' or (k is not None and (o.used or o.constructor or o.destructor)):
                    self.ref(o)
            else:
                if (o.is_def or o.tentative) and (not o.is_static or o.used):
                    self.ref(o)
        done_data = []
        while self.worklist:
            o = self.worklist.pop()
            if o.is_func:
                if self.func_emitted_kind(o) is not None and o.body is not None:
                    self.gen_function(o)
            else:
                if o.is_def or o.tentative:
                    done_data.append(o)
                    if o.init is not None:
                        for r in o.init.relocs:
                            t = r[1]
                            if isinstance(t, Obj):
                                self.ref(t)
        # data
        done_data.sort(key=lambda o: o.uid)
        for o in done_data:
            self.emit_data(o)
        for fn in self.emitted_funcs:
            if fn.constructor:
                sec = self.obj.section('__DATA', '__mod_init_func', S_MOD_INIT_FUNC_POINTERS, 3)
                off = sec.align_to(8)
                sec.data += bytes(8)
                sec.relocs.append((off, ARM64_RELOC_UNSIGNED, fn.asm_name, 0, 3, 0))
            if fn.destructor:
                # register with atexit() from a generated constructor
                text = self.obj.text
                base = text.align_to(4)
                stub = 'ltmp_dtor_%s' % fn.asm_name
                text.relocs.append((base, ARM64_RELOC_PAGE21, fn.asm_name, 1, 2, 0))
                text.relocs.append((base + 4, ARM64_RELOC_PAGEOFF12, fn.asm_name, 0, 2, 0))
                text.relocs.append((base + 8, ARM64_RELOC_BRANCH26, '_atexit', 1, 2, 0))
                self.obj.sym('_atexit')
                for w in (A.adrp(0), A.add_imm(0, 0, 0), A.b(0)):
                    text.data += _struct.pack('<I', w)
                self.obj.define(stub, text, base, external=False)
                sec = self.obj.section('__DATA', '__mod_init_func', S_MOD_INIT_FUNC_POINTERS, 3)
                off = sec.align_to(8)
                sec.data += bytes(8)
                sec.relocs.append((off, ARM64_RELOC_UNSIGNED, stub, 0, 3, 0))
        # aliases: define the alias symbol at the target's address (same object file only)
        for o in p.globals:
            if o.alias:
                tgt = p.gmap.get(o.alias)
                tname = tgt.asm_name if tgt is not None else '_' + o.alias
                ts = self.obj.symbols.get(tname)
                if ts is None or not ts.defined:
                    if tgt is not None and ((tgt.is_func and tgt.body is not None) or (not tgt.is_func and (tgt.is_def or tgt.tentative))) and tgt.uid not in self.queued:
                        self.ref(tgt)
                        while self.worklist:
                            w = self.worklist.pop()
                            if w.is_func and w.body is not None and self.func_emitted_kind(w) is not None:
                                self.gen_function(w)
                            elif not w.is_func:
                                self.emit_data(w)
                        ts = self.obj.symbols.get(tname)
                if ts is None or not ts.defined:
                    self.error("alias '%s' refers to undefined symbol '%s'" % (o.name, o.alias), o.tok)
                self.obj.define(o.asm_name, ts.section, ts.value, external=not o.is_static, weak=o.weak,
                                private_extern=o.visibility == 'hidden')
        # undefined references: mark weak refs
        for o in p.globals:
            if o.weak and not self.is_defined_here(o):
                s = self.obj.symbols.get(o.asm_name)
                if s is not None and not s.defined:
                    s.weak_ref = True
        return self.obj

    def sym_of(self, o):
        return o.asm_name

    def emit_data(self, o):
        ty = o.ty
        size = ty.size
        init = o.init
        if init is not None and len(init.data) > size:
            size = len(init.data)
        align = max(o.align, ty.align, 1)
        if ty.kind == ARRAY and size >= 16 and align < 16 and not o.is_string:
            align = 16
        ob = self.obj
        if o.is_tls:
            return self.emit_tls(o, size, align)
        zero = init is None or (not init.relocs and not any(init.data))
        if o.section:
            parts = o.section.split(',')
            seg = parts[0].strip()
            sname = parts[1].strip() if len(parts) > 1 else parts[0].strip()
            sec = ob.section(seg, sname[:16], 0, 0)
            zero = False
        elif o.is_string:
            sec = ob.section('__TEXT', '__cstring', S_CSTRING_LITERALS, 0) if False else ob.section('__TEXT', '__const', 0, 0)
        elif zero and not self.is_const_type(ty):
            sec = ob.section('__DATA', '__bss', S_ZEROFILL, 0)
        elif self.is_const_type(ty) or o.is_const_data:
            if init is not None and init.relocs:
                sec = ob.section('__DATA', '__const', 0, 0)
            else:
                sec = ob.section('__TEXT', '__const', 0, 0)
        else:
            sec = ob.section('__DATA', '__data', 0, 0)
        off = sec.align_to(align)
        if sec.is_zerofill:
            sec.zsize += max(size, 1)
        else:
            data = bytearray(init.data) if init is not None else bytearray(size)
            if len(data) < size:
                data += bytes(size - len(data))
            if size == 0:
                data = bytearray(b'')
            for (roff, tgt, addend, rsz) in (init.relocs if init is not None else []):
                if isinstance(tgt, tuple):
                    name = self.label_sym(tgt)
                else:
                    name = tgt.asm_name
                    self.ensure_sym(tgt)
                data[roff:roff + rsz] = (addend & ((1 << (8 * rsz)) - 1)).to_bytes(rsz, 'little')
                sec.relocs.append((off + roff, ARM64_RELOC_UNSIGNED, name, 0, 3 if rsz == 8 else 2, 0))
            sec.data += data
        ob.define(o.asm_name, sec, off, external=not o.is_static, weak=o.weak,
                  private_extern=(o.visibility == 'hidden' and not o.is_static))

    def emit_tls(self, o, size, align):
        ob = self.obj
        init = o.init
        zero = init is None or (not init.relocs and not any(init.data))
        if zero:
            dsec = ob.section('__DATA', '__thread_bss', S_THREAD_LOCAL_ZEROFILL, 0)
            doff = dsec.align_to(align)
            dsec.zsize += max(size, 1)
        else:
            dsec = ob.section('__DATA', '__thread_data', S_THREAD_LOCAL_REGULAR, 0)
            doff = dsec.align_to(align)
            data = bytearray(init.data)
            if len(data) < size:
                data += bytes(size - len(data))
            for (roff, tgt, addend, rsz) in init.relocs:
                name = tgt.asm_name
                data[roff:roff + rsz] = (addend & ((1 << (8 * rsz)) - 1)).to_bytes(rsz, 'little')
                dsec.relocs.append((doff + roff, ARM64_RELOC_UNSIGNED, name, 0, 3 if rsz == 8 else 2, 0))
            dsec.data += data
        initname = o.asm_name + '$tlv$init'
        ob.define(initname, dsec, doff, external=False)
        vsec = ob.section('__DATA', '__thread_vars', S_THREAD_LOCAL_VARIABLES, 3)
        voff = vsec.align_to(8)
        vsec.data += bytes(24)
        vsec.relocs.append((voff, ARM64_RELOC_UNSIGNED, '__tlv_bootstrap', 0, 3, 0))
        ob.sym('__tlv_bootstrap')
        vsec.relocs.append((voff + 16, ARM64_RELOC_UNSIGNED, initname, 0, 3, 0))
        ob.define(o.asm_name, vsec, voff, external=not o.is_static, weak=o.weak,
                  private_extern=(o.visibility == 'hidden' and not o.is_static))

    def is_const_type(self, ty):
        while ty.kind == ARRAY:
            ty = ty.base
        return ty.const

    def ensure_sym(self, o):
        s = self.obj.sym(o.asm_name)
        return s

    def label_sym(self, tgt):
        name = tgt[1]
        fn = tgt[2] if len(tgt) > 2 else None
        return 'ltmp_%s_%s' % (fn.asm_name if fn is not None else '', name)

    # ------------------------------------------------------------------
    # low level emission helpers
    def e(self, w):
        self.fc.code.append(w)

    def pos(self):
        return len(self.fc.code)

    def new_label(self):
        return self.fc.new_label()

    def bind(self, l):
        self.fc.labels[l] = len(self.fc.code)

    def branch(self, l):
        self.fc.fixups.append((len(self.fc.code), l, 'b'))
        self.e(A.b(0))

    def bcond(self, cond, l):
        self.fc.fixups.append((len(self.fc.code), l, 'bc'))
        self.e(A.bcond(cond, 0))

    def cbz(self, r, l, x=True):
        self.fc.fixups.append((len(self.fc.code), l, 'bc'))
        self.e(A.cbz(r, 0, x))

    def cbnz(self, r, l, x=True):
        self.fc.fixups.append((len(self.fc.code), l, 'bc'))
        self.e(A.cbnz(r, 0, x))

    def adr_label(self, r, l):
        self.fc.fixups.append((len(self.fc.code), l, 'adr'))
        self.e(A.adr(r, 0))

    def reloc(self, typ, sym, pcrel, addend=0):
        self.fc.relocs.append((len(self.fc.code) * 4, typ, sym, pcrel, 2, addend))

    def mov_imm(self, rd, v, x=True):
        bits = 64 if x else 32
        mask = (1 << bits) - 1
        v &= mask
        if v == 0:
            self.e(A.movz(rd, 0, 0, x))
            return
        chunks = [(v >> (16 * i)) & 0xffff for i in range(bits // 16)]
        nz = [i for i, c in enumerate(chunks) if c != 0]
        nf = [i for i, c in enumerate(chunks) if c != 0xffff]
        if len(nz) == 1:
            i = nz[0]
            self.e(A.movz(rd, chunks[i], i, x))
            return
        if len(nf) == 1:
            i = nf[0]
            self.e(A.movn(rd, (~chunks[i]) & 0xffff, i, x))
            return
        if len(nf) == 0:
            self.e(A.movn(rd, 0, 0, x))
            return
        enc = A.encode_logical_imm(v, x)
        if enc is not None:
            self.e(A.orr_imm(rd, ZR, enc, x))
            return
        if len(nf) < len(nz):
            first = True
            for i in nf:
                if first:
                    self.e(A.movn(rd, (~chunks[i]) & 0xffff, i, x))
                    first = False
                else:
                    self.e(A.movk(rd, chunks[i], i, x))
            return
        first = True
        for i in nz:
            if first:
                self.e(A.movz(rd, chunks[i], i, x))
                first = False
            else:
                self.e(A.movk(rd, chunks[i], i, x))

    def add_imm(self, rd, rn, imm, x=True):
        """rd = rn + imm (rn/rd may be SP)."""
        if imm == 0:
            if rd != rn:
                if rd == SP or rn == SP:
                    self.e(A.add_imm(rd, rn, 0, x))
                else:
                    self.e(A.mov_reg(rd, rn, x))
            return
        if imm < 0:
            return self.sub_imm(rd, rn, -imm, x)
        if imm < 4096:
            self.e(A.add_imm(rd, rn, imm, x))
        elif imm < (1 << 24) and (rd != SP or True):
            hi = imm >> 12
            lo = imm & 0xfff
            self.e(A.add_imm(rd, rn, hi, x, 1))
            if lo:
                self.e(A.add_imm(rd, rd, lo, x))
        else:
            tmp = S1 if rn != S1 else S0
            self.mov_imm(tmp, imm, True)
            if rn == SP or rd == SP:
                self.e(A.add_ext(rd, rn, tmp, x))
            else:
                self.e(A.add_reg(rd, rn, tmp, x))

    def sub_imm(self, rd, rn, imm, x=True):
        if imm == 0:
            return self.add_imm(rd, rn, 0, x)
        if imm < 0:
            return self.add_imm(rd, rn, -imm, x)
        if imm < 4096:
            self.e(A.sub_imm(rd, rn, imm, x))
        elif imm < (1 << 24):
            hi = imm >> 12
            lo = imm & 0xfff
            self.e(A.sub_imm(rd, rn, hi, x, 1))
            if lo:
                self.e(A.sub_imm(rd, rd, lo, x))
        else:
            tmp = S1 if rn != S1 else S0
            self.mov_imm(tmp, imm, True)
            if rn == SP or rd == SP:
                self.e(A.sub_ext(rd, rn, tmp, x))
            else:
                self.e(A.sub_reg(rd, rn, tmp, x))

    def ldst(self, op, rt, rn, off):
        sz = A.LDST_SIZE[op]
        if -256 <= off <= 255:
            self.e(A.ldst_unscaled(op, rt, rn, off))
        elif off >= 0 and off % sz == 0 and off // sz < 4096:
            self.e(A.ldst_uimm(op, rt, rn, off))
        else:
            tmp = S1 if rn != S1 and rt != S1 else S0
            self.mov_imm(tmp, off, True)
            self.e(A.ldst_reg(op, rt, rn, tmp))

    # ------------------------------------------------------------------
    # register stacks
    def ipush(self):
        n = self.ni
        if n >= len(INT_TEMPS):
            self.error('expression too complex (out of registers)', getattr(self, 'cur_tok', None))
        self.ni = n + 1
        if n + 1 > self.max_ni:
            self.max_ni = n + 1
        return INT_TEMPS[n]

    def ipop(self):
        self.ni -= 1
        return INT_TEMPS[self.ni]

    def itop(self, k=0):
        return INT_TEMPS[self.ni - 1 - k]

    def fpush(self):
        n = self.nf
        if n >= len(FP_TEMPS):
            self.error('expression too complex (out of fp registers)', getattr(self, 'cur_tok', None))
        self.nf = n + 1
        if n + 1 > self.max_nf:
            self.max_nf = n + 1
        return FP_TEMPS[n]

    def fpop(self):
        self.nf -= 1
        return FP_TEMPS[self.nf]

    def ftop(self, k=0):
        return FP_TEMPS[self.nf - 1 - k]

    def pop_val(self, ty):
        if ty.kind == VOID:
            return
        if is_fp(ty):
            self.fpop()
        else:
            self.ipop()

    # ------------------------------------------------------------------
    # frame
    def alloc_slot(self, size, align=8):
        align = max(align, 1)
        self.frame_size = (self.frame_size + size + align - 1) // align * align
        return -self.frame_size

    def gen_function(self, fn):
        self.fn = fn
        self.fc = FuncCode()
        self.ni = 0
        self.nf = 0
        self.max_ni = 0
        self.max_nf = 0
        self.frame_size = 0
        self.max_out = 0
        self.spill_slots = {}
        self.fspill_slots = {}
        self.break_labels = []
        self.cont_labels = []
        self.user_labels = {}
        self.alloca_fixups = []
        self.cleanups = [[]]
        self.block_path = []
        self.label_paths = {}
        if fn.labels is not None and fn.labels.get('__has_cleanup__'):
            self.collect_label_paths(fn.body, [])
        self.vla_stack = []
        self.base_sp_fixups = []
        self.vla_restore = fn.has_vla and not fn.calls_alloca
        self.ret_label = self.new_label()
        self.struct_ret_slot = None
        self.va_off = 0
        # locals
        for o in fn.locals:
            if o.is_param:
                continue
            if o.has_vla:
                o.offset = self.alloc_slot(8, 8)
            else:
                sz = max(o.ty.size, 1)
                if o.ty.kind == ARRAY and o.ty.len is None:
                    sz = 1
                al = max(o.align, o.ty.align)
                if al > 16:
                    # over-aligned locals: allocate extra and align dynamically not supported; cap
                    al = 16
                o.offset = self.alloc_slot(sz, al)
        # params
        self.param_setup = []
        self.plan_params(fn)
        body_start = self.pos()
        self.gen_stmt(fn.body)
        if fn.name == 'main' and fn.ty.ret.kind == INT:
            self.e(A.movz(0, 0, 0, False))
        self.bind(self.ret_label)
        body = self.fc.code
        # build prologue / epilogue
        nsave_i = min(self.max_ni, N_CALLEE_INT)
        nsave_f = min(self.max_nf, N_CALLEE_FP)
        if fn.has_setjmp:
            nsave_i = N_CALLEE_INT
            nsave_f = N_CALLEE_FP
        save_regs = [('x', INT_TEMPS[i]) for i in range(nsave_i)] + [('d', FP_TEMPS[i]) for i in range(nsave_f)]
        save_base = self.alloc_slot(8 * len(save_regs), 16) if save_regs else 0
        outgoing = (self.max_out + 15) // 16 * 16
        total = (self.frame_size + 15) // 16 * 16 + outgoing
        # epilogue
        epi = []
        self.fc.code = epi
        self.emit_restore(save_regs, save_base)
        self.e(A.mov_sp(SP, FP))
        self.e(A.ldp(FP, LR, SP, 16, 'post'))
        self.e(A.ret())
        # prologue
        pro = []
        self.fc.code = pro
        self.e(A.stp(FP, LR, SP, -16, 'pre'))
        self.e(A.mov_sp(FP, SP))
        if total:
            self.sub_imm(SP, SP, total)
        self.emit_save(save_regs, save_base)
        prologue = pro
        # final code
        plen = len(prologue)
        code = prologue + body + epi
        fc = self.fc
        fc.code = code
        # shift labels and fixups by prologue length
        labels = [(l + plen) if l is not None else None for l in fc.labels]
        for (p_, l, kind) in fc.fixups:
            p2 = p_ + plen
            tgt = labels[l]
            if tgt is None:
                self.error('internal: unbound label in %s' % fn.name)
            off = (tgt - p2) * 4
            w = code[p2]
            if kind == 'b':
                code[p2] = (w & 0xfc000000) | ((off >> 2) & 0x3ffffff)
            elif kind == 'bc':
                code[p2] = (w & 0xff00001f) | (((off >> 2) & 0x7ffff) << 5)
            elif kind == 'adr':
                off &= 0x1fffff
                code[p2] = (w & 0x9f00001f) | ((off & 3) << 29) | ((off >> 2) << 5)
        for p_ in self.base_sp_fixups:
            p2 = p_ + plen
            code[p2] = A.sub_imm(SP, FP, (total + 16 - 16) >> 12, True, 1)
            code[p2 + 1] = A.sub_imm(SP, SP, (total) & 0xfff, True)
        for p_ in self.alloca_fixups:
            p2 = p_ + plen
            if outgoing > 4095:
                self.error('outgoing argument area too large with alloca')
            code[p2] = A.add_imm(code[p2] & 0x1f, SP, outgoing)
        # jump tables: appended after the function code
        tables_out = []
        for (tlabel, entries) in fc.tables:
            tpos = len(code)
            labels[tlabel] = tpos
            for ent in entries:
                code.append(((labels[ent] - tpos) * 4) & 0xffffffff)
            tables_out.append(tpos)
        # patch adr to tables (they were recorded as fixups with kind 'adrt')
        for (p_, l) in getattr(fc, 'table_adrs', []):
            p2 = p_ + plen
            off = (labels[l] - p2) * 4
            off &= 0x1fffff
            w = code[p2]
            code[p2] = (w & 0x9f00001f) | ((off & 3) << 29) | ((off >> 2) << 5)
        # place in text section
        text = self.obj.text
        base = text.align_to(4)
        text.data += b''.join(_struct.pack('<I', w & 0xffffffff) for w in code)
        kind = self.func_emitted_kind(fn)
        self.obj.define(fn.asm_name, text, base, external=(kind == 'global'), weak=fn.weak,
                        private_extern=(fn.visibility == 'hidden' and kind == 'global'))
        for (off, typ, sym, pcrel, length, addend) in fc.relocs:
            text.relocs.append((base + off + plen * 4, typ, sym, pcrel, length, addend))
        if fn.labels and fn.labels.get('__addr_taken__'):
            for name, lbl in self.user_labels.items():
                fc.label_syms[name] = (lbl, 'ltmp_%s_%s' % (fn.asm_name, name))
        for name, (lbl, symname) in fc.label_syms.items():
            if labels[lbl] is not None:
                self.obj.define(symname, text, base + labels[lbl] * 4, external=False)
        self.emitted_funcs.append(fn)
        self.fn = None

    def emit_save(self, regs, base):
        # regs saved at [x29 + base + 8*i]
        if not regs:
            return
        if base < -512 + 8 * len(regs):
            self.sub_imm(S0, FP, -base)
            rb, off = S0, 0
        else:
            rb, off = FP, base
        i = 0
        while i < len(regs):
            k, r = regs[i]
            if i + 1 < len(regs) and regs[i + 1][0] == k:
                self.e(A.stp(r, regs[i + 1][1], rb, off + 8 * i, 'off', fp=(k == 'd')))
                i += 2
            else:
                self.ldst('strx' if k == 'x' else 'strd', r, rb, off + 8 * i)
                i += 1

    def emit_restore(self, regs, base):
        if not regs:
            return
        if base < -512 + 8 * len(regs):
            self.sub_imm(S0, FP, -base)
            rb, off = S0, 0
        else:
            rb, off = FP, base
        i = 0
        while i < len(regs):
            k, r = regs[i]
            if i + 1 < len(regs) and regs[i + 1][0] == k:
                self.e(A.ldp(r, regs[i + 1][1], rb, off + 8 * i, 'off', fp=(k == 'd')))
                i += 2
            else:
                self.ldst('ldrx' if k == 'x' else 'ldrd', r, rb, off + 8 * i)
                i += 1

    # ------------------------------------------------------------------
    # calling convention
    def classify(self, types, variadic_from=None, ret=None):
        """Classify argument types. Returns list of ArgPlan and stack size."""
        ngrn = 0
        nsrn = 0
        nsaa = 0
        plans = []
        for i, ty in enumerate(types):
            pl = ArgPlan()
            pl.ty = ty
            pl.hfa = None
            pl.byref_slot = None
            pl.size = ty.size
            variadic = variadic_from is not None and i >= variadic_from
            if variadic:
                if ty.kind in (STRUCT, UNION) and ty.size > 16:
                    pl.kind = 'stack_ref'
                    nsaa = (nsaa + 7) // 8 * 8
                    pl.stack_off = nsaa
                    nsaa += 8
                elif ty.kind in (STRUCT, UNION):
                    pl.kind = 'stack_agg'
                    nsaa = (nsaa + 7) // 8 * 8
                    pl.stack_off = nsaa
                    nsaa += (ty.size + 7) // 8 * 8
                else:
                    pl.kind = 'stack'
                    nsaa = (nsaa + 7) // 8 * 8
                    pl.stack_off = nsaa
                    nsaa += 8
                    pl.size = 8 if not is_fp(ty) else 8
                plans.append(pl)
                continue
            if ty.kind == ARRAY and ty.vector:
                if ty.size in (8, 16):
                    if nsrn < 8:
                        pl.kind = 'vec'
                        pl.regs = [nsrn]
                        nsrn += 1
                    else:
                        pl.kind = 'stack_agg'
                        nsaa = (nsaa + ty.size - 1) // ty.size * ty.size
                        pl.stack_off = nsaa
                        nsaa += ty.size
                else:
                    if ngrn < 8:
                        pl.kind = 'ref'
                        pl.regs = [ngrn]
                        ngrn += 1
                    else:
                        pl.kind = 'stack_ref'
                        nsaa = (nsaa + 7) // 8 * 8
                        pl.stack_off = nsaa
                        nsaa += 8
                plans.append(pl)
                continue
            if is_fp(ty):
                if nsrn < 8:
                    pl.kind = 'f'
                    pl.regs = [nsrn]
                    nsrn += 1
                else:
                    pl.kind = 'stack'
                    a = ty.size
                    nsaa = (nsaa + a - 1) // a * a
                    pl.stack_off = nsaa
                    nsaa += ty.size
                plans.append(pl)
                continue
            if ty.kind in (STRUCT, UNION) or ty.complex:
                h = is_hfa(ty) if not ty.complex else ((DOUBLE if ty.kind != FLOAT else FLOAT), 2)
                if h is not None:
                    bk, n = h
                    pl.hfa = h
                    if nsrn + n <= 8:
                        pl.kind = 'hfa'
                        pl.regs = list(range(nsrn, nsrn + n))
                        nsrn += n
                    else:
                        nsrn = 8
                        pl.kind = 'stack_agg'
                        a = max(8, ty.align)
                        nsaa = (nsaa + a - 1) // a * a
                        pl.stack_off = nsaa
                        nsaa += (ty.size + 7) // 8 * 8
                    plans.append(pl)
                    continue
                if ty.size > 16:
                    # passed by reference
                    if ngrn < 8:
                        pl.kind = 'ref'
                        pl.regs = [ngrn]
                        ngrn += 1
                    else:
                        pl.kind = 'stack_ref'
                        nsaa = (nsaa + 7) // 8 * 8
                        pl.stack_off = nsaa
                        nsaa += 8
                    plans.append(pl)
                    continue
                n = (ty.size + 7) // 8
                if ty.align == 16 and ngrn % 2:
                    ngrn += 1
                if ngrn + n <= 8:
                    pl.kind = 'agg'
                    pl.regs = list(range(ngrn, ngrn + n))
                    ngrn += n
                else:
                    ngrn = 8
                    pl.kind = 'stack_agg'
                    a = max(8, ty.align)
                    nsaa = (nsaa + a - 1) // a * a
                    pl.stack_off = nsaa
                    nsaa += (ty.size + 7) // 8 * 8
                plans.append(pl)
                continue
            if ty.size == 16:
                # __int128
                if ngrn % 2:
                    ngrn += 1
                if ngrn + 2 <= 8:
                    pl.kind = 'agg'
                    pl.regs = [ngrn, ngrn + 1]
                    ngrn += 2
                else:
                    ngrn = 8
                    pl.kind = 'stack_agg'
                    nsaa = (nsaa + 15) // 16 * 16
                    pl.stack_off = nsaa
                    nsaa += 16
                plans.append(pl)
                continue
            if ngrn < 8:
                pl.kind = 'x'
                pl.regs = [ngrn]
                ngrn += 1
            else:
                pl.kind = 'stack'
                a = max(ty.size, 1)
                nsaa = (nsaa + a - 1) // a * a
                pl.stack_off = nsaa
                nsaa += ty.size
            plans.append(pl)
        return plans, (nsaa + 7) // 8 * 8

    def plan_params(self, fn):
        fty = fn.ty
        types = []
        for po in fn.params:
            types.append(po.packed_param or po.ty)
        plans, stack_size = self.classify(types)
        self.va_off = stack_size
        rt = fty.ret
        setup = self
        if (rt.kind in (STRUCT, UNION) or (rt.kind == ARRAY and rt.vector)) and rt.size > 16 and is_hfa(rt) is None:
            slot = self.alloc_slot(8, 8)
            self.struct_ret_slot = slot
            setup._now(lambda slot=slot: self.ldst('strx', S2, FP, slot))
        for po, pl in zip(fn.params, plans):
            ty = po.ty
            k = pl.kind
            if k in ('stack', 'stack_agg'):
                if po.packed_param is not None:
                    # K&R promoted param: convert in place
                    po.offset = self.alloc_slot(max(ty.size, 1), max(ty.align, 1))
                    setup._now(lambda po=po, pl=pl: self._kr_stack_param(po, pl))
                else:
                    po.offset = 16 + pl.stack_off
                continue
            sz = ty.size
            po.offset = self.alloc_slot(max((sz + 7) // 8 * 8, 8), max(ty.align, 8))
            if k == 'x':
                if po.packed_param is not None and ty.kind == FLOAT:
                    pass
                setup._now(lambda po=po, r=pl.regs[0]: self.ldst(store_op(po.ty), r, FP, po.offset))
            elif k == 'f':
                if po.packed_param is not None and ty.kind == FLOAT:
                    setup._now(lambda po=po, r=pl.regs[0]: (self.e(A.fcvt_ds(r, r)), self.ldst('strs', r, FP, po.offset)))
                else:
                    setup._now(lambda po=po, r=pl.regs[0]: self.ldst(store_op(po.ty), r, FP, po.offset))
            elif k == 'vec':
                setup._now(lambda po=po, r=pl.regs[0]: self.ldst('strd' if po.ty.size == 8 else 'strq', r, FP, po.offset))
            elif k == 'hfa':
                bk, n = pl.hfa
                es = 4 if bk == FLOAT else 8
                setup._now(lambda po=po, regs=pl.regs, es=es: [self.ldst('strs' if es == 4 else 'strd', r, FP, po.offset + i * es) for i, r in enumerate(regs)])
            elif k == 'agg':
                setup._now(lambda po=po, regs=pl.regs: [self.ldst('strx', r, FP, po.offset + i * 8) for i, r in enumerate(regs)])
            elif k == 'ref':
                setup._now(lambda po=po, r=pl.regs[0]: self._copy_in_param(po, r))
            elif k == 'stack_ref':
                setup._now(lambda po=po, pl=pl: (self.ldst('ldrx', S2, FP, 16 + pl.stack_off), self._copy_in_param(po, S2)))

    def _now(self, f):
        f()

    def _kr_stack_param(self, po, pl):
        src = 16 + pl.stack_off
        if po.packed_param.kind == DOUBLE:
            self.ldst('ldrd', 16, FP, src)
            self.e(A.fcvt_ds(16, 16))
            self.ldst('strs', 16, FP, po.offset)
        else:
            self.ldst('ldrw', S0, FP, src)
            self.ldst(store_op(po.ty), S0, FP, po.offset)

    def _copy_in_param(self, po, r):
        # copy struct of po.ty.size from [r] to local slot
        self.sub_imm(S3, FP, -po.offset) if po.offset < 0 else self.add_imm(S3, FP, po.offset)
        if r != S2:
            self.e(A.mov_reg(S2, r))
        self.copy_mem(S3, S2, po.ty.size)

    # ------------------------------------------------------------------
    # memory copy / zero helpers (clobber S0, S1; dst/src regs preserved)
    def copy_mem(self, dst, src, size):
        if size <= 0:
            return
        if size <= 128:
            off = 0
            while size - off >= 16:
                self.e(A.ldp(S0, S1, src, off))
                self.e(A.stp(S0, S1, dst, off))
                off += 16
            for (n, lop, sop) in ((8, 'ldrx', 'strx'), (4, 'ldrw', 'strw'), (2, 'ldrh', 'strh'), (1, 'ldrb', 'strb')):
                while size - off >= n:
                    self.ldst(lop, S0, src, off)
                    self.ldst(sop, S0, dst, off)
                    off += n
            return
        # loop: use S1 as counter (via x30 as data) - copy 8-byte words
        words = size // 8
        self.e(A.mov_reg(S2, src))
        self.e(A.mov_reg(S3, dst))
        self.mov_imm(S1, words)
        loop = self.new_label()
        self.bind(loop)
        self.e(A.ldst_post('ldrx', S0, S2, 8))
        self.e(A.ldst_post('strx', S0, S3, 8))
        self.e(A.subs_imm(S1, S1, 1))
        self.bcond(A.NE, loop)
        rem = size - words * 8
        off = 0
        for (n, lop, sop) in ((4, 'ldrw', 'strw'), (2, 'ldrh', 'strh'), (1, 'ldrb', 'strb')):
            while rem - off >= n:
                self.ldst(lop, S0, S2, off)
                self.ldst(sop, S0, S3, off)
                off += n

    def zero_mem(self, dst, size):
        if size <= 0:
            return
        if size <= 256:
            off = 0
            while size - off >= 16:
                self.e(A.stp(ZR, ZR, dst, off))
                off += 16
            for (n, sop) in ((8, 'strx'), (4, 'strw'), (2, 'strh'), (1, 'strb')):
                while size - off >= n:
                    self.ldst(sop, ZR, dst, off)
                    off += n
            return
        words = size // 16
        self.e(A.mov_reg(S2, dst))
        self.mov_imm(S1, words)
        loop = self.new_label()
        self.bind(loop)
        self.e(A.stp(ZR, ZR, S2, 16, 'post'))
        self.e(A.subs_imm(S1, S1, 1))
        self.bcond(A.NE, loop)
        rem = size - words * 16
        off = 0
        for (n, sop) in ((8, 'strx'), (4, 'strw'), (2, 'strh'), (1, 'strb')):
            while rem - off >= n:
                self.ldst(sop, ZR, S2, off)
                off += n

    def zero_mem_dyn(self, dst, sizereg):
        # zero sizereg bytes at dst (byte loop)
        l = self.new_label()
        end = self.new_label()
        self.e(A.mov_reg(S2, dst))
        self.e(A.mov_reg(S1, sizereg))
        self.bind(l)
        self.cbz(S1, end)
        self.e(A.ldst_post('strb', ZR, S2, 1))
        self.e(A.sub_imm(S1, S1, 1))
        self.branch(l)
        self.bind(end)

    # ------------------------------------------------------------------
    # addresses of objects
    def global_addr(self, rd, o, addend=0):
        self.ref(o) if (o.is_func or o.is_def or o.tentative) else None
        sym = o.asm_name
        self.ensure_sym(o)
        if o.is_tls:
            # thread-local: call the TLV getter
            self.reloc(ARM64_RELOC_TLVP_LOAD_PAGE21, sym, 1)
            self.e(A.adrp(0))
            self.reloc(ARM64_RELOC_TLVP_LOAD_PAGEOFF12, sym, 0)
            self.e(A.ldst_uimm('ldrx', 0, 0, 0))
            self.e(A.ldst_uimm('ldrx', S0, 0, 0))
            self.e(A.blr(S0))
            if rd != 0:
                self.e(A.mov_reg(rd, 0))
            if addend:
                self.add_imm(rd, rd, addend)
            return
        if self.is_defined_here(o) and not o.weak:
            self.reloc(ARM64_RELOC_PAGE21, sym, 1, addend)
            self.e(A.adrp(rd))
            self.reloc(ARM64_RELOC_PAGEOFF12, sym, 0, addend)
            self.e(A.add_imm(rd, rd, 0))
        else:
            self.reloc(ARM64_RELOC_GOT_LOAD_PAGE21, sym, 1)
            self.e(A.adrp(rd))
            self.reloc(ARM64_RELOC_GOT_LOAD_PAGEOFF12, sym, 0)
            self.e(A.ldst_uimm('ldrx', rd, rd, 0))
            if addend:
                self.add_imm(rd, rd, addend)

    def local_addr(self, rd, o):
        if o.has_vla:
            self.ldst('ldrx', rd, FP, o.offset)
            return
        self.add_imm(rd, FP, o.offset)

    # ------------------------------------------------------------------
    # spilling of caller-saved temporaries around calls
    def spill_live(self, ni, nf):
        saved = []
        for i in range(N_CALLEE_INT, ni):
            slot = self.spill_slots.get(i)
            if slot is None:
                slot = self.spill_slots[i] = self.alloc_slot(8, 8)
            self.ldst('strx', INT_TEMPS[i], FP, slot)
            saved.append(('x', INT_TEMPS[i], slot))
        for i in range(N_CALLEE_FP, nf):
            slot = self.fspill_slots.get(i)
            if slot is None:
                slot = self.fspill_slots[i] = self.alloc_slot(8, 8)
            self.ldst('strd', FP_TEMPS[i], FP, slot)
            saved.append(('d', FP_TEMPS[i], slot))
        return saved

    def restore_live(self, saved):
        for k, r, slot in saved:
            self.ldst('ldrx' if k == 'x' else 'ldrd', r, FP, slot)

    # ------------------------------------------------------------------
    # statements
    def gen_stmt(self, n):
        k = n.kind
        if n.tok is not None:
            self.cur_tok = n.tok
        m = getattr(self, 's_' + k, None)
        if m is None:
            self.error('internal: unknown statement kind %s' % k, n.tok)
        m(n)

    def s_block(self, n):
        vla = any(s.kind == 'vla_alloc' for s in n.lst)
        slot = None
        vdepth = len(self.vla_stack)
        if vla:
            slot = self.alloc_slot(8, 8)
            self.e(A.mov_sp(S0, SP))
            self.ldst('strx', S0, FP, slot)
        self.cleanups.append([])
        self.block_path.append(id(n))
        for s in n.lst:
            self.gen_stmt(s)
        self.block_path.pop()
        cl = self.cleanups.pop()
        self.emit_cleanups(cl)
        if vla:
            self.ldst('ldrx', S0, FP, slot)
            self.e(A.mov_sp(SP, S0))
        del self.vla_stack[vdepth:]

    def bind_jump_target(self, l):
        self.bind(l)
        if self.vla_restore:
            if self.vla_stack:
                self.ldst('ldrx', S0, FP, self.vla_stack[-1])
                self.e(A.mov_sp(SP, S0))
            else:
                self.base_sp_fixups.append(self.pos())
                self.e(A.NOP)
                self.e(A.NOP)

    def collect_label_paths(self, n, path):
        if n is None or not isinstance(n, Node):
            return
        k = n.kind
        if k == 'label':
            self.label_paths[n.val] = tuple(path)
        if k in ('block', 'for', 'stmtexpr'):
            path = path + [id(n)]
        for ch in (n.a, n.b, n.c, n.d):
            if isinstance(ch, Node):
                self.collect_label_paths(ch, path)
        if n.lst and k not in ('call', 'switch'):
            for ch in n.lst:
                if isinstance(ch, Node):
                    self.collect_label_paths(ch, path)
        if k == 'call' and n.lst:
            for ch in n.lst:
                self.collect_label_paths(ch, path)
        if k == 'switch':
            pass

    def emit_cleanups(self, cl):
        for (o, fn) in reversed(cl):
            call = Node('call', ty_void, a=Node('addr', pointer_to(fn.ty), a=Node('var', fn.ty, val=fn)),
                        lst=[Node('addr', pointer_to(o.ty), a=Node('var', o.ty, val=o))], val=fn.ty)
            self.gen_expr(call)

    def s_cleanup_reg(self, n):
        self.cleanups[-1].append(n.val)

    def s_expr(self, n):
        e = n.a
        self.gen_expr(e)
        self.pop_val(e.ty)

    def s_memzero(self, n):
        o = n.val
        r = self.ipush()
        self.local_addr(r, o)
        if n.a is not None:
            self.gen_expr(n.a)
            sz = self.itop()
            self.zero_mem_dyn(r, sz)
            self.ipop()
        else:
            self.zero_mem(r, o.ty.size)
        self.ipop()

    def s_vla_alloc(self, n):
        o = n.val
        self.gen_expr(n.a)
        r = self.itop()
        self.e(A.add_imm(r, r, 15))
        self.e(A.and_imm(r, r, A.encode_logical_imm(~15 & 0xffffffffffffffff)))
        self.e(A.sub_ext(SP, SP, r))
        self.alloca_fixups.append(self.pos())
        self.e(A.add_imm(r, SP, 0))
        self.ldst('strx', r, FP, o.offset)
        self.ipop()
        if self.vla_restore:
            spslot = self.alloc_slot(8, 8)
            self.e(A.mov_sp(S0, SP))
            self.ldst('strx', S0, FP, spslot)
            self.vla_stack.append(spslot)

    def s_if(self, n):
        els = self.new_label()
        self.gen_cond(n.a, els, False)
        self.gen_stmt(n.b)
        if n.c is not None:
            end = self.new_label()
            self.branch(end)
            self.bind(els)
            self.gen_stmt(n.c)
            self.bind(end)
        else:
            self.bind(els)

    def s_while(self, n):
        top = self.new_label()
        end = self.new_label()
        cont = self.new_label()
        self.branch(cont)
        self.bind_jump_target(top)
        self.break_labels.append((end, len(self.cleanups)))
        self.cont_labels.append((cont, len(self.cleanups)))
        self.gen_stmt(n.b)
        self.break_labels.pop()
        self.cont_labels.pop()
        self.bind_jump_target(cont)
        self.gen_cond(n.a, top, True)
        self.bind(end)

    def s_do(self, n):
        top = self.new_label()
        end = self.new_label()
        cont = self.new_label()
        self.bind_jump_target(top)
        self.break_labels.append((end, len(self.cleanups)))
        self.cont_labels.append((cont, len(self.cleanups)))
        self.gen_stmt(n.b)
        self.break_labels.pop()
        self.cont_labels.pop()
        self.bind_jump_target(cont)
        self.gen_cond(n.a, top, True)
        self.bind(end)

    def s_for(self, n):
        self.cleanups.append([])
        self.block_path.append(id(n))
        if n.a is not None:
            if n.a.kind == 'block':
                for st in n.a.lst:
                    self.gen_stmt(st)
            else:
                self.gen_stmt(n.a)
        top = self.new_label()
        end = self.new_label()
        cont = self.new_label()
        cond = self.new_label()
        if n.b is not None:
            self.branch(cond)
        self.bind_jump_target(top)
        self.break_labels.append((end, len(self.cleanups)))
        self.cont_labels.append((cont, len(self.cleanups)))
        self.gen_stmt(n.d)
        self.break_labels.pop()
        self.cont_labels.pop()
        self.bind_jump_target(cont)
        if n.c is not None:
            self.gen_expr(n.c)
            self.pop_val(n.c.ty)
        self.bind(cond)
        if n.b is not None:
            self.gen_cond(n.b, top, True)
        else:
            self.branch(top)
        self.bind(end)
        self.block_path.pop()
        cl = self.cleanups.pop()
        self.emit_cleanups(cl)

    def run_cleanups_to(self, depth):
        for i in range(len(self.cleanups) - 1, depth - 1, -1):
            self.emit_cleanups(self.cleanups[i])

    def s_break(self, n):
        if not self.break_labels:
            self.error("'break' statement not in loop or switch statement", n.tok)
        l, d = self.break_labels[-1]
        self.run_cleanups_to(d)
        self.branch(l)

    def s_continue(self, n):
        if not self.cont_labels:
            self.error("'continue' statement not in loop statement", n.tok)
        l, d = self.cont_labels[-1]
        self.run_cleanups_to(d)
        self.branch(l)

    def user_label(self, name):
        l = self.user_labels.get(name)
        if l is None:
            l = self.user_labels[name] = self.new_label()
        return l

    def s_goto(self, n):
        if self.label_paths:
            tgt = self.label_paths.get(n.val, ())
            cur = self.block_path
            k = 0
            while k < len(cur) and k < len(tgt) and cur[k] == tgt[k]:
                k += 1
            for i in range(len(cur) - 1, k - 1, -1):
                self.emit_cleanups(self.cleanups[i + 1])
        self.branch(self.user_label(n.val))

    def s_label(self, n):
        self.bind_jump_target(self.user_label(n.val))
        self.gen_stmt(n.a)

    def s_goto_ind(self, n):
        self.gen_expr(n.a)
        r = self.ipop()
        self.e(A.br(r))

    def s_return(self, n):
        e = n.a
        if e is not None:
            ty = e.ty
            self.gen_expr(e)
            if ty.kind == VOID:
                pass
            elif is_fp(ty):
                r = self.fpop()
                self.e(A.fmov(0, r, is_dbl(ty)))
            elif ty.kind in (STRUCT, UNION) or ty.complex or ty.kind == INT128 or (ty.kind == ARRAY and ty.vector):
                r = self.ipop()
                self.return_struct(r, ty)
            else:
                r = self.ipop()
                self.e(A.mov_reg(0, r, ty.size == 8))
        if any(self.cleanups):
            # preserve return value registers around cleanups
            slot = self.alloc_slot(48, 16)
            self.add_imm(S0, FP, slot)
            self.e(A.stp(0, 1, S0, 0))
            self.e(A.stp(0, 1, S0, 16, 'off', fp=True))
            self.e(A.stp(2, 3, S0, 32, 'off', fp=True))
            self.run_cleanups_to(0)
            self.add_imm(S0, FP, slot)
            self.e(A.ldp(0, 1, S0, 0))
            self.e(A.ldp(0, 1, S0, 16, 'off', fp=True))
            self.e(A.ldp(2, 3, S0, 32, 'off', fp=True))
        self.branch(self.ret_label)

    def return_struct(self, r, ty):
        if ty.kind == ARRAY and ty.vector:
            if ty.size in (8, 16):
                self.ldst('ldrd' if ty.size == 8 else 'ldrq', 0, r, 0)
                return
        h = is_hfa(ty)
        if h is not None:
            bk, cnt = h
            es = 4 if bk == FLOAT else 8
            for i in range(cnt):
                self.ldst('ldrs' if es == 4 else 'ldrd', i, r, i * es)
            return
        if ty.size > 16:
            self.ldst('ldrx', S3, FP, self.struct_ret_slot)
            self.copy_mem(S3, r, ty.size)
            self.e(A.mov_reg(0, S3))
            return
        self.load_struct_regs(r, ty.size, [0, 1])

    def load_struct_regs(self, r, size, regs):
        """Load size bytes (<=16) from [r] into integer registers regs."""
        off = 0
        i = 0
        while off < size:
            n = min(8, size - off)
            rd = regs[i]
            self.load_partial(rd, r, off, n)
            off += 8
            i += 1

    def load_partial(self, rd, r, off, n):
        if n == 8:
            self.ldst('ldrx', rd, r, off)
        elif n == 4:
            self.ldst('ldrw', rd, r, off)
        elif n == 2:
            self.ldst('ldrh', rd, r, off)
        elif n == 1:
            self.ldst('ldrb', rd, r, off)
        else:
            # assemble from bytes
            self.ldst('ldrb', rd, r, off)
            for j in range(1, n):
                self.ldst('ldrb', S1, r, off + j)
                self.e(A.orr_reg(rd, rd, S1, True, 0, 8 * j))

    def store_partial(self, rs, r, off, n):
        if n == 8:
            self.ldst('strx', rs, r, off)
        elif n == 4:
            self.ldst('strw', rs, r, off)
        elif n == 2:
            self.ldst('strh', rs, r, off)
        elif n == 1:
            self.ldst('strb', rs, r, off)
        else:
            self.e(A.mov_reg(S1, rs))
            for j in range(n):
                self.ldst('strb', S1, r, off + j)
                self.e(A.lsr_imm(S1, S1, 8))

    def i128_switch(self, n):
        self.gen_expr(n.a)
        r = self.ipop()
        self.e(A.ldp(S2, S3, r, 0))
        uns = n.a.ty.unsigned
        end = self.new_label()
        M = (1 << 128) - 1

        def load_const(v):
            v &= M
            self.mov_imm(S0, v & 0xffffffffffffffff)
            self.mov_imm(S1, v >> 64)
        for c in n.lst:
            l = self.new_label()
            c.d = l
            lo, hi = c.val
            if hi - lo < 16:
                for v in range(lo, hi + 1):
                    load_const(v)
                    self.e(A.cmp_reg(S2, S0))
                    self.e(A.ccmp_eq_reg(S3, S1))
                    self.bcond(A.EQ, l)
            else:
                skip = self.new_label()
                load_const(lo)
                self.e(A.cmp_reg(S2, S0))
                self.e(A.sbcs(ZR, S3, S1))
                self.bcond(A.LO if uns else A.LT, skip)
                load_const(hi)
                self.e(A.cmp_reg(S0, S2))
                self.e(A.sbcs(ZR, S1, S3))
                self.bcond(A.HS if uns else A.GE, l)
                self.bind(skip)
        dflt = end
        if n.val is not None:
            dflt = self.new_label()
            n.val.d = dflt
        self.branch(dflt)
        self.break_labels.append((end, len(self.cleanups)))
        self.gen_stmt(n.b)
        self.break_labels.pop()
        self.bind(end)

    def s_switch(self, n):
        if n.a.ty.kind == INT128:
            return self.i128_switch(n)
        self.gen_expr(n.a)
        r = self.itop()
        x = n.a.ty.size == 8
        end = self.new_label()
        cases = []
        for c in n.lst:
            l = self.new_label()
            c.d = l
            cases.append((c.val[0], c.val[1], l))
        dflt = end
        if n.val is not None:
            dflt = self.new_label()
            n.val.d = dflt
        self.ipop()
        self.gen_switch_dispatch(r, x, cases, dflt, n.a.ty.unsigned)
        self.break_labels.append((end, len(self.cleanups)))
        self.gen_stmt(n.b)
        self.break_labels.pop()
        self.bind(end)

    def gen_switch_dispatch(self, r, x, cases, dflt, unsigned):
        single = [c for c in cases if c[0] == c[1]]
        ranges = [c for c in cases if c[0] != c[1]]
        for lo, hi, l in ranges:
            if lo > hi:
                continue
            self.mov_imm(S0, lo, x)
            self.e(A.sub_reg(S0, r, S0, x))
            self.mov_imm(S1, hi - lo, x)
            self.e(A.cmp_reg(S0, S1, x))
            self.bcond(A.LS, l)
        if not single:
            self.branch(dflt)
            return
        single.sort(key=lambda c: c[0])
        vals = [c[0] for c in single]
        lo, hi = vals[0], vals[-1]
        span = hi - lo + 1
        if len(single) >= 8 and span <= 4 * len(single) + 10 and span < 100000:
            # jump table
            tbl = self.new_label()
            entries = [dflt] * span
            for v, _, l in single:
                entries[v - lo] = l
            self.mov_imm(S0, lo, x)
            self.e(A.sub_reg(S0, r, S0, x))
            self.mov_imm(S1, span - 1, x)
            self.e(A.cmp_reg(S0, S1, x))
            self.bcond(A.HI, dflt)
            if not x:
                self.e(A.uxtw(S0, S0))
            self.fc.table_adrs = getattr(self.fc, 'table_adrs', [])
            self.fc.table_adrs.append((self.pos(), tbl))
            self.e(A.adr(S1, 0))
            self.e(A.ldst_reg('ldrsw', S0, S1, S0, True))
            self.e(A.add_reg(S1, S1, S0))
            self.e(A.br(S1))
            self.fc.tables.append((tbl, entries))
            return
        self.switch_bsearch(r, x, single, dflt, unsigned)

    def switch_bsearch(self, r, x, cases, dflt, unsigned):
        if len(cases) <= 6:
            for v, _, l in cases:
                self.cmp_const(r, v, x)
                self.bcond(A.EQ, l)
            self.branch(dflt)
            return
        mid = len(cases) // 2
        v = cases[mid][0]
        right = self.new_label()
        self.cmp_const(r, v, x)
        self.bcond(A.EQ, cases[mid][2])
        self.bcond(A.HI if unsigned else A.GT, right)
        self.switch_bsearch(r, x, cases[:mid], dflt, unsigned)
        self.bind(right)
        self.switch_bsearch(r, x, cases[mid + 1:], dflt, unsigned)

    def cmp_const(self, r, v, x):
        bits = 64 if x else 32
        v &= (1 << bits) - 1
        neg = (1 << bits) - v
        if v < 4096:
            self.e(A.cmp_imm(r, v, x))
        elif neg < 4096:
            self.e(A.cmn_imm(r, neg, x))
        else:
            self.mov_imm(S0, v, x)
            self.e(A.cmp_reg(r, S0, x))

    def s_case(self, n):
        self.bind(n.d)
        self.gen_stmt(n.a)

    def s_default(self, n):
        self.bind(n.d)
        self.gen_stmt(n.a)

    def s_asm(self, n):
        from .inline_asm import gen_inline_asm
        gen_inline_asm(self, n)

    # ------------------------------------------------------------------
    # conditions
    def gen_cond(self, n, label, when):
        """Branch to label if truth value of n == when."""
        k = n.kind
        if k == 'num':
            if bool(n.val) == when:
                self.branch(label)
            return
        if k == 'not':
            return self.gen_cond(n.a, label, not when)
        if k == 'land':
            if when:
                skip = self.new_label()
                self.gen_cond(n.a, skip, False)
                self.gen_cond(n.b, label, True)
                self.bind(skip)
            else:
                self.gen_cond(n.a, label, False)
                self.gen_cond(n.b, label, False)
            return
        if k == 'lor':
            if when:
                self.gen_cond(n.a, label, True)
                self.gen_cond(n.b, label, True)
            else:
                skip = self.new_label()
                self.gen_cond(n.a, skip, True)
                self.gen_cond(n.b, label, False)
                self.bind(skip)
            return
        if k in ('eq', 'ne', 'lt', 'le'):
            cond = self.gen_compare(n)
            self.bcond(cond if when else A.inv(cond), label)
            return
        if k == 'cast' and n.ty.kind == BOOL:
            return self.gen_cond(n.a, label, when)
        # generic
        ty = n.ty
        self.gen_expr(n)
        if ty.kind == INT128:
            r = self.ipop()
            self.e(A.ldp(S0, S1, r, 0))
            self.e(A.orr_reg(S0, S0, S1))
            if when:
                self.cbnz(S0, label)
            else:
                self.cbz(S0, label)
            return
        if is_fp(ty):
            r = self.fpop()
            self.e(A.fcmp_zero(r, is_dbl(ty)))
            self.bcond(A.NE if when else A.EQ, label)
        else:
            r = self.ipop()
            x = ty.size == 8 or ty.kind in (PTR, ARRAY, FUNC)
            if when:
                self.cbnz(r, label, x)
            else:
                self.cbz(r, label, x)

    def gen_compare(self, n):
        """Emit comparison; returns condition code for 'true'."""
        a, b = n.a, n.b
        ty = a.ty
        if ty.kind == INT128:
            return self.i128_compare(n)
        k = n.kind
        if is_fp(ty):
            self.gen_expr(a)
            if b.kind == 'num' and b.val == 0 and str(b.val)[0] != '-':
                ra = self.fpop()
                self.e(A.fcmp_zero(ra, is_dbl(ty)))
            else:
                self.gen_expr(b)
                rb = self.fpop()
                ra = self.fpop()
                self.e(A.fcmp(ra, rb, is_dbl(ty)))
            return {'eq': A.EQ, 'ne': A.NE, 'lt': A.MI, 'le': A.LS}[k]
        x = ty.size == 8 or ty.kind in (PTR,)
        uns = ty.unsigned or ty.kind == PTR
        self.gen_expr(a)
        if b.kind == 'num' and not isinstance(b.val, float):
            ra = self.itop()
            self.cmp_const(ra, b.val, x)
            self.ipop()
        else:
            self.gen_expr(b)
            rb = self.ipop()
            ra = self.ipop()
            self.e(A.cmp_reg(ra, rb, x))
        if k == 'eq':
            return A.EQ
        if k == 'ne':
            return A.NE
        if k == 'lt':
            return A.LO if uns else A.LT
        return A.LS if uns else A.LE

    # ------------------------------------------------------------------
    # expressions
    def gen_expr(self, n):
        m = getattr(self, 'e_' + n.kind, None)
        if m is None:
            self.error('internal: unknown expression kind %s' % n.kind, n.tok)
        m(n)

    def e_num(self, n):
        ty = n.ty
        if is_fp(ty):
            r = self.fpush()
            v = n.val
            if ty.kind == FLOAT:
                bits = _struct.unpack('<I', _struct.pack('<f', v))[0]
                if bits == 0:
                    self.e(A.fmov_from_gp(r, ZR, False))
                else:
                    self.mov_imm(S0, bits, False)
                    self.e(A.fmov_from_gp(r, S0, False))
            else:
                bits = _struct.unpack('<Q', _struct.pack('<d', v))[0]
                if bits == 0:
                    self.e(A.fmov_from_gp(r, ZR, True))
                else:
                    self.mov_imm(S0, bits, True)
                    self.e(A.fmov_from_gp(r, S0, True))
            return
        if ty.kind == VOID:
            return
        r = self.ipush()
        v = n.val
        if isinstance(v, float):
            v = int(v)
        if ty.kind == INT128:
            v &= (1 << 128) - 1
            self.mov_imm(S0, v & 0xffffffffffffffff)
            self.mov_imm(S1, v >> 64)
            self.i128_store_pair(S0, S1, r)
            return
        self.mov_imm(r, v, ty.size == 8)

    def e_var(self, n):
        o = n.val
        ty = n.ty
        if ty.kind in (ARRAY, FUNC, STRUCT, UNION) or ty.complex or ty.kind == INT128:
            r = self.ipush()
            self.var_addr(r, o)
            return
        if o.is_local:
            if is_fp(ty):
                r = self.fpush()
            else:
                r = self.ipush()
            self.ldst(load_op(ty), r, FP, o.offset)
            return
        if is_fp(ty):
            r = self.fpush()
            self.global_addr(S0, o)
            self.ldst(load_op(ty), r, S0, 0)
            return
        r = self.ipush()
        self.global_addr(r, o)
        self.ldst(load_op(ty), r, r, 0)

    def var_addr(self, r, o):
        if o.is_local:
            self.local_addr(r, o)
        else:
            self.global_addr(r, o)

    def gen_addr(self, n):
        k = n.kind
        if k == 'var':
            r = self.ipush()
            self.var_addr(r, n.val)
            return
        if k == 'deref':
            self.gen_expr(n.a)
            return
        if k == 'member':
            m = n.val
            self.gen_struct_addr(n.a)
            if m.offset:
                r = self.itop()
                self.add_imm(r, r, m.offset)
            return
        if k == 'complit':
            self.e_complit(n, addr=True)
            return
        if k == 'comma':
            self.gen_expr(n.a)
            self.pop_val(n.a.ty)
            self.gen_addr(n.b)
            return
        if k == 'cast' and n.ty.kind in (STRUCT, UNION, ARRAY):
            self.gen_addr(n.a)
            return
        if n.ty.kind in (STRUCT, UNION, ARRAY) or n.ty.complex or n.ty.kind == INT128:
            # rvalue aggregate: value is already an address
            self.gen_expr(n)
            return
        if k in ('assign', 'cond', 'call', 'stmtexpr', 'opassign', 'preinc', 'predec', 'postinc', 'postdec', 'cast'):
            # address of scalar rvalue: materialize in a temp
            ty = n.ty
            slot = self.alloc_slot(max(ty.size, 8), 8)
            self.gen_expr(n)
            if is_fp(ty):
                v = self.fpop()
                self.ldst(store_op(ty), v, FP, slot)
            else:
                v = self.ipop()
                self.ldst(store_op(ty), v, FP, slot)
            r = self.ipush()
            self.add_imm(r, FP, slot)
            return
        self.error('internal: cannot take address of %s' % k, n.tok)

    def gen_struct_addr(self, n):
        self.gen_addr(n)

    def e_addr(self, n):
        a = n.a
        if a.kind == 'var' and a.val.is_func:
            r = self.ipush()
            self.global_addr(r, a.val)
            return
        self.gen_addr(a)

    def e_deref(self, n):
        ty = n.ty
        self.gen_expr(n.a)
        if ty.kind in (ARRAY, FUNC, STRUCT, UNION, VOID) or ty.complex or ty.kind == INT128:
            if ty.kind == VOID:
                self.ipop()
            return
        self.load_from_top(ty)

    def load_from_top(self, ty):
        """Top of int stack holds an address; replace with loaded value."""
        if is_fp(ty):
            a = self.ipop()
            r = self.fpush()
            self.ldst(load_op(ty), r, a, 0)
        else:
            a = self.itop()
            self.ldst(load_op(ty), a, a, 0)

    def e_member(self, n):
        m = n.val
        ty = n.ty
        if ty.kind in (ARRAY, STRUCT, UNION) or ty.complex or ty.kind == INT128:
            self.gen_addr(n)
            return
        if m.is_bitfield:
            self.gen_struct_addr(n.a)
            a = self.itop()
            self.load_bitfield(a, a, m, ty)
            return
        # fold offset into load
        self.gen_struct_addr(n.a)
        if is_fp(ty):
            a = self.ipop()
            r = self.fpush()
            self.ldst(load_op(ty), r, a, m.offset)
        else:
            a = self.itop()
            self.ldst(load_op(ty), a, a, m.offset)

    def load_bitfield(self, rd, a, m, ty):
        cs = m.csize
        if cs == 9:
            self.ldst('ldrx', S0, a, m.offset)
            self.ldst('ldrb', S1, a, m.offset + 8)
            self.e(A.extr(rd, S1, S0, m.bit_offset))
            if ty.unsigned:
                self.e(A.ubfx(rd, rd, 0, m.bit_width, True))
            else:
                self.e(A.sbfx(rd, rd, 0, m.bit_width, True))
            return
        op = {1: 'ldrb', 2: 'ldrh', 4: 'ldrw', 8: 'ldrx'}[cs]
        self.ldst(op, rd, a, m.offset)
        x = cs == 8 or ty.size == 8
        if ty.unsigned and not ty.kind == ENUM or (ty.kind == ENUM and ty.unsigned):
            self.e(A.ubfx(rd, rd, m.bit_offset, m.bit_width, x))
        elif ty.kind == BOOL:
            self.e(A.ubfx(rd, rd, m.bit_offset, m.bit_width, x))
        else:
            self.e(A.sbfx(rd, rd, m.bit_offset, m.bit_width, x))

    def store_bitfield(self, v, a, m, ty):
        """Store value in v into bitfield at [a]; leaves normalized value in v."""
        cs = m.csize
        if cs == 9:
            bo = m.bit_offset
            lo_w = 64 - bo
            self.ldst('ldrx', S0, a, m.offset)
            self.e(A.bfi(S0, v, bo, lo_w, True))
            self.ldst('strx', S0, a, m.offset)
            self.ldst('ldrb', S0, a, m.offset + 8)
            self.e(A.lsr_imm(S1, v, lo_w, True))
            self.e(A.bfi(S0, S1, 0, m.bit_width - lo_w, True))
            self.ldst('strb', S0, a, m.offset + 8)
            if ty.unsigned:
                self.e(A.ubfx(v, v, 0, m.bit_width, True))
            else:
                self.e(A.sbfx(v, v, 0, m.bit_width, True))
            return
        lop = {1: 'ldrb', 2: 'ldrh', 4: 'ldrw', 8: 'ldrx'}[cs]
        sop = {1: 'strb', 2: 'strh', 4: 'strw', 8: 'strx'}[cs]
        x = cs == 8
        self.ldst(lop, S0, a, m.offset)
        self.e(A.bfi(S0, v, m.bit_offset, m.bit_width, x or True))
        self.ldst(sop, S0, a, m.offset)
        xx = ty.size == 8
        if ty.unsigned or ty.kind == BOOL:
            self.e(A.ubfx(v, v, 0, m.bit_width, xx))
        else:
            self.e(A.sbfx(v, v, 0, m.bit_width, xx))

    # ---- assignment
    def e_assign(self, n):
        lhs, rhs = n.a, n.b
        ty = n.ty
        if ty.kind in (STRUCT, UNION) or ty.complex or ty.kind in (ARRAY, INT128):
            self.gen_expr(rhs)
            self.gen_addr(lhs)
            d = self.itop()
            s = self.itop(1)
            self.copy_mem(d, s, ty.size)
            # result: address of lhs (keep in s position)
            self.e(A.mov_reg(s, d))
            self.ipop()
            return
        if lhs.kind == 'member' and lhs.val.is_bitfield:
            self.gen_expr(rhs)
            self.gen_struct_addr(lhs.a)
            a = self.ipop()
            v = self.itop()
            self.store_bitfield(v, a, lhs.val, lhs.ty)
            return
        self.gen_expr(rhs)
        if lhs.kind == 'var' and lhs.val.is_local and not lhs.val.has_vla:
            o = lhs.val
            v = self.ftop() if is_fp(ty) else self.itop()
            self.ldst(store_op(ty), v, FP, o.offset)
            return
        if lhs.kind == 'member' and not is_fp(ty):
            self.gen_struct_addr(lhs.a)
            a = self.ipop()
            v = self.itop()
            self.ldst(store_op(ty), v, a, lhs.val.offset)
            return
        self.gen_addr(lhs)
        a = self.ipop()
        v = self.ftop() if is_fp(ty) else self.itop()
        self.ldst(store_op(ty), v, a, 0)

    def e_opassign(self, n):
        lhs, rhs, op = n.a, n.b, n.val
        lt = n.ty
        ct = n.c if n.c is not None else lt
        bit = lhs.kind == 'member' and lhs.val.is_bitfield
        local = lhs.kind == 'var' and lhs.val.is_local and not lhs.val.has_vla
        if not self.p.is_pure(rhs):
            # evaluate the right operand (with its side effects) before reading the lhs
            self.gen_expr(rhs)
            slot = self.alloc_slot(8, 8)
            if is_fp(rhs.ty):
                self.ldst('strd', self.fpop(), FP, slot)
            else:
                self.ldst('strx', self.ipop(), FP, slot)
            rhs = Node('slotval', rhs.ty, val=slot)
        # address
        if not local:
            if bit:
                self.gen_struct_addr(lhs.a)
            else:
                self.gen_addr(lhs)
            a = self.itop()
        # load current value
        if bit:
            v = self.ipush()
            self.load_bitfield(v, a, lhs.val, lt)
        elif local:
            if is_fp(lt):
                v = self.fpush()
            else:
                v = self.ipush()
            self.ldst(load_op(lt), v, FP, lhs.val.offset)
        else:
            if is_fp(lt):
                v = self.fpush()
            else:
                v = self.ipush()
            self.ldst(load_op(lt), v, a, 0)
        if lt.kind == PTR:
            self.gen_expr(rhs)
            r = self.ipop()
            if op == 'add':
                self.e(A.add_reg(v, v, r))
            else:
                self.e(A.sub_reg(v, v, r))
        else:
            # convert lhs value to common type
            self.convert(lt, ct)
            self.gen_expr(rhs)
            self.binop(op, ct, rhs)
            self.convert(ct, lt)
        # store
        if is_fp(lt):
            v = self.ftop()
        else:
            v = self.itop()
        if bit:
            self.store_bitfield(v, a, lhs.val, lt)
        elif local:
            self.ldst(store_op(lt), v, FP, lhs.val.offset)
        else:
            self.ldst(store_op(lt), v, a, 0)
        if not local:
            if is_fp(lt):
                self.ipop()
            else:
                self.e(A.mov_reg(a, v))
                self.ipop()

    def e_slotval(self, n):
        if is_fp(n.ty):
            self.ldst('ldrd', self.fpush(), FP, n.val)
        else:
            self.ldst('ldrx', self.ipush(), FP, n.val)

    def e_preinc(self, n):
        self.incdec(n, True, True)

    def e_predec(self, n):
        self.incdec(n, False, True)

    def e_postinc(self, n):
        self.incdec(n, True, False)

    def e_postdec(self, n):
        self.incdec(n, False, False)

    def incdec(self, n, inc, pre):
        lhs = n.a
        ty = n.ty
        bit = lhs.kind == 'member' and lhs.val.is_bitfield
        local = lhs.kind == 'var' and lhs.val.is_local and not lhs.val.has_vla
        if not local:
            if bit:
                self.gen_struct_addr(lhs.a)
            else:
                self.gen_addr(lhs)
            a = self.itop()
        fp = is_fp(ty)
        if fp:
            v = self.fpush()
        else:
            v = self.ipush()
        if bit:
            self.load_bitfield(v, a, lhs.val, ty)
        elif local:
            self.ldst(load_op(ty), v, FP, lhs.val.offset)
        else:
            self.ldst(load_op(ty), v, a, 0)
        x = ty.size == 8 or ty.kind == PTR
        # compute new value into scratch (S3/FS1) or v
        if fp:
            d = is_dbl(ty)
            self.e(A.fmov_from_gp(FS1, ZR, d))
            one = _struct.unpack('<Q', _struct.pack('<d', 1.0))[0] if d else _struct.unpack('<I', _struct.pack('<f', 1.0))[0]
            self.mov_imm(S0, one, d)
            self.e(A.fmov_from_gp(FS1, S0, d))
            if inc:
                self.e(A.fadd(FS1, v, FS1, d))
            else:
                self.e(A.fsub(FS1, v, FS1, d))
            nv = FS1
        else:
            delta = n.b
            if delta.kind == 'num':
                dv = delta.val
                if inc:
                    self.add_imm(S3, v, dv, x)
                else:
                    self.sub_imm(S3, v, dv, x)
            else:
                self.gen_expr(delta)
                dr = self.ipop()
                if inc:
                    self.e(A.add_reg(S3, v, dr, x))
                else:
                    self.e(A.sub_reg(S3, v, dr, x))
            nv = S3
            # normalize small types
            if ty.kind == BOOL:
                # ++ on bool sets to 1; -- toggles
                if inc:
                    self.mov_imm(S3, 1, False)
                else:
                    self.e(A.eor_imm(S3, v, A.encode_logical_imm(1, False), False))
            elif ty.size < 4 and not bit:
                self.extend_small(S3, ty)
        if bit:
            # store_bitfield clobbers S0; normalize nv
            self.store_bitfield(nv, a, lhs.val, ty)
        elif local:
            self.ldst(store_op(ty), nv, FP, lhs.val.offset)
        else:
            self.ldst(store_op(ty), nv, a, 0)
        if pre:
            if fp:
                self.e(A.fmov(v, nv, is_dbl(ty)))
            else:
                self.e(A.mov_reg(v, nv, True))
        if not local:
            if fp:
                self.ipop()
            else:
                self.e(A.mov_reg(a, v))
                self.ipop()

    def extend_small(self, r, ty):
        if ty.size == 1:
            if ty.unsigned:
                self.e(A.uxtb(r, r))
            else:
                self.e(A.sxtb(r, r))
        elif ty.size == 2:
            if ty.unsigned:
                self.e(A.uxth(r, r))
            else:
                self.e(A.sxth(r, r))

    # ---- arithmetic
    def binop(self, op, ty, rhs_node=None):
        """Top two values (lhs below rhs) -> lhs op rhs, in type ty."""
        if is_fp(ty):
            b = self.fpop()
            a = self.ftop()
            d = is_dbl(ty)
            if op == 'add':
                self.e(A.fadd(a, a, b, d))
            elif op == 'sub':
                self.e(A.fsub(a, a, b, d))
            elif op == 'mul':
                self.e(A.fmul(a, a, b, d))
            elif op == 'div':
                self.e(A.fdiv(a, a, b, d))
            else:
                self.error('invalid floating operation ' + op)
            return
        b = self.ipop()
        a = self.itop()
        x = ty.size == 8 or ty.kind == PTR
        uns = ty.unsigned or ty.kind == PTR
        if op == 'add':
            self.e(A.add_reg(a, a, b, x))
        elif op == 'sub':
            self.e(A.sub_reg(a, a, b, x))
        elif op == 'mul':
            self.e(A.mul(a, a, b, x))
        elif op == 'div':
            self.e(A.udiv(a, a, b, x) if uns else A.sdiv(a, a, b, x))
        elif op == 'mod':
            self.e(A.udiv(S0, a, b, x) if uns else A.sdiv(S0, a, b, x))
            self.e(A.msub(a, S0, b, a, x))
        elif op == 'band':
            self.e(A.and_reg(a, a, b, x))
        elif op == 'bor':
            self.e(A.orr_reg(a, a, b, x))
        elif op == 'bxor':
            self.e(A.eor_reg(a, a, b, x))
        elif op == 'shl':
            self.e(A.lslv(a, a, b, x))
        elif op == 'shr':
            self.e(A.lsrv(a, a, b, x) if uns else A.asrv(a, a, b, x))
        else:
            self.error('internal: bad binop ' + op)
        if ty.size < 4 and ty.kind != PTR:
            self.extend_small(a, ty)

    def binop_imm(self, op, ty, v):
        """lhs on top of int stack op constant v; returns True if handled."""
        a = self.itop()
        x = ty.size == 8 or ty.kind == PTR
        bits = 64 if x else 32
        mask = (1 << bits) - 1
        uns = ty.unsigned or ty.kind == PTR
        if op in ('add', 'sub'):
            if op == 'sub':
                v = -v
            vv = v & mask
            if vv < (1 << 24):
                self.add_imm(a, a, vv, x)
                return True
            nv = (-v) & mask
            if nv < (1 << 24):
                self.sub_imm(a, a, nv, x)
                return True
            return False
        if op in ('band', 'bor', 'bxor'):
            enc = A.encode_logical_imm(v & mask, x)
            if enc is None:
                if op == 'band' and (v & mask) == mask:
                    return True
                if op in ('bor', 'bxor') and (v & mask) == 0:
                    return True
                return False
            f = {'band': A.and_imm, 'bor': A.orr_imm, 'bxor': A.eor_imm}[op]
            self.e(f(a, a, enc, x))
            return True
        if op == 'shl':
            if 0 <= v < bits:
                self.e(A.lsl_imm(a, a, v, x))
                return True
            return False
        if op == 'shr':
            if 0 <= v < bits:
                if v == 0:
                    return True
                self.e(A.lsr_imm(a, a, v, x) if uns else A.asr_imm(a, a, v, x))
                return True
            return False
        if op == 'mul':
            vv = v & mask
            if vv and (vv & (vv - 1)) == 0:
                s = vv.bit_length() - 1
                self.e(A.lsl_imm(a, a, s, x))
                return True
            return False
        if op == 'div' and uns:
            vv = v & mask
            if vv and (vv & (vv - 1)) == 0:
                s = vv.bit_length() - 1
                if s:
                    self.e(A.lsr_imm(a, a, s, x))
                return True
            return False
        return False

    def gen_binary(self, n, op):
        ty = n.ty
        if ty.kind == INT128:
            self.gen_expr(n.a)
            self.gen_expr(n.b)
            self.i128_binop(op, ty, bty=n.b.ty)
            return
        if not is_fp(ty) and n.b.kind == 'num' and not isinstance(n.b.val, float):
            self.gen_expr(n.a)
            if self.binop_imm(op, ty, n.b.val):
                if ty.size < 4 and ty.kind != PTR:
                    self.extend_small(self.itop(), ty)
                return
            self.gen_expr(n.b)
            self.binop(op, ty)
            return
        self.gen_expr(n.a)
        self.gen_expr(n.b)
        self.binop(op, ty)

    def e_add(self, n):
        self.gen_binary(n, 'add')

    def e_sub(self, n):
        self.gen_binary(n, 'sub')

    def e_mul(self, n):
        self.gen_binary(n, 'mul')

    def e_div(self, n):
        self.gen_binary(n, 'div')

    def e_mod(self, n):
        self.gen_binary(n, 'mod')

    def e_band(self, n):
        self.gen_binary(n, 'band')

    def e_bor(self, n):
        self.gen_binary(n, 'bor')

    def e_bxor(self, n):
        self.gen_binary(n, 'bxor')

    def e_shl(self, n):
        self.gen_binary(n, 'shl')

    def e_shr(self, n):
        self.gen_binary(n, 'shr')

    def e_neg(self, n):
        ty = n.ty
        self.gen_expr(n.a)
        if ty.kind == INT128:
            r = self.itop()
            self.e(A.ldp(S0, S1, r, 0))
            self.e(A.subs_reg(S0, ZR, S0))
            self.e(A.sbc(S1, ZR, S1))
            self.i128_store_pair(S0, S1, r)
            return
        if is_fp(ty):
            r = self.ftop()
            self.e(A.fneg(r, r, is_dbl(ty)))
        else:
            r = self.itop()
            self.e(A.neg(r, r, ty.size == 8))
            if ty.size < 4:
                self.extend_small(r, ty)

    def e_bnot(self, n):
        ty = n.ty
        self.gen_expr(n.a)
        if ty.kind == INT128:
            r = self.itop()
            self.e(A.ldp(S0, S1, r, 0))
            self.e(A.mvn(S0, S0))
            self.e(A.mvn(S1, S1))
            self.i128_store_pair(S0, S1, r)
            return
        r = self.itop()
        self.e(A.mvn(r, r, ty.size == 8))
        if ty.size < 4:
            self.extend_small(r, ty)

    def e_not(self, n):
        a = n.a
        if a.kind in ('eq', 'ne', 'lt', 'le'):
            cond = self.gen_compare(a)
            r = self.ipush()
            self.e(A.cset(r, A.inv(cond)))
            return
        ty = a.ty
        self.gen_expr(a)
        if ty.kind == INT128:
            r = self.itop()
            self.e(A.ldp(S0, S1, r, 0))
            self.e(A.orr_reg(S0, S0, S1))
            self.e(A.cmp_imm(S0, 0))
            self.e(A.cset(r, A.EQ))
            return
        if is_fp(ty):
            f = self.fpop()
            r = self.ipush()
            self.e(A.fcmp_zero(f, is_dbl(ty)))
            self.e(A.cset(r, A.EQ))
        else:
            r = self.itop()
            x = ty.size == 8 or ty.kind in (PTR, ARRAY, FUNC)
            self.e(A.cmp_imm(r, 0, x))
            self.e(A.cset(r, A.EQ))

    def e_cmp(self, n):
        cond = self.gen_compare(n)
        r = self.ipush()
        self.e(A.cset(r, cond))

    e_eq = e_ne = e_lt = e_le = e_cmp

    def e_land(self, n):
        self.logical(n)

    def e_lor(self, n):
        self.logical(n)

    def logical(self, n):
        f = self.new_label()
        end = self.new_label()
        self.gen_cond(n, f, False)
        r = self.ipush()
        self.e(A.movz(r, 1, 0, False))
        self.branch(end)
        self.bind(f)
        self.e(A.movz(r, 0, 0, False))
        self.bind(end)

    def e_comma(self, n):
        self.gen_expr(n.a)
        self.pop_val(n.a.ty)
        self.gen_expr(n.b)

    def e_cond(self, n):
        ty = n.ty
        if n.b is None:
            # GNU a ?: b
            ct = n.d
            a = n.a
            self.gen_expr(a)
            self.convert(a.ty, ct) if ct.kind != VOID else None
            end = self.new_label()
            if is_fp(ct):
                r = self.ftop()
                self.e(A.fcmp_zero(r, is_dbl(ct)))
                self.bcond(A.NE, end)
                self.fpop()
            elif ct.kind == VOID:
                self.pop_val(a.ty)
                return
            else:
                r = self.itop()
                self.cbnz(r, end, ct.size == 8 or ct.kind == PTR)
                self.ipop()
            self.gen_expr(n.c)
            self.bind(end)
            return
        els = self.new_label()
        end = self.new_label()
        self.gen_cond(n.a, els, False)
        ni, nf = self.ni, self.nf
        self.gen_expr(n.b)
        if ty.kind == VOID:
            self.pop_val(n.b.ty)
        self.branch(end)
        self.bind(els)
        self.ni, self.nf = ni, nf
        self.gen_expr(n.c)
        if ty.kind == VOID:
            self.pop_val(n.c.ty)
        self.bind(end)

    def e_stmtexpr(self, n):
        stmts = n.lst
        ty = n.ty
        self.cleanups.append([])
        self.block_path.append(id(n))
        vla = any(s.kind == 'vla_alloc' for s in stmts)
        for i, s in enumerate(stmts):
            if i == len(stmts) - 1 and ty.kind != VOID:
                if s.kind == 'expr':
                    self.gen_expr(s.a)
                    break
                if s.kind == 'label' and s.a.kind == 'expr':
                    self.bind(self.user_label(s.val))
                    self.gen_expr(s.a.a)
                    break
            self.gen_stmt(s)
        self.block_path.pop()
        cl = self.cleanups.pop()
        if cl:
            saved = self.spill_live(self.ni, self.nf) if False else None
            self.emit_cleanups(cl)

    def e_complit(self, n, addr=False):
        o = n.val
        if n.lst:
            for s in n.lst:
                self.gen_stmt(s)
        ty = n.ty
        if addr or ty.kind in (ARRAY, STRUCT, UNION) or ty.complex or ty.kind == INT128:
            r = self.ipush()
            self.var_addr(r, o)
            return
        self.e_var(Node('var', ty, val=o))

    def e_cplx(self, n):
        ty = n.ty
        es = 4 if ty.kind == FLOAT else 8
        slot = self.alloc_slot(2 * es, 16)
        self.gen_expr(n.a)
        r = self.fpop()
        self.ldst('strs' if es == 4 else 'strd', r, FP, slot)
        self.gen_expr(n.b)
        r = self.fpop()
        self.ldst('strs' if es == 4 else 'strd', r, FP, slot + es)
        a = self.ipush()
        self.add_imm(a, FP, slot)

    def e_str_lit(self, n):
        r = self.ipush()
        self.var_addr(r, n.val)

    def e_labeladdr(self, n):
        r = self.ipush()
        self.adr_label(r, self.user_label(n.val))

    def e_memcpy_init(self, n):
        self.gen_expr(n.b)
        self.gen_addr(n.a)
        d = self.itop()
        s = self.itop(1)
        self.copy_mem(d, s, n.a.ty.size)
        self.ipop()
        self.ipop()
        # void result
        self.ipush() if False else None

    # ---- conversions
    def e_cast(self, n):
        ty = n.ty
        a = n.a
        if ty.kind == VOID:
            self.gen_expr(a)
            self.pop_val(a.ty)
            return
        self.gen_expr(a)
        self.convert(a.ty, ty)

    def convert(self, frm, to):
        if frm is to:
            return
        fk = frm.kind
        tk = to.kind
        if (fk == INT128 or tk == INT128) and tk != VOID:
            return self.i128_convert(frm, to)
        if tk in (STRUCT, UNION, ARRAY) or fk in (STRUCT, UNION, ARRAY, FUNC):
            return
        if tk == VOID:
            return
        ffp = is_fp(frm)
        tfp = is_fp(to)
        if ffp and tfp:
            if fk == FLOAT and tk != FLOAT:
                r = self.ftop()
                self.e(A.fcvt_sd(r, r))
            elif fk != FLOAT and tk == FLOAT:
                r = self.ftop()
                self.e(A.fcvt_ds(r, r))
            return
        if ffp:
            f = self.fpop()
            r = self.ipush()
            d = is_dbl(frm)
            if tk == BOOL:
                self.e(A.fcmp_zero(f, d))
                self.e(A.cset(r, A.NE))
                return
            x = to.size == 8
            if to.unsigned:
                self.e(A.fcvtzu(r, f, d, x))
            else:
                self.e(A.fcvtzs(r, f, d, x))
            if to.size < 4:
                if to.unsigned:
                    self.e(A.fcvtzs(r, f, d, False))
                self.extend_small(r, to)
            return
        if tfp:
            r = self.ipop()
            f = self.fpush()
            d = is_dbl(to)
            fsz = frm.size
            x = fsz == 8 or fk == PTR
            uns = frm.unsigned or fk == PTR
            if uns:
                self.e(A.ucvtf(f, r, d, x))
            else:
                self.e(A.scvtf(f, r, d, x))
            return
        # integer / pointer conversions
        r = self.itop()
        fsz = 8 if fk in (PTR, FUNC, ARRAY) else frm.size
        tsz = 8 if tk == PTR else to.size
        if tk == BOOL:
            if fk == BOOL:
                return
            self.e(A.cmp_imm(r, 0, fsz == 8))
            self.e(A.cset(r, A.NE))
            return
        funs = frm.unsigned or fk == PTR
        if tsz == 8:
            if fsz < 8:
                if funs:
                    self.e(A.uxtw(r, r))
                else:
                    self.e(A.sxtw(r, r))
            return
        if tsz == 4:
            return
        if tsz < 4:
            if tsz == fsz and to.unsigned == frm.unsigned:
                return
            self.extend_small(r, to)

    # ---- calls
    def e_call(self, n):
        fty = n.val
        args = n.lst
        f = n.a
        direct = None
        if f.kind == 'addr' and f.a.kind == 'var' and f.a.val.is_func:
            direct = f.a.val
        # evaluate callee (if indirect)
        base_ni, base_nf = self.ni, self.nf
        if direct is None:
            self.gen_expr(f)
        nparams = len(fty.params)
        types = []
        for i, a in enumerate(args):
            types.append(a.ty)
        variadic_from = nparams if fty.variadic else None
        plans, stack_size = self.classify(types, variadic_from)
        # evaluate args onto the register stacks (or into frame slots if there are too many)
        n_i = sum(1 for a in args if not is_fp(a.ty))
        n_f = len(args) - n_i
        slot_mode = self.ni + n_i > len(INT_TEMPS) - 5 or self.nf + n_f > len(FP_TEMPS) - 4
        locs = []
        if slot_mode:
            for a, pl in zip(args, plans):
                self.gen_expr(a)
                off = self.alloc_slot(8, 8)
                if is_fp(a.ty):
                    self.ldst('strd', self.fpop(), FP, off)
                    locs.append(('sf', off))
                else:
                    self.ldst('strx', self.ipop(), FP, off)
                    locs.append(('si', off))
            ii, ff = self.ni, self.nf
        else:
            for a, pl in zip(args, plans):
                self.gen_expr(a)
            ii = self.ni
            ff = self.nf
            for a, pl in reversed(list(zip(args, plans))):
                if is_fp(a.ty):
                    ff -= 1
                    locs.append(('f', FP_TEMPS[ff]))
                else:
                    ii -= 1
                    locs.append(('i', INT_TEMPS[ii]))
            locs.reverse()
        self.max_out = max(self.max_out, stack_size)

        def val(loc, scratch_i=S2, scratch_f=FS0):
            k, r = loc
            if k == 'i' or k == 'f':
                return r
            if k == 'si':
                self.ldst('ldrx', scratch_i, FP, r)
                return scratch_i
            self.ldst('ldrd', scratch_f, FP, r)
            return scratch_f
        # large struct copies by reference
        for i, (loc, pl, a) in enumerate(zip(locs, plans, args)):
            if pl.kind in ('ref', 'stack_ref'):
                slot = self.alloc_slot((a.ty.size + 15) // 16 * 16, max(16, a.ty.align))
                src = val(loc)
                self.add_imm(S3, FP, slot)
                self.copy_mem(S3, src, a.ty.size)
                if loc[0] == 'si':
                    self.add_imm(S2, FP, slot)
                    self.ldst('strx', S2, FP, loc[1])
                else:
                    self.add_imm(loc[1], FP, slot)
        for loc, pl, a in zip(locs, plans, args):
            k = pl.kind
            if k == 'stack':
                ty = a.ty
                reg = val(loc)
                if is_fp(ty):
                    if loc[0] == 'sf' and not is_dbl(ty) and pl.size != 8:
                        pass
                    self.ldst('strd' if (is_dbl(ty) or pl.size == 8) else 'strs', reg, SP, pl.stack_off)
                else:
                    if pl.size == 8 and ty.size < 8:
                        # variadic small int: extend to 64 bits
                        if ty.unsigned:
                            self.e(A.uxtw(S0, reg))
                        else:
                            self.e(A.sxtw(S0, reg))
                        self.ldst('strx', S0, SP, pl.stack_off)
                    else:
                        self.ldst(store_op(ty) if ty.kind != PTR else 'strx', reg, SP, pl.stack_off)
            elif k == 'stack_agg':
                reg = val(loc)
                self.add_imm(S3, SP, pl.stack_off)
                self.copy_mem(S3, reg, a.ty.size)
            elif k == 'stack_ref':
                reg = val(loc)
                self.ldst('strx', reg, SP, pl.stack_off)
        # register args
        for loc, pl, a in zip(locs, plans, args):
            k = pl.kind
            if k == 'x' or k == 'ref':
                if loc[0] == 'si':
                    self.ldst('ldrx', pl.regs[0], FP, loc[1])
                else:
                    self.e(A.mov_reg(pl.regs[0], loc[1], True))
            elif k == 'f':
                if loc[0] == 'sf':
                    self.ldst('ldrd', pl.regs[0], FP, loc[1])
                else:
                    self.e(A.fmov(pl.regs[0], loc[1], is_dbl(a.ty)))
            elif k == 'vec':
                reg = val(loc)
                self.ldst('ldrd' if a.ty.size == 8 else 'ldrq', pl.regs[0], reg, 0)
            elif k == 'hfa':
                reg = val(loc)
                bk, cnt = pl.hfa
                es = 4 if bk == FLOAT else 8
                for i, rr in enumerate(pl.regs):
                    self.ldst('ldrs' if es == 4 else 'ldrd', rr, reg, i * es)
            elif k == 'agg':
                reg = val(loc)
                size = a.ty.size
                off = 0
                for i, rr in enumerate(pl.regs):
                    nb = min(8, size - off)
                    self.load_partial(rr, reg, off, nb)
                    off += 8
        # pop args
        self.ni, self.nf = ii, ff
        callee_reg = None
        if direct is None:
            callee_reg = self.ipop()
            self.e(A.mov_reg(S0, callee_reg))
        # spill live caller-saved temps
        saved = self.spill_live(self.ni, self.nf)
        rt = n.ty
        if (rt.kind in (STRUCT, UNION) or (rt.kind == ARRAY and rt.vector)) and rt.size > 16 and is_hfa(rt) is None:
            buf = n.c
            if buf is None:
                buf_off = self.alloc_slot(rt.size, max(rt.align, 8))
            else:
                buf_off = buf.offset
            self.add_imm(S2, FP, buf_off)
        if direct is not None:
            self.ref(direct)
            self.ensure_sym(direct)
            self.reloc(ARM64_RELOC_BRANCH26, direct.asm_name, 1)
            self.e(A.bl(0))
        else:
            self.e(A.blr(S0))
        self.restore_live(saved)
        # result
        if rt.kind == VOID:
            return
        if is_fp(rt):
            r = self.fpush()
            self.e(A.fmov(r, 0, is_dbl(rt)))
            return
        if rt.kind == ARRAY and rt.vector and rt.size in (8, 16):
            buf_off = self.alloc_slot(16, 16)
            r = self.ipush()
            self.add_imm(r, FP, buf_off)
            self.ldst('strd' if rt.size == 8 else 'strq', 0, r, 0)
            return
        if rt.kind in (STRUCT, UNION) or rt.complex or rt.kind == INT128 or (rt.kind == ARRAY and rt.vector):
            buf = n.c
            if buf is None:
                buf_off = self.alloc_slot(max(rt.size, 16), max(rt.align, 8))
            else:
                buf_off = buf.offset
            r = self.ipush()
            self.add_imm(r, FP, buf_off)
            h = is_hfa(rt) if not rt.complex else ((DOUBLE if rt.kind != FLOAT else FLOAT), 2)
            if h is not None:
                bk, cnt = h
                es = 4 if bk == FLOAT else 8
                for i in range(cnt):
                    self.ldst('strs' if es == 4 else 'strd', i, r, i * es)
            elif rt.size <= 16:
                off = 0
                i = 0
                while off < rt.size:
                    nb = min(8, rt.size - off)
                    self.store_partial(i, r, off, nb)
                    off += 8
                    i += 1
            return
        r = self.ipush()
        if rt.size < 4:
            self.e(A.mov_reg(r, 0, False))
            self.extend_small(r, rt)
        elif rt.kind == BOOL:
            self.e(A.uxtb(r, 0))
        else:
            self.e(A.mov_reg(r, 0, rt.size == 8 or rt.kind == PTR))


    # ---- __int128 support (values live in memory; registers hold addresses)
    def i128_slot_addr(self, r):
        slot = self.alloc_slot(16, 16)
        self.add_imm(r, FP, slot)

    def i128_store_pair(self, lo, hi, r):
        """Store lo/hi into a fresh slot and put its address in r."""
        slot = self.alloc_slot(16, 16)
        self.add_imm(r, FP, slot)
        self.e(A.stp(lo, hi, r, 0))

    def i128_rt_call(self, name, nargs_int_pairs, result):
        """Registers x0.. already hold arguments. result: 'i128', 'd', 's'."""
        saved = self.spill_live(self.ni, self.nf)
        sym = '_' + name
        self.obj.sym(sym)
        self.reloc(ARM64_RELOC_BRANCH26, sym, 1)
        self.e(A.bl(0))
        self.restore_live(saved)
        if result == 'i128':
            r = self.ipush()
            slot = self.alloc_slot(16, 16)
            self.add_imm(r, FP, slot)
            self.e(A.stp(0, 1, r, 0))
            return r
        f = self.fpush()
        self.e(A.fmov(f, 0, result == 'd'))
        return f

    def i128_binop(self, op, ty, b_is_int=False, bty=None):
        uns = ty.unsigned
        if op in ('div', 'mod', 'shl', 'shr'):
            rb = self.ipop()
            ra = self.ipop()
            self.e(A.ldp(0, 1, ra, 0))
            if op in ('shl', 'shr'):
                if bty is not None and bty.kind == INT128:
                    self.ldst('ldrx', 2, rb, 0)
                else:
                    self.e(A.mov_reg(2, rb, False))
                name = {'shl': '__ashlti3', 'shr': '__lshrti3' if uns else '__ashrti3'}[op]
            else:
                self.e(A.ldp(2, 3, rb, 0))
                name = {('div', False): '__divti3', ('div', True): '__udivti3',
                        ('mod', False): '__modti3', ('mod', True): '__umodti3'}[(op, uns)]
            self.i128_rt_call(name, 2, 'i128')
            return
        rb = self.ipop()
        ra = self.itop()
        self.e(A.ldp(S0, S1, ra, 0))
        self.e(A.ldp(S2, S3, rb, 0))
        if op == 'add':
            self.e(A.adds_reg(S0, S0, S2))
            self.e(A.adc(S1, S1, S3))
        elif op == 'sub':
            self.e(A.subs_reg(S0, S0, S2))
            self.e(A.sbc(S1, S1, S3))
        elif op == 'mul':
            self.e(A.mul(ra, S0, S3))
            self.e(A.madd(ra, S1, S2, ra))
            self.e(A.umulh(rb, S0, S2))
            self.e(A.add_reg(S1, ra, rb))
            self.e(A.mul(S0, S0, S2))
        elif op == 'band':
            self.e(A.and_reg(S0, S0, S2))
            self.e(A.and_reg(S1, S1, S3))
        elif op == 'bor':
            self.e(A.orr_reg(S0, S0, S2))
            self.e(A.orr_reg(S1, S1, S3))
        elif op == 'bxor':
            self.e(A.eor_reg(S0, S0, S2))
            self.e(A.eor_reg(S1, S1, S3))
        else:
            self.error('internal: bad __int128 op ' + op)
        self.i128_store_pair(S0, S1, ra)

    def i128_compare(self, n):
        a, b = n.a, n.b
        k = n.kind
        uns = a.ty.unsigned
        self.gen_expr(a)
        self.gen_expr(b)
        rb = self.ipop()
        ra = self.ipop()
        self.e(A.ldp(S0, S1, ra, 0))
        self.e(A.ldp(S2, S3, rb, 0))
        if k in ('eq', 'ne'):
            self.e(A.eor_reg(S0, S0, S2))
            self.e(A.eor_reg(S1, S1, S3))
            self.e(A.orr_reg(S0, S0, S1))
            self.e(A.cmp_imm(S0, 0))
            return A.EQ if k == 'eq' else A.NE
        if k == 'lt':
            self.e(A.cmp_reg(S0, S2))
            self.e(A.sbcs(ZR, S1, S3))
            return A.LO if uns else A.LT
        # le: !(b < a)
        self.e(A.cmp_reg(S2, S0))
        self.e(A.sbcs(ZR, S3, S1))
        return A.HS if uns else A.GE

    def i128_convert(self, frm, to):
        fk, tk = frm.kind, to.kind
        if fk == INT128 and tk == INT128:
            return
        if tk == INT128:
            if is_fp(frm):
                f = self.fpop()
                self.e(A.fmov(0, f, is_dbl(frm)))
                d = is_dbl(frm)
                name = ('__fixuns' if to.unsigned else '__fix') + ('dfti' if d else 'sfti')
                self.i128_rt_call(name, 1, 'i128')
                return
            r = self.itop()
            fsz = 8 if fk in (PTR, FUNC, ARRAY) else frm.size
            funs = frm.unsigned or fk in (PTR, BOOL)
            if fsz < 8:
                self.e(A.uxtw(S0, r) if funs else A.sxtw(S0, r))
            else:
                self.e(A.mov_reg(S0, r))
            if funs:
                self.e(A.movz(S1, 0))
            else:
                self.e(A.asr_imm(S1, S0, 63))
            self.i128_store_pair(S0, S1, r)
            return
        # from INT128
        if is_fp(to):
            r = self.ipop()
            self.e(A.ldp(0, 1, r, 0))
            d = is_dbl(to)
            name = ('__floatunti' if frm.unsigned else '__floatti') + ('df' if d else 'sf')
            self.i128_rt_call(name, 1, 'd' if d else 's')
            return
        r = self.itop()
        if tk == BOOL:
            self.e(A.ldp(S0, S1, r, 0))
            self.e(A.orr_reg(S0, S0, S1))
            self.e(A.cmp_imm(S0, 0))
            self.e(A.cset(r, A.NE))
            return
        self.ldst('ldrx', r, r, 0)
        self.convert(ty_ulong if frm.unsigned else ty_long, to)

    # ---- misc builtins
    def e_va_start(self, n):
        # ap = x29 + 16 + va_off
        self.gen_addr(n.a)
        a = self.itop()
        self.add_imm(S0, FP, 16 + self.va_off)
        self.ldst('strx', S0, a, 0)
        self.ipop()

    def e_va_arg(self, n):
        ty = n.ty
        self.gen_addr(n.a)
        a = self.itop()
        p = self.ipush()
        self.ldst('ldrx', p, a, 0)
        if ty.kind in (STRUCT, UNION) or ty.complex or ty.kind == INT128:
            if ty.size > 16:
                self.add_imm(S0, p, 8)
                self.ldst('strx', S0, a, 0)
                self.ldst('ldrx', p, p, 0)
            else:
                self.add_imm(S0, p, (ty.size + 7) // 8 * 8)
                self.ldst('strx', S0, a, 0)
            self.e(A.mov_reg(a, p))
            self.ipop()
            return
        self.add_imm(S0, p, 8)
        self.ldst('strx', S0, a, 0)
        if is_fp(ty):
            f = self.fpush()
            if ty.kind == FLOAT:
                self.ldst('ldrd', f, p, 0)
                self.e(A.fcvt_ds(f, f))
            else:
                self.ldst('ldrd', f, p, 0)
            self.ipop()
            self.ipop()
            return
        self.ldst(load_op(ty), a, p, 0)
        self.ipop()

    def e_alloca(self, n):
        self.gen_expr(n.a)
        r = self.itop()
        self.e(A.add_imm(r, r, 15))
        self.e(A.and_imm(r, r, A.encode_logical_imm(~15 & 0xffffffffffffffff)))
        self.e(A.sub_ext(SP, SP, r))
        self.alloca_fixups.append(self.pos())
        self.e(A.add_imm(r, SP, 0))

    def e_frameaddr(self, n):
        r = self.ipush()
        self.e(A.mov_reg(r, FP))
        for _ in range(n.val):
            self.ldst('ldrx', r, r, 0)

    def e_retaddr(self, n):
        r = self.ipush()
        self.e(A.mov_reg(r, FP))
        for _ in range(n.val):
            self.ldst('ldrx', r, r, 0)
        self.ldst('ldrx', r, r, 8)

    def e_unreachable(self, n):
        self.e(A.brk(1))

    def e_trap(self, n):
        self.e(A.brk(1))

    def e_fence(self, n):
        self.e(A.DMB_ISH)

    def e_builtin(self, n):
        name = n.val
        args = n.lst
        ty = n.ty
        if name in ('__builtin_bswap16', '__builtin_bswap32', '__builtin_bswap64'):
            self.gen_expr(args[0])
            r = self.itop()
            if name.endswith('16'):
                self.e(A.rev16(r, r, False))
                self.e(A.uxth(r, r))
            elif name.endswith('32'):
                self.e(A.rev(r, r, False))
            else:
                self.e(A.rev(r, r, True))
            return
        if name in ('__builtin_clz', '__builtin_ctz', '__builtin_popcount', '__builtin_ffs', '__builtin_parity', '__builtin_clrsb'):
            a = args[0]
            x = a.ty.size == 8
            self.gen_expr(a)
            r = self.itop()
            if name == '__builtin_clz':
                self.e(A.clz(r, r, x))
            elif name == '__builtin_ctz':
                self.e(A.rbit(r, r, x))
                self.e(A.clz(r, r, x))
            elif name == '__builtin_clrsb':
                self.e(A.cls(r, r, x))
            elif name == '__builtin_ffs':
                self.e(A.rbit(S0, r, x))
                self.e(A.clz(S0, S0, x))
                self.e(A.add_imm(S0, S0, 1, False))
                self.e(A.cmp_imm(r, 0, x))
                self.e(A.csel(r, ZR, S0, A.EQ, False))
            else:
                if not x:
                    self.e(A.uxtw(r, r))
                self.e(A.fmov_from_gp(FS0, r, True))
                self.e(A.cnt8b(FS0, FS0))
                self.e(A.addv8b(FS0, FS0))
                self.e(A.fmov_to_gp(r, FS0, False))
                if name == '__builtin_parity':
                    self.e(A.and_imm(r, r, A.encode_logical_imm(1, False), False))
            return
        if name in ('__builtin_isnan', '__builtin_isinf', '__builtin_isfinite', '__builtin_isnormal', '__builtin_signbit', '__builtin_isinf_sign'):
            a = args[0]
            d = is_dbl(a.ty)
            self.gen_expr(a)
            f = self.fpop()
            r = self.ipush()
            if name == '__builtin_isnan':
                self.e(A.fcmp(f, f, d))
                self.e(A.cset(r, A.VS))
            elif name == '__builtin_signbit':
                self.e(A.fmov_to_gp(r, f, d))
                self.e(A.lsr_imm(r, r, 63 if d else 31, d))
            else:
                self.e(A.fabs(FS0, f, d))
                inf = 0x7ff0000000000000 if d else 0x7f800000
                self.mov_imm(S0, inf, d)
                self.e(A.fmov_from_gp(FS1, S0, d))
                self.e(A.fcmp(FS0, FS1, d))
                if name == '__builtin_isinf':
                    self.e(A.cset(r, A.EQ))
                elif name == '__builtin_isinf_sign':
                    self.e(A.cset(r, A.EQ))
                    self.e(A.fmov_to_gp(S0, f, d))
                    self.e(A.cmp_imm(S0, 0, d))
                    self.e(A.csneg(r, r, r, A.GE, False))
                elif name == '__builtin_isfinite':
                    self.e(A.cset(r, A.MI))
                else:
                    # normal: finite and >= min normal
                    self.e(A.cset(r, A.MI))
                    mn = 0x0010000000000000 if d else 0x00800000
                    self.mov_imm(S0, mn, d)
                    self.e(A.fmov_from_gp(FS1, S0, d))
                    self.e(A.fcmp(FS0, FS1, d))
                    self.e(A.cset(S0, A.GE))
                    self.e(A.and_reg(r, r, S0, False))
            return
        if name in ('__builtin_isgreater', '__builtin_isgreaterequal', '__builtin_isless',
                    '__builtin_islessequal', '__builtin_islessgreater', '__builtin_isunordered'):
            a, b = args
            d = is_dbl(a.ty)
            self.gen_expr(a)
            self.gen_expr(b)
            fb = self.fpop()
            fa = self.fpop()
            r = self.ipush()
            self.e(A.fcmp(fa, fb, d))
            c = {'__builtin_isgreater': A.GT, '__builtin_isgreaterequal': A.GE, '__builtin_isless': A.MI,
                 '__builtin_islessequal': A.LS, '__builtin_isunordered': A.VS}.get(name)
            if c is not None:
                self.e(A.cset(r, c))
            else:
                self.e(A.cset(r, A.MI))
                self.e(A.cset(S0, A.GT))
                self.e(A.orr_reg(r, r, S0, False))
            return
        if name == '__builtin_fpclassify':
            for a in args:
                self.gen_expr(a)
            f = self.fpop()
            d = is_dbl(args[5].ty)
            rz = self.ipop()
            rsub = self.ipop()
            rnorm = self.ipop()
            rinf = self.ipop()
            rnan = self.itop()
            end = self.new_label()
            self.e(A.fcmp(f, f, d))
            self.bcond(A.VS, end)      # nan -> rnan already in place
            self.e(A.fabs(FS0, f, d))
            inf = 0x7ff0000000000000 if d else 0x7f800000
            self.mov_imm(S0, inf, d)
            self.e(A.fmov_from_gp(FS1, S0, d))
            self.e(A.fcmp(FS0, FS1, d))
            self.e(A.mov_reg(rnan, rinf, False))
            self.bcond(A.EQ, end)
            mn = 0x0010000000000000 if d else 0x00800000
            self.mov_imm(S0, mn, d)
            self.e(A.fmov_from_gp(FS1, S0, d))
            self.e(A.fcmp(FS0, FS1, d))
            self.e(A.mov_reg(rnan, rnorm, False))
            self.bcond(A.GE, end)
            self.e(A.fcmp_zero(FS0, d))
            self.e(A.csel(rnan, rz, rsub, A.EQ, False))
            self.bind(end)
            return
        if name in ('__builtin_fabs', '__builtin_sqrt'):
            self.gen_expr(args[0])
            f = self.ftop()
            d = is_dbl(ty)
            self.e(A.fabs(f, f, d) if name == '__builtin_fabs' else A.fsqrt(f, f, d))
            return
        if name == '__builtin_copysign':
            d = is_dbl(ty)
            self.gen_expr(args[0])
            self.gen_expr(args[1])
            fb = self.fpop()
            fa = self.ftop()
            self.e(A.fmov_to_gp(S0, fa, d))
            self.e(A.fmov_to_gp(S1, fb, d))
            bits = 64 if d else 32
            self.e(A.and_imm(S0, S0, A.encode_logical_imm((1 << (bits - 1)) - 1, d), d))
            self.e(A.and_imm(S1, S1, A.encode_logical_imm(1 << (bits - 1), d), d))
            self.e(A.orr_reg(S0, S0, S1, d))
            self.e(A.fmov_from_gp(fa, S0, d))
            return
        self.error('internal: unsupported builtin %s' % name, n.tok)

    def e_overflow(self, n):
        """__builtin_{add,sub,mul}_overflow: exact 128-bit arithmetic, then range check."""
        op = n.val
        a, b, p = n.lst
        rty = n.c
        nbits = rty.size * 8
        rs = not rty.unsigned and rty.kind != BOOL
        a_s = not (a.ty.unsigned or a.ty.kind == PTR)
        b_s = not (b.ty.unsigned or b.ty.kind == PTR)
        self.gen_expr(p)
        self.gen_expr(a)
        self.convert(a.ty, ty_long if a_s else ty_ulong)
        self.gen_expr(b)
        self.convert(b.ty, ty_long if b_s else ty_ulong)
        rb = self.ipop()
        ra = self.ipop()
        rp = self.itop()
        # high parts (sign extension) in S0 / S1
        if a_s:
            self.e(A.asr_imm(S0, ra, 63))
        else:
            self.e(A.movz(S0, 0))
        if b_s:
            self.e(A.asr_imm(S1, rb, 63))
        else:
            self.e(A.movz(S1, 0))
        unsigned128 = False
        if op == 'add':
            self.e(A.adds_reg(S3, ra, rb))
            self.e(A.adc(S2, S0, S1))
        elif op == 'sub':
            self.e(A.subs_reg(S3, ra, rb))
            self.e(A.sbc(S2, S0, S1))
        else:
            self.e(A.mul(S3, ra, rb))
            self.e(A.umulh(S2, ra, rb))
            if a_s:
                self.e(A.and_reg(S0, S0, rb))
                self.e(A.sub_reg(S2, S2, S0))
            if b_s:
                self.e(A.and_reg(S1, S1, ra))
                self.e(A.sub_reg(S2, S2, S1))
            unsigned128 = not a_s and not b_s
        if rty.kind == INT128:
            self.e(A.stp(S3, S2, rp, 0))
            if rs or unsigned128:
                self.e(A.movz(rp, 0, 0, False))
            else:
                self.e(A.lsr_imm(rp, S2, 63))
            return
        # store truncated result
        self.ldst(store_op(rty) if rty.kind != BOOL else 'strb', S3, rp, 0)
        # overflow flag -> rp
        if rs and not unsigned128:
            self.e(A.asr_imm(S0, S3, 63))
            self.e(A.cmp_reg(S2, S0))
            self.e(A.cset(S1, A.NE, True))
            if nbits < 64:
                self.e(A.sbfx(S0, S3, 0, nbits))
                self.e(A.cmp_reg(S0, S3))
                self.e(A.cset(S0, A.NE, True))
                self.e(A.orr_reg(S1, S1, S0))
        else:
            self.e(A.cmp_imm(S2, 0))
            self.e(A.cset(S1, A.NE, True))
            lim = nbits - 1 if rs else nbits
            if lim < 64:
                self.e(A.lsr_imm(S0, S3, lim))
                self.e(A.cmp_imm(S0, 0))
                self.e(A.cset(S0, A.NE, True))
                self.e(A.orr_reg(S1, S1, S0))
        self.e(A.mov_reg(rp, S1, False))

    # ---- atomics
    def e_atomic_rmw(self, n):
        op, post = n.val
        p, v = n.lst
        ty = n.ty
        sz = ty.size if ty.kind != PTR else 8
        self.gen_expr(p)
        self.gen_expr(v)
        rv = self.ipop()
        rp = self.itop()
        if op == 'add':
            self.e(A.ldaddal(rv, S0, rp, sz))
        elif op == 'sub':
            self.e(A.neg(S1, rv, sz == 8))
            self.e(A.ldaddal(S1, S0, rp, sz))
        elif op == 'and':
            self.e(A.mvn(S1, rv, sz == 8))
            self.e(A.ldclral(S1, S0, rp, sz))
        elif op == 'or':
            self.e(A.ldsetal(rv, S0, rp, sz))
        elif op == 'xor':
            self.e(A.ldeoral(rv, S0, rp, sz))
        elif op == 'xchg':
            self.e(A.swpal(rv, S0, rp, sz))
        elif op == 'nand':
            loop = self.new_label()
            self.bind(loop)
            self.e(A.ldaxr(S0, rp, sz))
            self.e(A.and_reg(S1, S0, rv, sz == 8))
            self.e(A.mvn(S1, S1, sz == 8))
            self.e(A.stlxr(S2, S1, rp, sz))
            self.cbnz(S2, loop, False)
        x = sz == 8
        if post:
            if op == 'add':
                self.e(A.add_reg(rp, S0, rv, x))
            elif op == 'sub':
                self.e(A.sub_reg(rp, S0, rv, x))
            elif op == 'and':
                self.e(A.and_reg(rp, S0, rv, x))
            elif op == 'or':
                self.e(A.orr_reg(rp, S0, rv, x))
            elif op == 'xor':
                self.e(A.eor_reg(rp, S0, rv, x))
            elif op == 'nand':
                self.e(A.mov_reg(rp, S1, x))
            else:
                self.e(A.mov_reg(rp, S0, x))
        else:
            self.e(A.mov_reg(rp, S0, x))
        if sz < 4:
            self.extend_small(rp, ty)

    def e_atomic_cas(self, n):
        mode = n.val
        p, exp, des = n.lst
        ty = des.ty
        sz = ty.size if ty.kind != PTR else 8
        x = sz == 8
        self.gen_expr(p)
        if mode == 'exch':
            self.gen_expr(exp)   # pointer to expected
            self.gen_expr(des)
            rd = self.ipop()
            re = self.ipop()
            rp = self.itop()
            self.ldst({1: 'ldrb', 2: 'ldrh', 4: 'ldrw', 8: 'ldrx'}[sz], S0, re, 0)
            self.e(A.mov_reg(S1, S0, x))
            self.e(A.casal(S0, rd, rp, sz))
            self.e(A.cmp_reg(S0, S1, x) if sz >= 4 else A.cmp_reg(S0, S1, False))
            ok = self.new_label()
            self.bcond(A.EQ, ok)
            self.ldst({1: 'strb', 2: 'strh', 4: 'strw', 8: 'strx'}[sz], S0, re, 0)
            self.bind(ok)
            self.e(A.cset(rp, A.EQ))
            return
        self.gen_expr(exp)
        self.gen_expr(des)
        rd = self.ipop()
        re = self.ipop()
        rp = self.itop()
        if sz < 4:
            # cas compares only the low bytes; normalize expected
            if sz == 1:
                self.e(A.uxtb(S1, re))
            else:
                self.e(A.uxth(S1, re))
        else:
            self.e(A.mov_reg(S1, re, x))
        self.e(A.mov_reg(S0, S1, x))
        self.e(A.casal(S0, rd, rp, sz))
        if mode == 'bool':
            self.e(A.cmp_reg(S0, S1, x))
            self.e(A.cset(rp, A.EQ))
        else:
            self.e(A.mov_reg(rp, S0, x))
            if sz < 4:
                self.extend_small(rp, n.ty)

    def e_atomic_load(self, n):
        p = n.lst[0]
        ty = n.ty
        sz = ty.size if ty.kind != PTR else 8
        self.gen_expr(p)
        r = self.itop()
        self.e(A.ldar(r, r, sz))
        if sz < 4:
            self.extend_small(r, ty)

    def e_atomic_assign(self, n):
        p, v = n.lst
        ty = n.ty
        sz = ty.size if ty.kind != PTR else 8
        self.gen_expr(v)
        self.gen_expr(p)
        rp = self.ipop()
        rv = self.itop()
        self.e(A.stlr(rv, rp, sz))

    def e_atomic_store(self, n):
        p, v = n.lst
        ty = v.ty
        sz = ty.size if ty.kind != PTR else 8
        self.gen_expr(p)
        self.gen_expr(v)
        rv = self.ipop()
        rp = self.ipop()
        self.e(A.stlr(rv, rp, sz))
