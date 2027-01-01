"""AArch64 instruction encoders (return 32-bit ints)."""

SP = 31
ZR = 31
FP = 29
LR = 30

EQ, NE, HS, LO, MI, PL, VS, VC, HI, LS, GE, LT, GT, LE, AL = range(15)
CS, CC = HS, LO


def inv(c):
    return c ^ 1


def _sf(x):
    return 0x80000000 if x else 0


# ---- arithmetic immediate
def add_imm(rd, rn, imm, x=True, shift=0):
    return 0x11000000 | _sf(x) | (shift << 22) | ((imm & 0xfff) << 10) | (rn << 5) | rd


def adds_imm(rd, rn, imm, x=True, shift=0):
    return 0x31000000 | _sf(x) | (shift << 22) | ((imm & 0xfff) << 10) | (rn << 5) | rd


def sub_imm(rd, rn, imm, x=True, shift=0):
    return 0x51000000 | _sf(x) | (shift << 22) | ((imm & 0xfff) << 10) | (rn << 5) | rd


def subs_imm(rd, rn, imm, x=True, shift=0):
    return 0x71000000 | _sf(x) | (shift << 22) | ((imm & 0xfff) << 10) | (rn << 5) | rd


def cmp_imm(rn, imm, x=True):
    return subs_imm(ZR, rn, imm, x)


def cmn_imm(rn, imm, x=True):
    return adds_imm(ZR, rn, imm, x)


# ---- arithmetic shifted register
def add_reg(rd, rn, rm, x=True, shift=0, amt=0):
    return 0x0B000000 | _sf(x) | (shift << 22) | (rm << 16) | (amt << 10) | (rn << 5) | rd


def adds_reg(rd, rn, rm, x=True):
    return 0x2B000000 | _sf(x) | (rm << 16) | (rn << 5) | rd


def sub_reg(rd, rn, rm, x=True, shift=0, amt=0):
    return 0x4B000000 | _sf(x) | (shift << 22) | (rm << 16) | (amt << 10) | (rn << 5) | rd


def subs_reg(rd, rn, rm, x=True):
    return 0x6B000000 | _sf(x) | (rm << 16) | (rn << 5) | rd


def cmp_reg(rn, rm, x=True):
    return subs_reg(ZR, rn, rm, x)


def add_ext(rd, rn, rm, x=True, option=3, amt=0):
    # ADD (extended register) - allows SP as rn/rd
    return 0x0B200000 | _sf(x) | (rm << 16) | (option << 13) | (amt << 10) | (rn << 5) | rd


def sub_ext(rd, rn, rm, x=True, option=3, amt=0):
    return 0x4B200000 | _sf(x) | (rm << 16) | (option << 13) | (amt << 10) | (rn << 5) | rd


def neg(rd, rm, x=True):
    return sub_reg(rd, ZR, rm, x)


# ---- logical shifted register
def and_reg(rd, rn, rm, x=True):
    return 0x0A000000 | _sf(x) | (rm << 16) | (rn << 5) | rd


def orr_reg(rd, rn, rm, x=True, shift=0, amt=0):
    return 0x2A000000 | _sf(x) | (shift << 22) | (rm << 16) | (amt << 10) | (rn << 5) | rd


def eor_reg(rd, rn, rm, x=True):
    return 0x4A000000 | _sf(x) | (rm << 16) | (rn << 5) | rd


def ands_reg(rd, rn, rm, x=True):
    return 0x6A000000 | _sf(x) | (rm << 16) | (rn << 5) | rd


def tst_reg(rn, rm, x=True):
    return ands_reg(ZR, rn, rm, x)


def orn_reg(rd, rn, rm, x=True):
    return 0x2A200000 | _sf(x) | (rm << 16) | (rn << 5) | rd


def bic_reg(rd, rn, rm, x=True):
    return 0x0A200000 | _sf(x) | (rm << 16) | (rn << 5) | rd


def mvn(rd, rm, x=True):
    return orn_reg(rd, ZR, rm, x)


def mov_reg(rd, rm, x=True):
    return orr_reg(rd, ZR, rm, x)


def mov_sp(rd, rn):
    # mov to/from sp: add rd, rn, #0
    return add_imm(rd, rn, 0, True)


# ---- multiply / divide
def madd(rd, rn, rm, ra, x=True):
    return 0x1B000000 | _sf(x) | (rm << 16) | (ra << 10) | (rn << 5) | rd


def msub(rd, rn, rm, ra, x=True):
    return 0x1B008000 | _sf(x) | (rm << 16) | (ra << 10) | (rn << 5) | rd


def mul(rd, rn, rm, x=True):
    return madd(rd, rn, rm, ZR, x)


def smulh(rd, rn, rm):
    return 0x9B407C00 | (rm << 16) | (rn << 5) | rd


def umulh(rd, rn, rm):
    return 0x9BC07C00 | (rm << 16) | (rn << 5) | rd


def smull(rd, rn, rm):
    return 0x9B200000 | (rm << 16) | (ZR << 10) | (rn << 5) | rd


def umull(rd, rn, rm):
    return 0x9BA00000 | (rm << 16) | (ZR << 10) | (rn << 5) | rd


def sdiv(rd, rn, rm, x=True):
    return 0x1AC00C00 | _sf(x) | (rm << 16) | (rn << 5) | rd


def udiv(rd, rn, rm, x=True):
    return 0x1AC00800 | _sf(x) | (rm << 16) | (rn << 5) | rd


def lslv(rd, rn, rm, x=True):
    return 0x1AC02000 | _sf(x) | (rm << 16) | (rn << 5) | rd


def lsrv(rd, rn, rm, x=True):
    return 0x1AC02400 | _sf(x) | (rm << 16) | (rn << 5) | rd


def asrv(rd, rn, rm, x=True):
    return 0x1AC02800 | _sf(x) | (rm << 16) | (rn << 5) | rd


def rorv(rd, rn, rm, x=True):
    return 0x1AC02C00 | _sf(x) | (rm << 16) | (rn << 5) | rd


def clz(rd, rn, x=True):
    return 0x5AC01000 | _sf(x) | (rn << 5) | rd


def rbit(rd, rn, x=True):
    return 0x5AC00000 | _sf(x) | (rn << 5) | rd


def rev(rd, rn, x=True):
    return (0xDAC00C00 if x else 0x5AC00800) | (rn << 5) | rd


def rev16(rd, rn, x=True):
    return 0x5AC00400 | _sf(x) | (rn << 5) | rd


def cls(rd, rn, x=True):
    return 0x5AC01400 | _sf(x) | (rn << 5) | rd


# ---- bitfield
def sbfm(rd, rn, immr, imms, x=True):
    return (0x93400000 if x else 0x13000000) | (immr << 16) | (imms << 10) | (rn << 5) | rd


def ubfm(rd, rn, immr, imms, x=True):
    return (0xD3400000 if x else 0x53000000) | (immr << 16) | (imms << 10) | (rn << 5) | rd


def bfm(rd, rn, immr, imms, x=True):
    return (0xB3400000 if x else 0x33000000) | (immr << 16) | (imms << 10) | (rn << 5) | rd


def sxtb(rd, rn, x=False):
    return sbfm(rd, rn, 0, 7, x)


def sxth(rd, rn, x=False):
    return sbfm(rd, rn, 0, 15, x)


def sxtw(rd, rn):
    return sbfm(rd, rn, 0, 31, True)


def uxtb(rd, rn):
    return ubfm(rd, rn, 0, 7, False)


def uxth(rd, rn):
    return ubfm(rd, rn, 0, 15, False)


def uxtw(rd, rn):
    return mov_reg(rd, rn, False)


def lsl_imm(rd, rn, s, x=True):
    bits = 64 if x else 32
    s &= bits - 1
    return ubfm(rd, rn, (bits - s) % bits, bits - 1 - s, x)


def lsr_imm(rd, rn, s, x=True):
    bits = 64 if x else 32
    return ubfm(rd, rn, s, bits - 1, x)


def asr_imm(rd, rn, s, x=True):
    bits = 64 if x else 32
    return sbfm(rd, rn, s, bits - 1, x)


def ubfx(rd, rn, lsb, width, x=True):
    return ubfm(rd, rn, lsb, lsb + width - 1, x)


def sbfx(rd, rn, lsb, width, x=True):
    return sbfm(rd, rn, lsb, lsb + width - 1, x)


def bfi(rd, rn, lsb, width, x=True):
    bits = 64 if x else 32
    return bfm(rd, rn, (bits - lsb) % bits, width - 1, x)


# ---- conditional select
def csel(rd, rn, rm, cond, x=True):
    return 0x1A800000 | _sf(x) | (rm << 16) | (cond << 12) | (rn << 5) | rd


def csinc(rd, rn, rm, cond, x=True):
    return 0x1A800400 | _sf(x) | (rm << 16) | (cond << 12) | (rn << 5) | rd


def csinv(rd, rn, rm, cond, x=True):
    return 0x5A800000 | _sf(x) | (rm << 16) | (cond << 12) | (rn << 5) | rd


def csneg(rd, rn, rm, cond, x=True):
    return 0x5A800400 | _sf(x) | (rm << 16) | (cond << 12) | (rn << 5) | rd


def cset(rd, cond, x=False):
    return csinc(rd, ZR, ZR, inv(cond), x)


def csetm(rd, cond, x=False):
    return csinv(rd, ZR, ZR, inv(cond), x)


# ---- move wide
def movz(rd, imm16, hw=0, x=True):
    return (0xD2800000 if x else 0x52800000) | (hw << 21) | ((imm16 & 0xffff) << 5) | rd


def movn(rd, imm16, hw=0, x=True):
    return (0x92800000 if x else 0x12800000) | (hw << 21) | ((imm16 & 0xffff) << 5) | rd


def movk(rd, imm16, hw=0, x=True):
    return (0xF2800000 if x else 0x72800000) | (hw << 21) | ((imm16 & 0xffff) << 5) | rd


def adr(rd, off):
    off &= 0x1fffff
    return 0x10000000 | ((off & 3) << 29) | ((off >> 2) << 5) | rd


def adrp(rd, off=0):
    off &= 0x1fffff
    return 0x90000000 | ((off & 3) << 29) | ((off >> 2) << 5) | rd


# ---- loads/stores
# unscaled (imm9) base opcodes, indexed by (kind)
LDST = {
    'strb': 0x38000000, 'ldrb': 0x38400000, 'ldrsbx': 0x38800000, 'ldrsbw': 0x38C00000,
    'strh': 0x78000000, 'ldrh': 0x78400000, 'ldrshx': 0x78800000, 'ldrshw': 0x78C00000,
    'strw': 0xB8000000, 'ldrw': 0xB8400000, 'ldrsw': 0xB8800000,
    'strx': 0xF8000000, 'ldrx': 0xF8400000,
    'strs': 0xBC000000, 'ldrs': 0xBC400000, 'strd': 0xFC000000, 'ldrd': 0xFC400000,
    'strq': 0x3C800000, 'ldrq': 0x3CC00000,
    'strb_f': 0x3C000000, 'ldrb_f': 0x3C400000, 'strh_f': 0x7C000000, 'ldrh_f': 0x7C400000,
}
LDST_SIZE = {'strb': 1, 'ldrb': 1, 'ldrsbx': 1, 'ldrsbw': 1, 'strh': 2, 'ldrh': 2, 'ldrshx': 2, 'ldrshw': 2,
             'strw': 4, 'ldrw': 4, 'ldrsw': 4, 'strx': 8, 'ldrx': 8, 'strs': 4, 'ldrs': 4, 'strd': 8, 'ldrd': 8,
             'strq': 16, 'ldrq': 16, 'strb_f': 1, 'ldrb_f': 1, 'strh_f': 2, 'ldrh_f': 2}


def ldst_unscaled(op, rt, rn, imm9):
    return LDST[op] | ((imm9 & 0x1ff) << 12) | (rn << 5) | rt


def ldst_uimm(op, rt, rn, imm):
    """Unsigned scaled offset form; imm is byte offset (must be multiple of size)."""
    sz = LDST_SIZE[op]
    return (LDST[op] + 0x01000000) | ((imm // sz) << 10) | (rn << 5) | rt


def ldst_reg(op, rt, rn, rm, shift=False):
    # register offset, LSL (option=011)
    return LDST[op] | 0x00200800 | (rm << 16) | (3 << 13) | ((1 if shift else 0) << 12) | (rn << 5) | rt


def ldst_post(op, rt, rn, imm9):
    return LDST[op] | ((imm9 & 0x1ff) << 12) | (1 << 10) | (rn << 5) | rt


def ldst_pre(op, rt, rn, imm9):
    return LDST[op] | ((imm9 & 0x1ff) << 12) | (3 << 10) | (rn << 5) | rt


def stp(rt, rt2, rn, imm, mode='off', fp=False):
    base = {'off': 0xA9000000, 'pre': 0xA9800000, 'post': 0xA8800000}[mode]
    if fp:
        base = {'off': 0x6D000000, 'pre': 0x6D800000, 'post': 0x6C800000}[mode]
    return base | (((imm // 8) & 0x7f) << 15) | (rt2 << 10) | (rn << 5) | rt


def ldp(rt, rt2, rn, imm, mode='off', fp=False):
    base = {'off': 0xA9400000, 'pre': 0xA9C00000, 'post': 0xA8C00000}[mode]
    if fp:
        base = {'off': 0x6D400000, 'pre': 0x6DC00000, 'post': 0x6CC00000}[mode]
    return base | (((imm // 8) & 0x7f) << 15) | (rt2 << 10) | (rn << 5) | rt


# ---- branches
def b(off):
    return 0x14000000 | ((off >> 2) & 0x3ffffff)


def bl(off):
    return 0x94000000 | ((off >> 2) & 0x3ffffff)


def br(rn):
    return 0xD61F0000 | (rn << 5)


def blr(rn):
    return 0xD63F0000 | (rn << 5)


def ret(rn=LR):
    return 0xD65F0000 | (rn << 5)


def bcond(cond, off):
    return 0x54000000 | (((off >> 2) & 0x7ffff) << 5) | cond


def cbz(rt, off, x=True):
    return (0xB4000000 if x else 0x34000000) | (((off >> 2) & 0x7ffff) << 5) | rt


def cbnz(rt, off, x=True):
    return (0xB5000000 if x else 0x35000000) | (((off >> 2) & 0x7ffff) << 5) | rt


def tbz(rt, bit, off):
    return 0x36000000 | ((bit >> 5) << 31) | ((bit & 31) << 19) | (((off >> 2) & 0x3fff) << 5) | rt


def tbnz(rt, bit, off):
    return 0x37000000 | ((bit >> 5) << 31) | ((bit & 31) << 19) | (((off >> 2) & 0x3fff) << 5) | rt


NOP = 0xD503201F
DMB_ISH = 0xD5033BBF
ISB = 0xD5033FDF
YIELD = 0xD503203F


def brk(imm=0):
    return 0xD4200000 | ((imm & 0xffff) << 5)


# ---- floating point (d=True: double, else single)
def _ft(d):
    return 0x00400000 if d else 0


def fadd(rd, rn, rm, d=True):
    return 0x1E202800 | _ft(d) | (rm << 16) | (rn << 5) | rd


def fsub(rd, rn, rm, d=True):
    return 0x1E203800 | _ft(d) | (rm << 16) | (rn << 5) | rd


def fmul(rd, rn, rm, d=True):
    return 0x1E200800 | _ft(d) | (rm << 16) | (rn << 5) | rd


def fdiv(rd, rn, rm, d=True):
    return 0x1E201800 | _ft(d) | (rm << 16) | (rn << 5) | rd


def fneg(rd, rn, d=True):
    return 0x1E214000 | _ft(d) | (rn << 5) | rd


def fabs(rd, rn, d=True):
    return 0x1E20C000 | _ft(d) | (rn << 5) | rd


def fsqrt(rd, rn, d=True):
    return 0x1E21C000 | _ft(d) | (rn << 5) | rd


def fmov(rd, rn, d=True):
    return 0x1E204000 | _ft(d) | (rn << 5) | rd


def fcmp(rn, rm, d=True):
    return 0x1E202000 | _ft(d) | (rm << 16) | (rn << 5)


def fcmp_zero(rn, d=True):
    return 0x1E202008 | _ft(d) | (rn << 5)


def fcsel(rd, rn, rm, cond, d=True):
    return 0x1E200C00 | _ft(d) | (rm << 16) | (cond << 12) | (rn << 5) | rd


def fcvt_ds(rd, rn):
    """double -> single"""
    return 0x1E624000 | (rn << 5) | rd


def fcvt_sd(rd, rn):
    """single -> double"""
    return 0x1E22C000 | (rn << 5) | rd


def scvtf(rd, rn, d=True, x=True):
    return 0x1E220000 | _sf(x) | _ft(d) | (rn << 5) | rd


def ucvtf(rd, rn, d=True, x=True):
    return 0x1E230000 | _sf(x) | _ft(d) | (rn << 5) | rd


def fcvtzs(rd, rn, d=True, x=True):
    return 0x1E380000 | _sf(x) | _ft(d) | (rn << 5) | rd


def fcvtzu(rd, rn, d=True, x=True):
    return 0x1E390000 | _sf(x) | _ft(d) | (rn << 5) | rd


def fmov_to_gp(rd, rn, d=True):
    # fmov xd, dn / fmov wd, sn
    return (0x9E660000 if d else 0x1E260000) | (rn << 5) | rd


def fmov_from_gp(rd, rn, d=True):
    # fmov dd, xn / fmov sd, wn
    return (0x9E670000 if d else 0x1E270000) | (rn << 5) | rd


def frintx(rd, rn, d=True):
    return 0x1E274000 | _ft(d) | (rn << 5) | rd


def frintz(rd, rn, d=True):
    return 0x1E25C000 | _ft(d) | (rn << 5) | rd


# ---- atomics (LSE, acquire+release)
def _asz(size):
    return {1: 0x00000000, 2: 0x40000000, 4: 0x80000000, 8: 0xC0000000}[size]


def ldaddal(rs, rt, rn, size):
    return 0x38E00000 | _asz(size) | (rs << 16) | (rn << 5) | rt


def ldclral(rs, rt, rn, size):
    return 0x38E01000 | _asz(size) | (rs << 16) | (rn << 5) | rt


def ldeoral(rs, rt, rn, size):
    return 0x38E02000 | _asz(size) | (rs << 16) | (rn << 5) | rt


def ldsetal(rs, rt, rn, size):
    return 0x38E03000 | _asz(size) | (rs << 16) | (rn << 5) | rt


def swpal(rs, rt, rn, size):
    return 0x38E08000 | _asz(size) | (rs << 16) | (rn << 5) | rt


def casal(rs, rt, rn, size):
    return 0x08E0FC00 | _asz(size) | (rs << 16) | (rn << 5) | rt


def ldar(rt, rn, size):
    return 0x08DFFC00 | _asz(size) | (rn << 5) | rt


def stlr(rt, rn, size):
    return 0x089FFC00 | _asz(size) | (rn << 5) | rt


def ldaxr(rt, rn, size):
    return 0x085FFC00 | _asz(size) | (rn << 5) | rt


def stlxr(rs, rt, rn, size):
    return 0x0800FC00 | _asz(size) | (rs << 16) | (rn << 5) | rt


# ---- SIMD helpers
def cnt8b(rd, rn):
    return 0x0E205800 | (rn << 5) | rd


def addv8b(rd, rn):
    return 0x0E31B800 | (rn << 5) | rd


def mov_vec16(rd, rn):
    # orr vd.16b, vn.16b, vn.16b
    return 0x4EA01C00 | (rn << 16) | (rn << 5) | rd


def encode_logical_imm(v, x=True):
    """Return (N, immr, imms) for a logical immediate, or None."""
    size = 64 if x else 32
    v &= (1 << size) - 1
    if v == 0 or v == (1 << size) - 1:
        return None
    # find element size
    esize = size
    while esize > 2:
        half = esize // 2
        mask = (1 << half) - 1
        if (v & mask) == ((v >> half) & mask):
            esize = half
        else:
            break
    mask = (1 << esize) - 1
    elem = v & mask
    # elem must be a rotated run of ones
    ones = bin(elem).count('1')
    if ones == 0 or ones == esize:
        return None
    # find rotation r such that ror(elem, r) == (1<<ones)-1 ... we need immr where elem = ror(ones_pattern, immr)
    pat = (1 << ones) - 1
    for r in range(esize):
        rot = ((pat >> r) | (pat << (esize - r))) & mask
        if rot == elem:
            immr = r
            break
    else:
        return None
    if esize == 64:
        n = 1
        imms = ones - 1
    else:
        n = 0
        imms = ((~(esize * 2 - 1)) & 0x3f) | (ones - 1)
        imms &= 0x3f
    return n, immr, imms


def and_imm(rd, rn, enc, x=True):
    n, immr, imms = enc
    return (0x92000000 if x else 0x12000000) | (n << 22) | (immr << 16) | (imms << 10) | (rn << 5) | rd


def orr_imm(rd, rn, enc, x=True):
    n, immr, imms = enc
    return (0xB2000000 if x else 0x32000000) | (n << 22) | (immr << 16) | (imms << 10) | (rn << 5) | rd


def eor_imm(rd, rn, enc, x=True):
    n, immr, imms = enc
    return (0xD2000000 if x else 0x52000000) | (n << 22) | (immr << 16) | (imms << 10) | (rn << 5) | rd


def ands_imm(rd, rn, enc, x=True):
    n, immr, imms = enc
    return (0xF2000000 if x else 0x72000000) | (n << 22) | (immr << 16) | (imms << 10) | (rn << 5) | rd


def extr(rd, rn, rm, lsb):
    return 0x93C00000 | (rm << 16) | (lsb << 10) | (rn << 5) | rd


def adc(rd, rn, rm, x=True):
    return (0x9A000000 if x else 0x1A000000) | (rm << 16) | (rn << 5) | rd


def sbc(rd, rn, rm, x=True):
    return (0xDA000000 if x else 0x5A000000) | (rm << 16) | (rn << 5) | rd


def sbcs(rd, rn, rm, x=True):
    return (0xFA000000 if x else 0x7A000000) | (rm << 16) | (rn << 5) | rd


def ccmp_eq_reg(rn, rm, x=True):
    """ccmp rn, rm, #0, eq  (if EQ compare, else set flags to nzcv=0 -> NE)"""
    return (0xFA400000 if x else 0x7A400000) | (rm << 16) | (A_EQ << 12) | (rn << 5) | 0


A_EQ = 0
