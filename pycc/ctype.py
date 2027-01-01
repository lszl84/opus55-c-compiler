"""C type representation (Apple arm64 ABI: LP64, char signed, long double == double)."""

VOID, BOOL, CHAR, SHORT, INT, LONG, LLONG, INT128, FLOAT, DOUBLE, LDOUBLE, ENUM, PTR, ARRAY, FUNC, STRUCT, UNION = range(17)

KIND_NAMES = ['void', '_Bool', 'char', 'short', 'int', 'long', 'long long', '__int128', 'float', 'double',
              'long double', 'enum', 'ptr', 'array', 'func', 'struct', 'union']

INTEGER_KINDS = frozenset((BOOL, CHAR, SHORT, INT, LONG, LLONG, INT128, ENUM))
FLOAT_KINDS = frozenset((FLOAT, DOUBLE, LDOUBLE))
ARITH_KINDS = INTEGER_KINDS | FLOAT_KINDS
SCALAR_KINDS = ARITH_KINDS | frozenset((PTR,))


class Type:
    __slots__ = ('kind', 'size', 'align', 'unsigned', 'base', 'len', 'params', 'variadic', 'ret',
                 'const', 'volatile', 'restrict', 'atomic', 'oldstyle', 'vla_len', 'vla_size',
                 'rec', 'name', 'explicit_sign', 'is_plain_char', 'complex', 'attrs', 'origin',
                 'bitint', 'vector', 'pobjs')

    def __init__(self, kind, size=0, align=1, unsigned=False):
        self.kind = kind
        self.size = size
        self.align = align
        self.unsigned = unsigned
        self.base = None
        self.len = None
        self.params = None
        self.variadic = False
        self.ret = None
        self.const = False
        self.volatile = False
        self.restrict = False
        self.atomic = False
        self.oldstyle = False
        self.vla_len = None    # Node computing number of elements (VLA)
        self.vla_size = None   # local Obj holding computed byte size (VLA)
        self.rec = None
        self.name = None
        self.explicit_sign = False
        self.is_plain_char = False
        self.complex = False
        self.attrs = None
        self.origin = None
        self.bitint = 0
        self.vector = False
        self.pobjs = None

    def copy(self):
        t = object.__new__(type(self))
        for s in _SLOTS:
            setattr(t, s, getattr(self, s))
        return t

    # helpers
    def is_integer(self):
        return self.kind in INTEGER_KINDS

    def is_float(self):
        return self.kind in FLOAT_KINDS

    def is_arith(self):
        return self.kind in ARITH_KINDS

    def is_scalar(self):
        return self.kind in SCALAR_KINDS

    def is_ptr(self):
        return self.kind == PTR

    def is_record(self):
        return self.kind == STRUCT or self.kind == UNION

    def is_array(self):
        return self.kind == ARRAY

    def is_func(self):
        return self.kind == FUNC

    def is_void(self):
        return self.kind == VOID

    def is_vla(self):
        return self.kind == ARRAY and self.vla_len is not None

    def has_vla(self):
        t = self
        while t.kind == ARRAY:
            if t.vla_len is not None:
                return True
            t = t.base
        return False

    def unqual(self):
        if not (self.const or self.volatile or self.restrict or self.atomic):
            return self
        t = self.copy()
        t.const = t.volatile = t.restrict = t.atomic = False
        return t

    def qualified(self, const=False, volatile=False, restrict=False, atomic=False):
        if self.kind == ARRAY and (const or volatile):
            nb = self.base.qualified(const, volatile)
            if nb is self.base:
                return self
            t = self.copy()
            t.base = nb
            return t
        if (const and not self.const) or (volatile and not self.volatile) or (restrict and not self.restrict) or (atomic and not self.atomic):
            t = self.copy()
            t.const = self.const or const
            t.volatile = self.volatile or volatile
            t.restrict = self.restrict or restrict
            t.atomic = self.atomic or atomic
            return t
        return self

    def __repr__(self):
        return type_str(self)


_SLOTS = Type.__slots__


class Record:
    """Shared body of a struct/union type."""
    __slots__ = ('tag', 'members', 'size', 'align', 'complete', 'packed', 'flexible', 'is_union', 'id', 'attr_align', 'transparent')
    _next = 0

    def __init__(self, tag, is_union):
        self.tag = tag
        self.members = []
        self.size = 0
        self.align = 1
        self.complete = False
        self.packed = False
        self.flexible = False
        self.is_union = is_union
        self.attr_align = 0
        self.transparent = False
        Record._next += 1
        self.id = Record._next


class RecType(Type):
    __slots__ = ()

    @property
    def size(self):
        return self.rec.size

    @size.setter
    def size(self, v):
        pass

    @property
    def align(self):
        return self.rec.align

    @align.setter
    def align(self, v):
        pass


class Member:
    __slots__ = ('name', 'ty', 'offset', 'bit_width', 'bit_offset', 'is_bitfield', 'align', 'idx', 'anon', 'csize')

    def __init__(self, name, ty, offset=0):
        self.name = name
        self.ty = ty
        self.offset = offset
        self.bit_width = 0
        self.bit_offset = 0
        self.is_bitfield = False
        self.align = ty.align if ty is not None else 1
        self.idx = 0
        self.anon = False
        self.csize = 0

    def __repr__(self):
        return 'Member(%s@%d)' % (self.name, self.offset)


def _mk(kind, size, unsigned=False):
    return Type(kind, size, size if size else 1, unsigned)


ty_void = _mk(VOID, 0)
ty_void.size = 1  # GNU: sizeof(void) == 1
ty_bool = _mk(BOOL, 1, True)
ty_char = _mk(CHAR, 1)
ty_char.is_plain_char = True
ty_schar = _mk(CHAR, 1)
ty_schar.explicit_sign = True
ty_uchar = _mk(CHAR, 1, True)
ty_short = _mk(SHORT, 2)
ty_ushort = _mk(SHORT, 2, True)
ty_int = _mk(INT, 4)
ty_uint = _mk(INT, 4, True)
ty_long = _mk(LONG, 8)
ty_ulong = _mk(LONG, 8, True)
ty_llong = _mk(LLONG, 8)
ty_ullong = _mk(LLONG, 8, True)
ty_int128 = _mk(INT128, 16)
ty_uint128 = _mk(INT128, 16, True)
ty_float = _mk(FLOAT, 4)
ty_double = _mk(DOUBLE, 8)
ty_ldouble = _mk(LDOUBLE, 8)


def pointer_to(base):
    t = Type(PTR, 8, 8, True)
    t.base = base
    return t


def array_of(base, n):
    t = Type(ARRAY, 0, base.align)
    t.base = base
    t.len = n
    if n is not None and n >= 0:
        t.size = base.size * n
    else:
        t.size = 0
    return t


def vla_of(base, len_node):
    t = Type(ARRAY, 8, base.align)
    t.base = base
    t.vla_len = len_node
    return t


def func_type(ret, params, variadic, oldstyle=False):
    t = Type(FUNC, 1, 1)
    t.ret = ret
    t.params = params      # list of (name, Type)
    t.variadic = variadic
    t.oldstyle = oldstyle
    return t


def new_record(tag, is_union):
    t = RecType(UNION if is_union else STRUCT)
    t.rec = Record(tag, is_union)
    return t


def enum_type():
    t = Type(ENUM, 4, 4, True)
    return t


def int_rank(t):
    k = t.kind
    if k == ENUM:
        return 3 if t.size <= 4 else 5
    return {BOOL: 0, CHAR: 1, SHORT: 2, INT: 3, LONG: 4, LLONG: 5, INT128: 6}[k]


def is_compatible(a, b, quals=True):
    if a is b:
        return True
    if quals and (a.const != b.const or a.volatile != b.volatile or a.restrict != b.restrict):
        return False
    if a.kind == ENUM and b.kind in (INT,) :
        return a.unsigned == b.unsigned and b.size == a.size
    if b.kind == ENUM and a.kind in (INT,):
        return a.unsigned == b.unsigned and b.size == a.size
    if a.kind != b.kind:
        return False
    k = a.kind
    if k in (CHAR, SHORT, INT, LONG, LLONG, INT128, BOOL):
        if a.unsigned != b.unsigned:
            return False
        if k == CHAR and (a.is_plain_char != b.is_plain_char):
            return False
        return True
    if k in (FLOAT, DOUBLE, LDOUBLE, VOID):
        return a.complex == b.complex
    if k == ENUM:
        return a.rec is b.rec if (a.rec is not None or b.rec is not None) else a.unsigned == b.unsigned
    if k == PTR:
        return is_compatible(a.base, b.base)
    if k == ARRAY:
        if not is_compatible(a.base, b.base):
            return False
        if a.len is not None and b.len is not None and a.len >= 0 and b.len >= 0 and a.vla_len is None and b.vla_len is None:
            return a.len == b.len
        return True
    if k in (STRUCT, UNION):
        return a.rec is b.rec
    if k == FUNC:
        if not is_compatible(a.ret, b.ret):
            return False
        if a.oldstyle or b.oldstyle:
            return True
        if a.variadic != b.variadic or len(a.params) != len(b.params):
            return False
        for (n1, t1), (n2, t2) in zip(a.params, b.params):
            if not is_compatible(t1.unqual(), t2.unqual()):
                return False
        return True
    return False


def type_str(t):
    q = ''
    if t.const:
        q += 'const '
    if t.volatile:
        q += 'volatile '
    k = t.kind
    if k == PTR:
        return type_str(t.base) + ' *' + (' const' if t.const else '')
    if k == ARRAY:
        return '%s[%s]' % (type_str(t.base), '' if t.len is None else t.len)
    if k == FUNC:
        return '%s(%s%s)' % (type_str(t.ret), ', '.join(type_str(p[1]) for p in t.params), ', ...' if t.variadic else '')
    if k in (STRUCT, UNION):
        return q + ('struct ' if k == STRUCT else 'union ') + (t.rec.tag or '<anon>')
    if k == ENUM:
        return q + 'enum'
    s = KIND_NAMES[k]
    if t.unsigned and k not in (BOOL,):
        s = 'unsigned ' + s
    if t.complex:
        s = '_Complex ' + s
    return q + s


def is_hfa(t):
    """Homogeneous floating-point aggregate: returns (base_kind, count) or None."""
    if t.complex:
        return (FLOAT if t.kind == FLOAT else DOUBLE, 2)
    if not t.is_record() and t.kind != ARRAY:
        return None
    elems = []

    def walk(ty):
        if ty.kind in (FLOAT, DOUBLE, LDOUBLE):
            if ty.complex:
                elems.append(ty.kind)
                elems.append(ty.kind)
            else:
                elems.append(ty.kind)
            return True
        if ty.kind == ARRAY:
            if ty.len is None or ty.len <= 0:
                return ty.len == 0
            for _ in range(ty.len):
                if not walk(ty.base):
                    return False
                if len(elems) > 4:
                    return False
            return True
        if ty.kind in (STRUCT, UNION):
            if ty.kind == UNION:
                # union HFA: all members must be same HFA - rare; treat as non-HFA
                return False
            for m in ty.rec.members:
                if m.is_bitfield:
                    return False
                if not walk(m.ty):
                    return False
                if len(elems) > 4:
                    return False
            return True
        return False

    if t.kind == FLOAT or t.kind == DOUBLE:
        return None
    if not walk(t):
        return None
    if not elems or len(elems) > 4:
        return None
    k0 = elems[0]
    norm = lambda k: DOUBLE if k == LDOUBLE else k
    if any(norm(k) != norm(k0) for k in elems):
        return None
    sz = 4 if k0 == FLOAT else 8
    if len(elems) * sz != t.size:
        return None
    return (norm(k0), len(elems))
