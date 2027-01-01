"""C parser with integrated semantic analysis, producing a typed AST."""
import struct as _struct
from .lexer import ID, NUM, STR, CHR, PUNCT, OTHER, EOF, PRAGMA, CompileError, Tok
from .ctype import *
from .ctype import _mk
from .ast import Node, Obj, GlobalInit
from .cliterals import decode_escapes, char_value

KEYWORDS = set('''
auto break case char const continue default do double else enum extern float for goto if inline
int long register restrict return short signed sizeof static struct switch typedef union unsigned
void volatile while _Alignas _Alignof _Atomic _Bool _Complex _Generic _Imaginary _Noreturn
_Static_assert _Thread_local __attribute__ __asm__ __typeof__ __extension__ __alignof__
__real__ __imag__ __label__ __auto_type __int128 __builtin_va_list _Nonnull _Nullable _Null_unspecified
__thread _BitInt __declspec typeof typeof_unqual __typeof_unqual__ _Float16 __fp16 _Decimal32 _Decimal64 _Decimal128
'''.split())

C23_KEYWORDS = {'bool', 'true', 'false', 'nullptr', 'static_assert', 'alignas', 'alignof',
                'thread_local', 'typeof', 'typeof_unqual', 'constexpr'}

ALIASES = {
    '__const': 'const', '__const__': 'const', '__volatile': 'volatile', '__volatile__': 'volatile',
    '__restrict': 'restrict', '__restrict__': 'restrict', '__inline': 'inline', '__inline__': 'inline',
    '__signed': 'signed', '__signed__': 'signed', '__typeof': '__typeof__', '__asm': '__asm__',
    'asm': '__asm__', '__attribute': '__attribute__', '__alignof': '__alignof__',
    '__complex__': '_Complex', '__complex': '_Complex', '__real': '__real__', '__imag': '__imag__',
    '_Noreturn': '_Noreturn', '__nonnull': '_Nonnull', '__nullable': '_Nullable',
    '__null_unspecified': '_Null_unspecified', '__unaligned': '__unaligned',
    '__typeof_unqual': '__typeof_unqual__',
}

TYPE_KEYWORDS = set('''
void _Bool char short int long float double signed unsigned struct union enum typedef static
extern auto register inline const volatile restrict _Atomic _Alignas _Noreturn _Thread_local
__attribute__ __typeof__ __extension__ _Complex __int128 __builtin_va_list _Nonnull _Nullable
_Null_unspecified __thread __auto_type _BitInt __declspec typeof typeof_unqual __typeof_unqual__ _Float16 __fp16
'''.split())

_BINOP_PREC = {
    '||': 1, '&&': 2, '|': 3, '^': 4, '&': 5, '==': 6, '!=': 6,
    '<': 7, '>': 7, '<=': 7, '>=': 7, '<<': 8, '>>': 8, '+': 9, '-': 9, '*': 10, '/': 10, '%': 10,
}
_BINOP_KIND = {'+': 'add', '-': 'sub', '*': 'mul', '/': 'div', '%': 'mod', '&': 'band', '|': 'bor',
               '^': 'bxor', '<<': 'shl', '>>': 'shr', '==': 'eq', '!=': 'ne', '<': 'lt', '<=': 'le',
               '>': 'gt', '>=': 'ge', '&&': 'land', '||': 'lor'}
_ASSIGN_OPS = {'=': None, '+=': 'add', '-=': 'sub', '*=': 'mul', '/=': 'div', '%=': 'mod',
               '&=': 'band', '|=': 'bor', '^=': 'bxor', '<<=': 'shl', '>>=': 'shr'}


class NotConst(Exception):
    pass


class Typedef:
    __slots__ = ('ty',)

    def __init__(self, ty):
        self.ty = ty


class EnumConst:
    __slots__ = ('val', 'ty')

    def __init__(self, val, ty):
        self.val = val
        self.ty = ty


class Scope:
    __slots__ = ('vars', 'tags', 'labels')

    def __init__(self):
        self.vars = {}
        self.tags = {}
        self.labels = None


class DeclAttr:
    __slots__ = ('storage', 'inline', 'noreturn', 'align', 'tls', 'attrs', 'is_typedef_seen', 'constexpr')

    def __init__(self):
        self.storage = None
        self.inline = False
        self.noreturn = False
        self.align = 0
        self.tls = False
        self.attrs = []
        self.constexpr = False


class Init:
    __slots__ = ('ty', 'expr', 'kids', 'mem', 'is_flex', 'zero')

    def __init__(self, ty, is_flex=False):
        self.ty = ty
        self.expr = None
        self.kids = None
        self.mem = None
        self.is_flex = is_flex
        if ty.kind == ARRAY:
            if ty.len is None or is_flex:
                self.kids = []
            else:
                self.kids = [None] * ty.len if ty.len >= 0 else []
        elif ty.kind in (STRUCT, UNION):
            self.kids = [None] * len(ty.rec.members)


def wrap_int(v, ty):
    if ty.kind == BOOL:
        return 1 if v else 0
    bits = ty.size * 8
    v &= (1 << bits) - 1
    if not ty.unsigned and v >> (bits - 1):
        v -= 1 << bits
    return v


def f32(v):
    try:
        return _struct.unpack('<f', _struct.pack('<f', v))[0]
    except OverflowError:
        return float('inf') if v > 0 else float('-inf')


def is_null_const(n):
    while n.kind == 'cast' and (n.ty.kind == PTR and n.ty.base.kind == VOID or n.ty.is_integer()):
        n = n.a
    return n.kind == 'num' and (n.ty.is_integer() or (n.ty.kind == PTR and n.ty.base.kind == VOID and not n.ty.base.const and not n.ty.base.volatile)) and n.val == 0


LIBC_BUILTINS = {
    # name: (ret, params, variadic)
    'memcpy': ('vp', ['vp', 'cvp', 'sz'], False), 'memmove': ('vp', ['vp', 'cvp', 'sz'], False),
    'memset': ('vp', ['vp', 'i', 'sz'], False), 'memcmp': ('i', ['cvp', 'cvp', 'sz'], False),
    'memchr': ('vp', ['cvp', 'i', 'sz'], False),
    'strlen': ('sz', ['ccp'], False), 'strcmp': ('i', ['ccp', 'ccp'], False),
    'strncmp': ('i', ['ccp', 'ccp', 'sz'], False), 'strcpy': ('cp', ['cp', 'ccp'], False),
    'strncpy': ('cp', ['cp', 'ccp', 'sz'], False), 'strcat': ('cp', ['cp', 'ccp'], False),
    'strncat': ('cp', ['cp', 'ccp', 'sz'], False),
    'strchr': ('cp', ['ccp', 'i'], False), 'strrchr': ('cp', ['ccp', 'i'], False),
    'strstr': ('cp', ['ccp', 'ccp'], False), 'strdup': ('cp', ['ccp'], False),
    'abort': ('v', [], False), 'exit': ('v', ['i'], False), '_exit': ('v', ['i'], False),
    'malloc': ('vp', ['sz'], False), 'calloc': ('vp', ['sz', 'sz'], False), 'realloc': ('vp', ['vp', 'sz'], False),
    'free': ('v', ['vp'], False), 'printf': ('i', ['ccp'], True), 'sprintf': ('i', ['cp', 'ccp'], True),
    'snprintf': ('i', ['cp', 'sz', 'ccp'], True), 'fprintf': ('i', ['vp', 'ccp'], True),
    'puts': ('i', ['ccp'], False), 'putchar': ('i', ['i'], False),
    'abs': ('i', ['i'], False), 'labs': ('l', ['l'], False), 'llabs': ('ll', ['ll'], False),
    'fabs': ('d', ['d'], False), 'fabsf': ('f', ['f'], False), 'fabsl': ('ld', ['ld'], False),
    'sqrt': ('d', ['d'], False), 'sqrtf': ('f', ['f'], False), 'sqrtl': ('ld', ['ld'], False),
    'sin': ('d', ['d'], False), 'cos': ('d', ['d'], False), 'exp': ('d', ['d'], False),
    'log': ('d', ['d'], False), 'pow': ('d', ['d', 'd'], False), 'floor': ('d', ['d'], False),
    'ceil': ('d', ['d'], False), 'copysign': ('d', ['d', 'd'], False), 'copysignf': ('f', ['f', 'f'], False),
    'copysignl': ('ld', ['ld', 'ld'], False),
    'alloca': ('vp', ['sz'], False), 'isdigit': ('i', ['i'], False), 'toupper': ('i', ['i'], False),
    'tolower': ('i', ['i'], False), 'strspn': ('sz', ['ccp', 'ccp'], False), 'strcspn': ('sz', ['ccp', 'ccp'], False),
    'strpbrk': ('cp', ['ccp', 'ccp'], False), 'bzero': ('v', ['vp', 'sz'], False),
    'fmin': ('d', ['d', 'd'], False), 'fmax': ('d', ['d', 'd'], False), 'fmod': ('d', ['d', 'd'], False),
    'round': ('d', ['d'], False), 'trunc': ('d', ['d'], False), 'lround': ('l', ['d'], False),
    'fputs': ('i', ['ccp', 'vp'], False), 'fputc': ('i', ['i', 'vp'], False), 'fwrite': ('sz', ['cvp', 'sz', 'sz', 'vp'], False),
    'vprintf': ('i', ['ccp', 'cp'], False), 'vsnprintf': ('i', ['cp', 'sz', 'ccp', 'cp'], False),
    'vsprintf': ('i', ['cp', 'ccp', 'cp'], False), 'vfprintf': ('i', ['vp', 'ccp', 'cp'], False),
    'stpcpy': ('cp', ['cp', 'ccp'], False), 'strndup': ('cp', ['ccp', 'sz'], False),
    'strnlen': ('sz', ['ccp', 'sz'], False), 'ffs': ('i', ['i'], False),
    'scalbn': ('d', ['d', 'i'], False), 'ldexp': ('d', ['d', 'i'], False), 'frexp': ('d', ['d', 'ip'], False),
    'modf': ('d', ['d', 'dp'], False), 'nan': ('d', ['ccp'], False),
}


def _sig_type(s):
    return {'v': ty_void, 'vp': pointer_to(ty_void), 'cvp': pointer_to(ty_void.qualified(const=True)),
            'sz': ty_ulong, 'i': ty_int, 'l': ty_long, 'll': ty_llong, 'cp': pointer_to(ty_char),
            'ccp': pointer_to(ty_char.qualified(const=True)), 'd': ty_double, 'f': ty_float,
            'ld': ty_ldouble, 'ip': pointer_to(ty_int), 'dp': pointer_to(ty_double)}[s]


class Parser:
    def __init__(self, toks, opts):
        self.toks = toks
        self.pos = 0
        self.opts = opts
        self.std = opts.get('std_version', 201710)
        self.c23 = self.std >= 202311
        self.scopes = [Scope()]
        self.globals = []          # all file-scope objects in declaration order
        self.gmap = {}             # linkage name -> Obj (for merging)
        self.strings = {}          # dedup key -> Obj
        self.cur_fn = None
        self.fn_locals = None
        self.switches = []
        self.pack_stack = []
        self.pack = 0
        self.pragma_weak = []
        self.label_count = 0
        self.static_count = 0
        self.toplevel_asm = []
        self.max_consumed = -1
        self.pragmas = {}
        self.anon_count = 0
        self.implicit_int_ok = opts.get('std_version', 201710) < 199901 or opts.get('gnu89', False)
        self.warn_enabled = not opts.get('no_warnings', False)
        self.in_sizeof = 0
        self.static_init = 0
        self.init_pre = []
        self.vla_stmts = None
        # filter pragmas out of the token stream, remember their positions
        clean = []
        pend = []
        kw = set(KEYWORDS)
        if self.c23:
            kw |= C23_KEYWORDS
        self.keywords = kw
        for t in toks:
            if t.kind == PRAGMA:
                pend.append(t)
                continue
            if t.kind == ID:
                a = ALIASES.get(t.text)
                if a is not None:
                    t = t.copy()
                    t.text = a
            if pend:
                self.pragmas[len(clean)] = pend
                pend = []
            clean.append(t)
        if pend:
            self.pragmas[len(clean) - 1] = pend
        self.toks = clean
        self._init_builtin_types()

    def _init_builtin_types(self):
        g = self.scopes[0].vars
        g['__builtin_va_list'] = Typedef(pointer_to(ty_char))
        g['__int128_t'] = Typedef(ty_int128)
        g['__uint128_t'] = Typedef(ty_uint128)

    # ------------------------------------------------------------------
    # token helpers
    def error(self, msg, tok=None):
        if tok is None:
            tok = self.toks[min(self.pos, len(self.toks) - 1)]
        raise CompileError('%s:%d: error: %s' % (tok.file, tok.line, msg))

    def warn(self, msg, tok=None):
        if not self.warn_enabled:
            return
        import sys
        if tok is None:
            tok = self.toks[min(self.pos, len(self.toks) - 1)]
        sys.stderr.write('%s:%d: warning: %s\n' % (tok.file, tok.line, msg))

    def peek(self, k=0):
        return self.toks[self.pos + k]

    def next(self):
        p = self.pos
        t = self.toks[p]
        if p > self.max_consumed:
            self.max_consumed = p
            if p in self.pragmas:
                for pr in self.pragmas[p]:
                    self.do_pragma(pr)
        self.pos = p + 1
        return t

    def is_(self, s):
        t = self.toks[self.pos]
        return t.text == s and t.kind != STR and t.kind != CHR

    def is_at(self, k, s):
        t = self.toks[self.pos + k]
        return t.text == s and t.kind != STR and t.kind != CHR

    def accept(self, s):
        t = self.toks[self.pos]
        if t.text == s and t.kind != STR and t.kind != CHR:
            self.next()
            return True
        return False

    def expect(self, s):
        t = self.toks[self.pos]
        if t.text == s and t.kind != STR and t.kind != CHR:
            return self.next()
        self.error("expected '%s' before '%s'" % (s, t.text or 'end of file'))

    def is_ident(self, t=None):
        if t is None:
            t = self.toks[self.pos]
        return t.kind == ID and t.text not in self.keywords

    def expect_ident(self):
        t = self.toks[self.pos]
        if t.kind != ID or t.text in self.keywords:
            self.error("expected identifier before '%s'" % t.text)
        return self.next()

    def do_pragma(self, pr):
        toks = pr.val
        if not toks:
            return
        w = toks[0].text
        if w == 'pack':
            args = [x.text for x in toks[1:] if x.text not in ('(', ')', ',')]
            if not args:
                self.pack = 0
            elif args[0] == 'push':
                self.pack_stack.append(self.pack)
                for a in args[1:]:
                    if a.isdigit():
                        self.pack = int(a)
            elif args[0] == 'pop':
                self.pack = self.pack_stack.pop() if self.pack_stack else 0
            elif args[0].isdigit():
                self.pack = int(args[0])
            elif args[0] == 'show':
                pass
        elif w == 'weak':
            names = [x.text for x in toks[1:] if x.kind == ID]
            if names:
                self.pragma_weak.append(names)
        elif w == 'redefine_extname':
            names = [x.text for x in toks[1:] if x.kind == ID]
            if len(names) == 2:
                o = self.gmap.get(names[0])
                if o is not None:
                    o.asm_name = '_' + names[1]
                else:
                    self.redefine = getattr(self, 'redefine', {})
                    self.redefine[names[0]] = names[1]

    # ------------------------------------------------------------------
    # scopes
    def push_scope(self):
        self.scopes.append(Scope())

    def pop_scope(self):
        self.scopes.pop()

    def lookup(self, name):
        for s in reversed(self.scopes):
            v = s.vars.get(name)
            if v is not None:
                return v
        return None

    def lookup_tag(self, name):
        for s in reversed(self.scopes):
            v = s.tags.get(name)
            if v is not None:
                return v
        return None

    def is_typename(self, t=None):
        if t is None:
            t = self.toks[self.pos]
        if t.kind != ID:
            return False
        s = t.text
        if s == '__extension__':
            try:
                i = self.toks.index(t, self.pos)
            except ValueError:
                return True
            j = i
            while self.toks[j].text == '__extension__':
                j += 1
            return self.is_typename(self.toks[j])
        if s in TYPE_KEYWORDS:
            return True
        if s in self.keywords:
            if self.c23 and s in ('bool', 'alignas', 'thread_local', 'typeof', 'typeof_unqual', 'constexpr', 'static_assert'):
                return s != 'static_assert'
            return s in ('_Alignas',)
        v = self.lookup(s)
        return isinstance(v, Typedef)

    # ------------------------------------------------------------------
    # attributes
    def skip_balanced(self):
        """Skip a balanced parenthesized token sequence starting at '('."""
        depth = 0
        while True:
            t = self.next()
            if t.kind == EOF:
                self.error('unexpected end of file')
            if t.kind == PUNCT:
                if t.text in ('(', '[', '{'):
                    depth += 1
                elif t.text in (')', ']', '}'):
                    depth -= 1
                    if depth == 0:
                        return

    def attributes(self, out=None):
        """Parse any number of GNU/C23 attributes. Returns list of (name, args)."""
        if out is None:
            out = []
        while True:
            t = self.toks[self.pos]
            if t.kind != ID and t.kind != PUNCT:
                return out
            s = t.text
            if s == '__attribute__':
                self.next()
                self.expect('(')
                self.expect('(')
                while not self.is_(')'):
                    if self.accept(','):
                        continue
                    nt = self.next()
                    if nt.kind != ID:
                        self.error('expected attribute name')
                    name = nt.text
                    if name.startswith('__') and name.endswith('__') and len(name) > 4:
                        name = name[2:-2]
                    out.append(self.attr_args(name))
                self.expect(')')
                self.expect(')')
                continue
            if s == '[' and self.is_at(1, '['):
                self.next()
                self.next()
                while not self.is_(']'):
                    if self.accept(','):
                        continue
                    nt = self.next()
                    name = nt.text
                    if self.is_(':') and self.is_at(1, ':'):
                        self.next()
                        self.next()
                        name = self.next().text
                    if name.startswith('__') and name.endswith('__') and len(name) > 4:
                        name = name[2:-2]
                    out.append(self.attr_args(name))
                self.expect(']')
                self.expect(']')
                continue
            if s == '__declspec':
                self.next()
                self.skip_balanced()
                continue
            if s in ('_Nonnull', '_Nullable', '_Null_unspecified', '__unaligned', '__ptrauth'):
                self.next()
                continue
            return out

    def attr_args(self, name):
        if not self.is_('('):
            return (name, None)
        if name in ('aligned', 'vector_size', 'alloc_align', 'ext_vector_type'):
            self.next()
            if self.is_(')'):
                self.next()
                return (name, None)
            e = self.assign()
            self.expect(')')
            try:
                return (name, self.eval_int(e))
            except NotConst:
                self.error('attribute %s argument is not a constant' % name)
        if name in ('section', 'alias', 'visibility', 'weakref', 'asm_label'):
            self.next()
            s = self.next()
            while self.toks[self.pos].kind == STR:
                s2 = self.next()
                s = Tok(STR, s.text[:-1] + s2.text[1:], False, False, s.file, s.line)
            self.expect(')')
            return (name, s.text[1:-1] if s.kind == STR else s.text)
        if name in ('cleanup', 'mode', 'constructor', 'destructor', 'cold'):
            self.next()
            args = []
            while not self.is_(')'):
                args.append(self.next().text)
            self.next()
            return (name, args)
        # skip balanced args
        start = self.pos
        self.skip_balanced()
        return (name, self.toks[start + 1:self.pos - 1])

    # ------------------------------------------------------------------
    # declaration specifiers
    def declspec(self, attr=None, allow_storage=True):
        """Parse declaration specifiers. Returns type; fills attr (DeclAttr) if given."""
        VOID_, BOOL_, CHAR_, SHORT_, INT_, LONG_, FLOAT_, DOUBLE_, OTHER_, SIGNED_, UNSIGNED_, INT128_ = (
            1 << 0, 1 << 2, 1 << 4, 1 << 6, 1 << 8, 1 << 10, 1 << 12, 1 << 14, 1 << 16, 1 << 17, 1 << 18, 1 << 20)
        counter = 0
        ty = None
        type_align = 0
        const = volatile = restrict = atomic = False
        is_complex = False
        toks = self.toks
        seen_any = False
        while True:
            t = toks[self.pos]
            if t.kind != ID and not (t.kind == PUNCT and t.text == '[' and toks[self.pos + 1].text == '['):
                break
            s = t.text
            if s == '[':
                al = self.attributes()
                if attr is not None:
                    attr.attrs.extend(al)
                continue
            if s in ('typedef', 'static', 'extern', 'auto', 'register', '_Thread_local', '__thread', 'thread_local', 'constexpr'):
                if s == 'auto' and self.c23 and counter == 0 and ty is None:
                    # C23 auto type inference: 'auto x = ...'
                    nt = toks[self.pos + 1]
                    if nt.kind == ID and not self.is_typename(nt):
                        self.next()
                        ty = 'auto'
                        continue
                if attr is None or not allow_storage:
                    if s in ('register', 'auto'):
                        self.next()
                        continue
                    self.error('storage class specifier is not allowed in this context')
                self.next()
                if s in ('_Thread_local', '__thread', 'thread_local'):
                    attr.tls = True
                elif s == 'constexpr':
                    attr.constexpr = True
                    const = True
                elif s in ('auto', 'register'):
                    pass
                else:
                    if attr.storage is not None and attr.storage != s:
                        self.error('multiple storage classes in declaration specifiers')
                    attr.storage = s
                continue
            if s == 'inline':
                self.next()
                if attr is not None:
                    attr.inline = True
                continue
            if s == '_Noreturn':
                self.next()
                if attr is not None:
                    attr.noreturn = True
                continue
            if s == 'const':
                self.next()
                const = True
                continue
            if s == 'volatile':
                self.next()
                volatile = True
                continue
            if s == 'restrict':
                self.next()
                restrict = True
                continue
            if s == '__extension__':
                self.next()
                continue
            if s in ('_Nonnull', '_Nullable', '_Null_unspecified', '__unaligned'):
                self.next()
                continue
            if s == '__attribute__' or s == '__declspec':
                al = self.attributes()
                if attr is not None:
                    attr.attrs.extend(al)
                else:
                    for a in al:
                        if a[0] == 'aligned':
                            type_align = max(type_align, a[1] if a[1] else 16)
                continue
            if s == '_Atomic':
                self.next()
                if self.is_('('):
                    self.next()
                    ty = self.typename().qualified(atomic=True)
                    self.expect(')')
                    counter += OTHER_
                else:
                    atomic = True
                continue
            if s in ('_Alignas', 'alignas'):
                self.next()
                self.expect('(')
                if self.is_typename():
                    a = self.typename().align
                else:
                    a = self.eval_int(self.const_expr())
                self.expect(')')
                if attr is not None:
                    attr.align = max(attr.align, a)
                continue
            if s == '_Complex':
                self.next()
                is_complex = True
                continue
            if s == '_Imaginary':
                self.error('_Imaginary is not supported')
            # type specifiers
            if s in ('struct', 'union'):
                if counter or ty is not None:
                    break
                self.next()
                ty = self.struct_decl(s == 'union')
                counter += OTHER_
                continue
            if s == 'enum':
                if counter or ty is not None:
                    break
                self.next()
                ty = self.enum_decl()
                counter += OTHER_
                continue
            if s in ('__typeof__', 'typeof', 'typeof_unqual', '__typeof_unqual__'):
                if counter or ty is not None:
                    break
                self.next()
                self.expect('(')
                if self.is_typename():
                    ty = self.typename()
                else:
                    self.in_sizeof += 1
                    e = self.expr()
                    self.in_sizeof -= 1
                    ty = e.ty
                    if ty.kind == ARRAY and e.kind == 'str_lit':
                        pass
                self.expect(')')
                if s in ('typeof_unqual', '__typeof_unqual__'):
                    ty = self.unqual_deep(ty)
                counter += OTHER_
                continue
            if s == '__auto_type':
                self.next()
                ty = 'auto'
                continue
            if s == '__builtin_va_list':
                if counter or ty is not None:
                    break
                self.next()
                ty = pointer_to(ty_char)
                counter += OTHER_
                continue
            if s == '_BitInt':
                self.next()
                self.expect('(')
                n = self.eval_int(self.const_expr())
                self.expect(')')
                if n <= 8:
                    ty = ty_schar
                elif n <= 16:
                    ty = ty_short
                elif n <= 32:
                    ty = ty_int
                elif n <= 64:
                    ty = ty_long
                else:
                    self.error('_BitInt wider than 64 bits is not supported')
                counter += OTHER_
                continue
            if s == 'void':
                counter += VOID_
            elif s == '_Bool' or (s == 'bool' and self.c23):
                counter += BOOL_
            elif s == 'char':
                counter += CHAR_
            elif s == 'short':
                counter += SHORT_
            elif s == 'int':
                counter += INT_
            elif s == 'long':
                counter += LONG_
            elif s == 'float' or s == '_Float16' or s == '__fp16':
                counter += FLOAT_
            elif s == 'double':
                counter += DOUBLE_
            elif s == 'signed':
                counter |= SIGNED_
            elif s == 'unsigned':
                counter |= UNSIGNED_
            elif s == '__int128':
                counter += INT128_
            else:
                # typedef name?
                if counter or ty is not None:
                    break
                v = self.lookup(s) if s not in self.keywords else None
                if isinstance(v, Typedef):
                    # 'T x' where T typedef; but in 'typedef int T; { int T; }' handled by counter
                    self.next()
                    ty = v.ty
                    counter += OTHER_
                    continue
                break
            self.next()
            seen_any = True
            continue
        # resolve
        if ty is None or ty == 'auto':
            c = counter & ~(SIGNED_ | UNSIGNED_)
            uns = bool(counter & UNSIGNED_)
            sig = bool(counter & SIGNED_)
            if ty == 'auto' and counter == 0:
                res = 'auto'
            elif c == 0:
                if counter & (SIGNED_ | UNSIGNED_):
                    res = ty_uint if uns else ty_int
                else:
                    if ty == 'auto':
                        res = 'auto'
                    else:
                        res = None
            elif c == VOID_:
                res = ty_void
            elif c == BOOL_:
                res = ty_bool
            elif c == CHAR_:
                res = ty_uchar if uns else (ty_schar if sig else ty_char)
            elif c in (SHORT_, SHORT_ + INT_):
                res = ty_ushort if uns else ty_short
            elif c == INT_:
                res = ty_uint if uns else ty_int
            elif c in (LONG_, LONG_ + INT_):
                res = ty_ulong if uns else ty_long
            elif c in (2 * LONG_, 2 * LONG_ + INT_):
                res = ty_ullong if uns else ty_llong
            elif c == INT128_:
                res = ty_uint128 if uns else ty_int128
            elif c == FLOAT_:
                res = ty_float
            elif c == DOUBLE_:
                res = ty_double
            elif c == LONG_ + DOUBLE_:
                res = ty_ldouble
            else:
                self.error('invalid combination of type specifiers')
            ty = res
            if ty is None:
                if attr is not None or const or volatile or restrict:
                    # implicit int
                    ty = ty_int
                else:
                    return None
            if is_complex and ty != 'auto':
                if ty.kind not in (FLOAT, DOUBLE, LDOUBLE):
                    self.error('_Complex is only supported for floating types')
                ty = complex_of(ty).qualified(ty.const, ty.volatile)
        if ty == 'auto':
            return 'auto'
        if const or volatile or restrict or atomic:
            ty = ty.qualified(const, volatile, restrict, atomic)
        if type_align:
            ty = ty.copy()
            ty.align = type_align
        return ty

    def is_declspec_start(self):
        return self.is_typename()

    # ------------------------------------------------------------------
    # declarators
    def pointers(self, attrs_out=None):
        """Parse '*' qualifiers; return list of (const, volatile, restrict)."""
        res = []
        toks = self.toks
        while True:
            t = toks[self.pos]
            if t.kind == PUNCT and t.text == '*':
                self.next()
                c = v = r = a = False
                while True:
                    t = toks[self.pos]
                    s = t.text
                    if t.kind != ID:
                        break
                    if s == 'const':
                        c = True
                    elif s == 'volatile':
                        v = True
                    elif s == 'restrict':
                        r = True
                    elif s == '_Atomic':
                        a = True
                    elif s in ('_Nonnull', '_Nullable', '_Null_unspecified', '__unaligned', '__extension__'):
                        pass
                    elif s == '__attribute__':
                        al = self.attributes()
                        if attrs_out is not None:
                            attrs_out.extend(al)
                        continue
                    elif s == '__ptrauth' or s == '__restrict':
                        pass
                    else:
                        break
                    self.next()
                res.append((c, v, r, a))
                continue
            if t.kind == PUNCT and t.text == '^':
                # blocks (clang extension) - treat as pointer
                self.next()
                res.append((False, False, False, False))
                continue
            return res

    def declarator(self, abstract=False):
        """Parse a (possibly abstract) declarator.
        Returns (build, name_tok, attrs) where build(base_type) -> final type."""
        attrs = []
        self.attributes(attrs)
        ptrs = self.pointers(attrs)
        self.attributes(attrs)
        inner = None
        name = None
        t = self.toks[self.pos]
        if t.kind == PUNCT and t.text == '(':
            n1 = self.toks[self.pos + 1]
            nested = False
            if n1.kind == PUNCT and n1.text in ('*', '(', '^', '['):
                nested = n1.text != '[' or False
            elif n1.kind == ID:
                if n1.text in ('__attribute__', '_Nonnull', '_Nullable', '__declspec'):
                    nested = True
                elif not self.is_typename(n1) and n1.text not in self.keywords:
                    nested = True
            if nested:
                self.next()
                inner, name, iattrs = self.declarator(abstract)
                attrs.extend(iattrs)
                self.expect(')')
        elif t.kind == ID and t.text not in self.keywords:
            name = self.next()
        suffixes = self.type_suffixes()
        self.attributes(attrs)

        def build(base):
            ty = base
            for c, v, r, a in ptrs:
                ty = pointer_to(ty)
                if c or v or r or a:
                    ty = ty.qualified(c, v, r, a)
            for s in reversed(suffixes):
                ty = s(ty)
            if inner is not None:
                ty = inner(ty)
            return ty
        return build, name, attrs

    def type_suffixes(self):
        res = []
        while True:
            t = self.toks[self.pos]
            if t.kind != PUNCT:
                return res
            if t.text == '[':
                self.next()
                quals = [False, False, False]
                is_static = False
                while True:
                    s = self.toks[self.pos].text
                    if s == 'static':
                        is_static = True
                    elif s == 'const':
                        quals[0] = True
                    elif s == 'volatile':
                        quals[1] = True
                    elif s == 'restrict':
                        quals[2] = True
                    elif s == '_Atomic':
                        pass
                    else:
                        break
                    self.next()
                if self.is_(']'):
                    self.next()
                    length = None
                    lnode = None
                elif self.is_('*') and self.is_at(1, ']'):
                    self.next()
                    self.next()
                    length = None
                    lnode = 'star'
                else:
                    e = self.assign()
                    self.expect(']')
                    lnode = None
                    try:
                        length = self.eval_int(e)
                        if length < 0:
                            self.error('size of array is negative')
                    except NotConst:
                        length = None
                        lnode = e
                res.append(self._mk_array_suffix(length, lnode, quals))
                continue
            if t.text == '(':
                self.next()
                f = self.func_params()
                res.append(f)
                continue
            return res

    def _mk_array_suffix(self, length, lnode, quals):
        def f(base):
            if base.kind == FUNC:
                self.error('declaration as array of functions')
            if lnode is not None and lnode != 'star':
                t = vla_of(base, lnode)
            elif lnode == 'star':
                t = vla_of(base, Node('num', ty_long, val=1))
            else:
                t = array_of(base, length)
            t.attrs = quals if any(quals) else None
            return t
        return f

    def func_params(self):
        """Parse a parameter list after '('. Returns a suffix function."""
        params = []
        pobjs = []
        variadic = False
        oldstyle = False
        toks = self.toks
        if self.is_(')'):
            self.next()
            oldstyle = not self.c23
            kr_names = None
        elif self.is_('void') and self.is_at(1, ')'):
            self.next()
            self.next()
            kr_names = None
        elif self.is_ident() and not self.is_typename() and (self.is_at(1, ',') or self.is_at(1, ')')):
            # K&R identifier list
            kr_names = []
            while True:
                kr_names.append(self.expect_ident())
                if self.accept(')'):
                    break
                self.expect(',')
            oldstyle = True
        else:
            kr_names = None
            self.push_scope()
            try:
                while True:
                    if self.is_('...'):
                        self.next()
                        variadic = True
                        self.expect(')')
                        break
                    pt = self.toks[self.pos]
                    attr = DeclAttr()
                    base = self.declspec(attr)
                    if base is None:
                        if self.implicit_int_ok or True:
                            base = ty_int
                    if base == 'auto':
                        self.error("'auto' not allowed in function prototype")
                    build, name, pattrs = self.declarator(abstract=True)
                    ty = build(base)
                    quals_from_array = None
                    vla_side = ty.vla_len if ty.kind == ARRAY and ty.vla_len is not None else None
                    if ty.kind == ARRAY and not ty.vector:
                        q = ty.attrs
                        ty = pointer_to(ty.base)
                        if q:
                            ty = ty.qualified(q[0], q[1], q[2])
                    elif ty.kind == FUNC:
                        ty = pointer_to(ty)
                    if ty.kind == VOID and not ty.const and name is None and not params:
                        self.error("'void' must be the only parameter")
                    o = Obj(name.text if name else None, ty, True)
                    o.is_param = True
                    o.tok = name or pt
                    if vla_side is not None and not self.is_pure(vla_side):
                        o.attrs = {'vla_side': vla_side}
                    for a in attr.attrs + pattrs:
                        if a[0] == 'unused':
                            pass
                    if attr.align:
                        o.align = max(o.align, attr.align)
                    if name is not None:
                        self.scopes[-1].vars[name.text] = o
                    params.append((o.name, ty))
                    pobjs.append(o)
                    if self.accept(')'):
                        break
                    self.expect(',')
            finally:
                self.pop_scope()

        def f(ret):
            if ret.kind == FUNC:
                self.error('function cannot return a function')
            if ret.kind == ARRAY and not ret.vector:
                self.error('function cannot return an array')
            t = func_type(ret, params, variadic, oldstyle)
            t.pobjs = pobjs
            if kr_names is not None:
                t.attrs = {'kr': kr_names}
            return t
        return f

    def typename(self):
        base = self.declspec(None)
        if base is None:
            self.error('expected type name')
        if base == 'auto':
            self.error("'auto' not allowed here")
        build, name, attrs = self.declarator(abstract=True)
        ty = build(base)
        for a in attrs:
            if a[0] == 'aligned' and a[1]:
                ty = ty.copy()
                ty.align = a[1]
        return ty

    # ------------------------------------------------------------------
    # struct/union/enum
    def struct_decl(self, is_union):
        attrs = self.attributes()
        tag = None
        if self.is_ident() or (self.toks[self.pos].kind == ID and self.is_typename() and not self.toks[self.pos].text in TYPE_KEYWORDS):
            tag = self.next().text
        if tag is not None and not self.is_('{'):
            if self.is_(';'):
                t = self.scopes[-1].tags.get(tag)
                if t is not None:
                    return t
                t = new_record(tag, is_union)
                self.scopes[-1].tags[tag] = t
                return t
            t = self.lookup_tag(tag)
            if t is not None:
                if t.kind not in (STRUCT, UNION) or (t.kind == UNION) != is_union:
                    self.error("use of '%s' with tag type that does not match previous declaration" % tag)
                return t
            t = new_record(tag, is_union)
            # incomplete type declared at file scope (or current scope)
            self.scopes[-1].tags[tag] = t
            return t
        self.expect('{')
        t = None
        if tag is not None:
            t = self.scopes[-1].tags.get(tag)
            if t is not None and (t.rec.complete or (t.kind == UNION) != is_union):
                if t.rec.complete:
                    self.error("redefinition of '%s %s'" % ('union' if is_union else 'struct', tag))
                t = None
        if t is None:
            t = new_record(tag, is_union)
            if tag is not None:
                self.scopes[-1].tags[tag] = t
        rec = t.rec
        members = []
        pack = self.pack
        while not self.is_('}'):
            if self.accept(';'):
                continue
            if self.is_('_Static_assert') or self.is_('static_assert'):
                self.static_assert()
                continue
            mattr = DeclAttr()
            mattr.attrs = []
            if self.is_('__extension__'):
                self.next()
            base = self.declspec(mattr, allow_storage=False)
            if base is None:
                self.error('expected specifier-qualifier-list')
            # anonymous struct/union member
            if self.is_(';') and base.kind in (STRUCT, UNION):
                self.next()
                m = Member(None, base)
                m.anon = True
                m.align = base.align
                self._member_attrs(m, mattr.attrs, mattr.align)
                members.append(m)
                continue
            while True:
                if self.is_(':'):
                    # unnamed bitfield
                    self.next()
                    w = self.eval_int(self.const_expr())
                    m = Member(None, base)
                    m.is_bitfield = True
                    m.bit_width = w
                    al = self.attributes()
                    members.append(m)
                else:
                    build, name, dattrs = self.declarator()
                    ty = build(base)
                    m = Member(name.text if name else None, ty)
                    if self.accept(':'):
                        w = self.eval_int(self.const_expr())
                        if not ty.is_integer():
                            self.error("bit-field '%s' has invalid type" % (m.name or ''))
                        if w > ty.size * 8:
                            self.error("width of bit-field '%s' exceeds its type" % (m.name or ''))
                        m.is_bitfield = True
                        m.bit_width = w
                    dattrs.extend(self.attributes())
                    if self.is_('__asm__'):
                        self.next()
                        self.skip_balanced()
                    self._member_attrs(m, mattr.attrs + dattrs, mattr.align)
                    members.append(m)
                if self.accept(','):
                    continue
                break
            self.expect(';')
        self.next()
        tattrs = self.attributes()
        attrs.extend(tattrs)
        packed = False
        talign = 0
        for a in attrs:
            if a[0] == 'packed':
                packed = True
            elif a[0] == 'aligned':
                talign = max(talign, a[1] if a[1] else 16)
            elif a[0] == 'transparent_union':
                rec.transparent = True
        rec.members = members
        rec.packed = packed
        self.layout(rec, is_union, packed, pack, talign)
        return t

    def _member_attrs(self, m, attrs, align):
        m.align = m.ty.align if m.ty is not None else 1
        packed = False
        a_al = align
        for a in attrs:
            if a[0] == 'packed':
                packed = True
            elif a[0] == 'aligned':
                a_al = max(a_al, a[1] if a[1] else 16)
        if packed:
            m.align = 1
            m.anon = m.anon  # keep
            m.idx = -1  # marks packed member
        if a_al:
            m.align = max(m.align if not packed else 1, a_al)
            m.idx = -2 if not packed else -3  # explicit alignment

    def layout(self, rec, is_union, packed, pack, talign):
        bit = 0          # current offset in bits
        max_align = 1
        size = 0
        members = rec.members
        n = len(members)
        for i, m in enumerate(members):
            ty = m.ty
            explicit_align = m.idx in (-2, -3)
            member_packed = m.idx in (-1, -3)
            m.idx = i
            if ty.kind == ARRAY and ty.len is None:
                if i != n - 1 or is_union and False:
                    if not is_union:
                        self.error('flexible array member not at end of struct')
                ty = array_of(ty.base, 0)
                ty.len = 0
                m.ty = ty
                rec.flexible = True
            elif ty.kind in (STRUCT, UNION) and not ty.rec.complete:
                self.error('field has incomplete type')
            elif ty.kind == FUNC:
                self.error('field declared as a function')
            if ty.kind in (STRUCT, UNION) and ty.rec.flexible:
                rec.flexible = True
            al = m.align
            if packed or member_packed:
                al = m.align if explicit_align else 1
            if pack and not explicit_align:
                al = min(al, pack)
            elif pack and explicit_align:
                al = min(al, pack) if False else al
            if m.is_bitfield:
                w = m.bit_width
                tsize = ty.size
                tbits = tsize * 8
                if is_union:
                    bit = 0
                if w == 0:
                    # zero-width: align to the declared type's natural alignment (even when packed)
                    a = ty.align * 8
                    bit = (bit + a - 1) // a * a
                    m.offset = bit // 8
                    m.bit_offset = 0
                    m.csize = 0
                    continue
                if explicit_align:
                    ea = min(m.align, pack) if pack else m.align
                    a = ea * 8
                    bit = (bit + a - 1) // a * a
                    max_align = max(max_align, ea)
                if not (packed or member_packed) and not pack:
                    # must not straddle a unit of its type's alignment
                    if (bit // tbits) != ((bit + w - 1) // tbits):
                        bit = (bit + tbits - 1) // tbits * tbits
                start = bit
                end = bit + w  # exclusive
                sb = start // 8
                eb = (end - 1) // 8
                nbytes = eb - sb + 1
                cs = 1
                while cs < nbytes:
                    cs *= 2
                # prefer container aligned like the declared type when it fits
                if not (packed or member_packed):
                    cstart = (start // tbits) * (tbits // 8)
                    if (end - 1) // 8 < cstart + tsize:
                        sb = cstart
                        cs = tsize
                if cs > 8:
                    cs = 8
                m.offset = sb
                m.bit_offset = start - sb * 8
                m.csize = cs
                if m.bit_offset + w > cs * 8:
                    # fall back: widen container
                    m.csize = 8
                    if m.bit_offset + w > 64:
                        m.csize = 9   # spans 9 bytes: split access
                if m.name is not None or True:
                    if m.name is not None and not (packed or member_packed):
                        max_align = max(max_align, min(ty.align, pack) if pack else ty.align)
                    elif m.name is not None:
                        max_align = max(max_align, al if explicit_align else 1)
                bit = end
                if is_union:
                    size = max(size, (end + 7) // 8)
                continue
            # ordinary member
            if is_union:
                m.offset = 0
                size = max(size, ty.size)
            else:
                off = (bit + 7) // 8
                off = (off + al - 1) // al * al
                m.offset = off
                bit = (off + ty.size) * 8
            max_align = max(max_align, al)
        if not is_union:
            size = (bit + 7) // 8
        if talign:
            max_align = max(max_align, talign)
        rec.align = max_align
        rec.size = (size + max_align - 1) // max_align * max_align
        rec.complete = True
        rec.attr_align = talign

    def enum_decl(self):
        attrs = self.attributes()
        tag = None
        if self.is_ident() or (self.toks[self.pos].kind == ID and self.is_typename() and self.toks[self.pos].text not in TYPE_KEYWORDS):
            tag = self.next().text
        fixed = None
        if self.is_(':') :
            self.next()
            fixed = self.typename()
        if tag is not None and not self.is_('{'):
            t = self.lookup_tag(tag)
            if t is not None:
                if t.kind != ENUM:
                    self.error("use of '%s' with tag type that does not match previous declaration" % tag)
                return t
            t = enum_type()
            t.name = tag
            self.scopes[-1].tags[tag] = t
            if fixed is not None:
                t.size = t.align = fixed.size
                t.unsigned = fixed.unsigned
            return t
        self.expect('{')
        t = None
        if tag is not None:
            t = self.scopes[-1].tags.get(tag)
        if t is None:
            t = enum_type()
            t.name = tag
            if tag is not None:
                self.scopes[-1].tags[tag] = t
        consts = []
        val = 0
        while not self.is_('}'):
            nt = self.expect_ident()
            self.attributes()
            if self.accept('='):
                e = self.const_expr()
                val = self.eval_int(e)
            c = EnumConst(val, ty_int)
            self.scopes[-1].vars[nt.text] = c
            consts.append(c)
            val += 1
            if not self.accept(','):
                break
        self.expect('}')
        self.attributes()
        if fixed is not None:
            t.size = t.align = fixed.size
            t.unsigned = fixed.unsigned
            for c in consts:
                c.ty = t
                c.val = wrap_int(c.val, fixed)
            return t
        if consts:
            lo = min(c.val for c in consts)
            hi = max(c.val for c in consts)
        else:
            lo = hi = 0
        packed = any(a[0] == 'packed' for a in attrs)
        if lo >= 0:
            if hi <= 0xffffffff:
                t.size, t.unsigned = 4, True
            else:
                t.size, t.unsigned = 8, True
        else:
            if lo >= -0x80000000 and hi <= 0x7fffffff:
                t.size, t.unsigned = 4, False
            else:
                t.size, t.unsigned = 8, False
        if packed:
            if lo >= 0:
                t.size = 1 if hi < 256 else (2 if hi < 65536 else t.size)
            else:
                t.size = 1 if lo >= -128 and hi < 128 else (2 if lo >= -32768 and hi < 32768 else t.size)
        t.align = t.size
        for c in consts:
            if -0x80000000 <= c.val <= 0x7fffffff:
                c.ty = ty_int
            else:
                c.ty = t
        return t

    def static_assert(self):
        tok = self.next()
        self.expect('(')
        e = self.const_expr()
        msg = None
        if self.accept(','):
            s = self.next()
            while self.toks[self.pos].kind == STR:
                self.next()
            msg = s.text
        self.expect(')')
        self.expect(';')
        try:
            v = self.eval_int(e)
        except NotConst:
            self.error('static assertion expression is not an integral constant expression', tok)
        if not v:
            self.error('static assertion failed%s' % (': ' + msg if msg else ''), tok)

    # ------------------------------------------------------------------
    # top level
    def parse(self):
        toks = self.toks
        while toks[self.pos].kind != EOF:
            t = toks[self.pos]
            if t.kind == PUNCT and t.text == ';':
                self.next()
                continue
            if t.text in ('_Static_assert', 'static_assert') and t.kind == ID:
                self.static_assert()
                continue
            if t.text == '__asm__' and t.kind == ID:
                self.next()
                self.expect('(')
                s = ''
                while toks[self.pos].kind == STR:
                    s += self.string_text(self.next())
                self.expect(')')
                self.accept(';')
                self.toplevel_asm.append(s)
                continue
            if t.text == '__extension__':
                self.next()
                continue
            self.external_decl()
        # apply #pragma weak
        for names in self.pragma_weak:
            o = self.gmap.get(names[0])
            if o is not None:
                o.weak = True
        # finalize tentative definitions
        return self

    def string_text(self, t):
        s = t.text
        i = s.index('"')
        body = s[i + 1:-1]
        return bytes(decode_escapes(body, False)).decode('latin-1')

    def external_decl(self):
        attr = DeclAttr()
        start_tok = self.toks[self.pos]
        base = self.declspec(attr)
        if base is None:
            # implicit int (K&R style definitions like 'main() {}')
            if self.is_ident() or self.is_('*') or self.is_('('):
                base = ty_int
            else:
                self.error("expected declaration, got '%s'" % self.toks[self.pos].text)
        if self.is_(';'):
            self.next()
            return
        first = True
        while True:
            build, name, dattrs = self.declarator()
            ty = base if base == 'auto' else build(base)
            if name is None:
                self.error('expected identifier or \'(\'')
            asm_name = None
            if self.is_('__asm__'):
                self.next()
                self.expect('(')
                s = ''
                while self.toks[self.pos].kind == STR:
                    s += self.string_text(self.next())
                self.expect(')')
                asm_name = s
            dattrs.extend(self.attributes())
            allattrs = attr.attrs + dattrs
            if attr.storage == 'typedef':
                ty = self.apply_type_attrs(ty, allattrs)
                self.scopes[-1].vars[name.text] = Typedef(ty)
            elif ty != 'auto' and ty.kind == FUNC:
                kr = ty.attrs.get('kr') if isinstance(ty.attrs, dict) else None
                if first and (self.is_('{') or (kr is not None and not self.is_(';') and not self.is_(','))):
                    self.func_def(ty, name, attr, allattrs, asm_name)
                    return
                self.declare_func(ty, name, attr, allattrs, asm_name)
            else:
                self.global_var(ty, name, attr, allattrs, asm_name)
            first = False
            if self.accept(','):
                continue
            self.expect(';')
            return

    def apply_type_attrs(self, ty, attrs):
        for a in attrs:
            if a[0] == 'aligned':
                ty = ty.copy()
                ty.align = a[1] if a[1] else 16
            elif a[0] == 'vector_size':
                t = array_of(ty, a[1] // ty.size if ty.size else 0)
                t.vector = True
                t.align = min(16, a[1])
                ty = t
            elif a[0] == 'mode':
                m = a[1][0].strip('_') if a[1] else ''
                sizes = {'QI': 1, 'HI': 2, 'SI': 4, 'DI': 8, 'TI': 16, 'word': 8, 'pointer': 8}
                if m in sizes and ty.is_integer():
                    sz = sizes[m]
                    ty = {1: ty_uchar if ty.unsigned else ty_schar, 2: ty_ushort if ty.unsigned else ty_short,
                          4: ty_uint if ty.unsigned else ty_int, 8: ty_ulong if ty.unsigned else ty_long,
                          16: ty_uint128 if ty.unsigned else ty_int128}[sz]
                elif m in ('SF',):
                    ty = ty_float
                elif m in ('DF',):
                    ty = ty_double
        return ty

    def _apply_obj_attrs(self, o, attrs, attr):
        for a in attrs:
            n = a[0]
            if n == 'weak':
                o.weak = True
            elif n == 'weak_import':
                o.weak = True
            elif n == 'visibility':
                o.visibility = a[1]
            elif n == 'alias':
                o.alias = a[1]
            elif n == 'section':
                o.section = a[1]
            elif n == 'used':
                o.used = True
            elif n == 'aligned':
                o.align = max(o.align, a[1] if a[1] else 16)
            elif n == 'constructor':
                o.constructor = True
            elif n == 'destructor':
                o.destructor = True
            elif n == 'noreturn':
                o.noreturn = True
            elif n == 'gnu_inline':
                o.gnu_inline = True
            elif n == 'cleanup':
                o.cleanup = a[1][0] if a[1] else None
            elif n == 'always_inline':
                pass
        if attr is not None and attr.align:
            o.align = max(o.align, attr.align)

    def _sym_name(self, name, asm_name):
        if asm_name is not None:
            return asm_name
        r = getattr(self, 'redefine', None)
        if r and name in r:
            return '_' + r[name]
        return '_' + name

    def declare_func(self, ty, name, attr, attrs, asm_name, is_def=False):
        nm = name.text
        o = self.gmap.get(nm)
        existing = self.scopes[0].vars.get(nm)
        if o is None or not o.is_func:
            if o is not None and not o.is_func:
                self.error("redefinition of '%s' as different kind of symbol" % nm, name)
            o = Obj(nm, ty)
            o.is_func = True
            o.tok = name
            o.asm_name = self._sym_name(nm, asm_name)
            o.is_static = attr.storage == 'static'
            self.gmap[nm] = o
            self.globals.append(o)
        else:
            # merge types
            if not is_compatible(o.ty, ty, quals=False) and not o.is_builtin:
                if not (o.ty.oldstyle or ty.oldstyle):
                    self.warn("conflicting types for '%s'" % nm, name)
            if o.is_builtin:
                o.is_builtin = False
                o.ty = ty
            if o.ty.oldstyle and not ty.oldstyle:
                o.ty = ty
            elif is_def and not ty.oldstyle:
                o.ty = ty
            elif is_def and ty.oldstyle and o.ty.oldstyle:
                o.ty = ty
            if asm_name is not None:
                o.asm_name = asm_name
        if attr.storage == 'static':
            o.is_static = True
        if attr.storage == 'extern':
            o.has_extern_decl = True
        if not attr.inline:
            o.all_inline = False
        else:
            o.is_inline = True
        self._apply_obj_attrs(o, attrs, attr)
        if attr.noreturn:
            o.noreturn = True
        # make visible in current scope
        if is_def:
            self.scopes[0].vars[nm] = o
        else:
            self.scopes[-1].vars[nm] = o
        if len(self.scopes) > 1 and existing is None:
            pass
        return o

    def global_var(self, ty, name, attr, attrs, asm_name):
        nm = name.text
        ty = self.apply_type_attrs(ty, [a for a in attrs if a[0] in ('vector_size', 'mode')])
        o = self.gmap.get(nm)
        if o is not None and o.is_func:
            self.error("redefinition of '%s' as different kind of symbol" % nm, name)
        if ty == 'auto':
            if not self.accept('='):
                self.error("'auto' requires an initializer")
            init_e = self.assign()
            ty = init_e.ty
            if ty.kind == ARRAY:
                ty = pointer_to(ty.base)
            self.pos -= 0
            o = self._new_global(nm, ty, attr, asm_name, name)
            o.is_def = True
            self._apply_obj_attrs(o, attrs, attr)
            it = Init(ty)
            it.expr = init_e
            o.init = self.global_init_data(it, ty)
            return
        if o is None:
            o = self._new_global(nm, ty, attr, asm_name, name)
        else:
            if not is_compatible(o.ty.unqual(), ty.unqual(), quals=False):
                if not (o.ty.kind == ARRAY and ty.kind == ARRAY):
                    self.warn("conflicting types for '%s'" % nm, name)
            if o.ty.kind == ARRAY and ty.kind == ARRAY and (o.ty.len is None) and ty.len is not None:
                o.ty = ty
            elif o.ty.kind != ARRAY:
                o.ty = ty
            if attr.storage == 'static':
                o.is_static = True
            if asm_name is not None:
                o.asm_name = asm_name
        if attr.tls:
            o.is_tls = True
        self._apply_obj_attrs(o, attrs, attr)
        self.scopes[-1].vars[nm] = o
        if self.accept('='):
            if o.is_def and o.init is not None:
                self.error("redefinition of '%s'" % nm, name)
            o.is_def = True
            o.tentative = False
            o.init = self.parse_global_initializer(o)
            o.align = max(o.align, o.ty.align)
        else:
            if attr.storage != 'extern':
                if not o.is_def:
                    o.tentative = True
            else:
                o.has_extern_decl = True
        if attr.storage == 'extern' and not o.is_def and not o.tentative:
            o.is_extern = True
        elif o.is_def or o.tentative:
            o.is_extern = False

    def _new_global(self, nm, ty, attr, asm_name, name):
        o = Obj(nm, ty)
        o.tok = name
        o.asm_name = self._sym_name(nm, asm_name)
        o.is_static = attr.storage == 'static'
        o.is_extern = attr.storage == 'extern'
        self.gmap[nm] = o
        self.globals.append(o)
        return o

    def parse_global_initializer(self, o):
        self.static_init += 1
        try:
            it = self.initializer(o.ty)
        finally:
            self.static_init -= 1
        if o.ty.kind == ARRAY and o.ty.len is None:
            o.ty = array_of(o.ty.base, len(it.kids))
            it.ty = o.ty
        ty = o.ty
        if ty.kind in (STRUCT, UNION) and ty.rec.flexible:
            # GNU: static initialization of flexible array member
            extra = self.flex_extra_size(it, ty)
            if extra:
                size = ty.size + extra
                gi = self.global_init_data(it, ty, size)
                return gi
        return self.global_init_data(it, ty)

    def flex_extra_size(self, it, ty):
        if not ty.rec.members:
            return 0
        m = ty.rec.members[-1]
        kid = it.kids[-1] if it.kids else None
        if kid is None:
            return 0
        if m.ty.kind == ARRAY and m.ty.len == 0 and kid.kids is not None:
            end = m.offset + len(kid.kids) * m.ty.base.size
            return max(0, end - ty.size)
        return 0

    # ------------------------------------------------------------------
    # function definitions
    def func_def(self, ty, name, attr, attrs, asm_name):
        kr = ty.attrs.get('kr') if isinstance(ty.attrs, dict) else None
        self.push_scope()
        kr_scope = self.scopes[-1]
        if kr is not None:
            prev = self.gmap.get(name.text)
            proto = prev.ty if (prev is not None and prev.is_func and not prev.ty.oldstyle) else None
            ty = self.kr_params(ty, kr, proto)
        o = self.declare_func(ty, name, attr, attrs, asm_name, is_def=True)
        if o.is_def:
            self.error("redefinition of '%s'" % name.text, name)
        o.is_def = True
        o.ty = ty
        attrs.extend(self.attributes())
        self._apply_obj_attrs(o, attrs, attr)
        if attr.storage == 'extern':
            o.has_extern_decl = True
        self.cur_fn = o
        o.locals = []
        o.labels = {}
        self.fn_locals = o.locals
        params = []
        for po in ty.pobjs or []:
            if po.name is None:
                po = Obj(None, po.ty, True)
                po.is_param = True
            self.scopes[-1].vars[po.name] = po if po.name else None
            if po.name is None:
                self.scopes[-1].vars.pop(None, None)
            params.append(po)
            o.locals.append(po)
        o.params = params
        self.label_scopes = []
        pre = []
        # side effects of parameter array size expressions (e.g. int a[n++])
        for po in params:
            if isinstance(po.attrs, dict) and 'vla_side' in po.attrs:
                pre.append(Node('expr', a=Node('cast', ty_void, a=po.attrs['vla_side'])))
        # VLA parameter sizes
        for po in params:
            if po.ty.kind == PTR and po.ty.base.has_vla():
                self.vla_stmts = pre
                self.compute_vla_sizes(po.ty.base)
                self.vla_stmts = None
        self.func_name_obj = None
        self.expect('{')
        body = self.compound_stmt(new_scope=False)
        if pre:
            body.lst[0:0] = pre
        self.pop_scope()
        o.body = body
        self.cur_fn = None
        self.fn_locals = None
        self.check_labels(o, body)

    def kr_params(self, ty, names, proto=None):
        # parse K&R parameter declarations until '{'
        decls = {}
        while not self.is_('{'):
            attr = DeclAttr()
            base = self.declspec(attr)
            if base is None:
                self.error('expected declaration specifiers')
            while True:
                build, name, _ = self.declarator()
                t = build(base)
                if t.kind == ARRAY:
                    t = pointer_to(t.base)
                elif t.kind == FUNC:
                    t = pointer_to(t)
                decls[name.text] = t
                if not self.accept(','):
                    break
            self.expect(';')
        params = []
        pobjs = []
        for n in names:
            t = decls.get(n.text, ty_int)
            o = Obj(n.text, t, True)
            o.is_param = True
            o.tok = n
            # default argument promotions for the calling convention
            if proto is not None:
                pass
            elif t.kind == FLOAT:
                o.packed_param = ty_double
            elif t.is_integer() and t.size < 4:
                o.packed_param = ty_int
            params.append((n.text, o.packed_param or t))
            pobjs.append(o)
        nt = func_type(ty.ret, params, False, proto is None)
        nt.pobjs = pobjs
        nt.attrs = {'krdef': True}
        return nt

    def check_labels(self, fn, body):
        pass

    # ------------------------------------------------------------------
    # statements
    def compound_stmt(self, new_scope=True):
        """Parse after '{' up to and including '}'."""
        tok = self.toks[self.pos - 1]
        if new_scope:
            self.push_scope()
        stmts = []
        toks = self.toks
        while True:
            t = toks[self.pos]
            if t.kind == PUNCT and t.text == '}':
                break
            if t.kind == EOF:
                self.error('expected }')
            if t.kind == ID and t.text == '__label__':
                self.next()
                sc = self.scopes[-1]
                if sc.labels is None:
                    sc.labels = {}
                while True:
                    ln = self.expect_ident()
                    self.label_count += 1
                    sc.labels[ln.text] = '%s.__local.%d' % (ln.text, self.label_count)
                    if not self.accept(','):
                        break
                self.expect(';')
                continue
            if self.is_decl_start():
                stmts.extend(self.local_decl())
            else:
                stmts.append(self.stmt())
        self.next()
        if new_scope:
            self.pop_scope()
        return Node('block', lst=stmts, tok=tok)

    def is_decl_start(self):
        t = self.toks[self.pos]
        if t.kind != ID:
            if t.kind == PUNCT and t.text == '[' and self.toks[self.pos + 1].text == '[':
                # attribute - could be statement attribute
                j = self.pos
                depth = 0
                while True:
                    x = self.toks[j]
                    if x.text == '[':
                        depth += 1
                    elif x.text == ']':
                        depth -= 1
                        if depth == 0:
                            break
                    j += 1
                save = self.pos
                self.pos = j + 1
                r = self.is_decl_start()
                self.pos = save
                return r
            return False
        s = t.text
        if s in ('_Static_assert', 'static_assert'):
            return True
        if s == '__extension__':
            j = self.pos
            while self.toks[j].text == '__extension__':
                j += 1
            save = self.pos
            self.pos = j
            r = self.is_decl_start()
            self.pos = save
            return r
        if not self.is_typename(t):
            return False
        # a typedef name followed by ':' is a label
        if s not in TYPE_KEYWORDS and self.toks[self.pos + 1].text == ':' and self.toks[self.pos + 1].kind == PUNCT:
            return False
        return True

    def local_decl(self):
        if self.is_('_Static_assert') or self.is_('static_assert'):
            self.static_assert()
            return []
        while self.is_('__extension__'):
            self.next()
        attr = DeclAttr()
        base = self.declspec(attr)
        if base is None:
            base = ty_int
        res = []
        if self.accept(';'):
            return res
        while True:
            build, name, dattrs = self.declarator()
            ty = base if base == 'auto' else build(base)
            if name is None:
                self.error('expected identifier')
            asm_name = None
            if self.is_('__asm__'):
                self.next()
                self.expect('(')
                s = ''
                while self.toks[self.pos].kind == STR:
                    s += self.string_text(self.next())
                self.expect(')')
                asm_name = s
            dattrs.extend(self.attributes())
            allattrs = attr.attrs + dattrs
            if ty != 'auto' and attr.storage != 'typedef' and any(a[0] in ('vector_size', 'mode') for a in allattrs):
                ty = self.apply_type_attrs(ty, [a for a in allattrs if a[0] in ('vector_size', 'mode')])
            if attr.storage == 'typedef':
                ty = self.apply_type_attrs(ty, allattrs)
                if ty.has_vla() if ty.kind == ARRAY else False:
                    self.vla_stmts = res
                    self.compute_vla_sizes(ty)
                    self.vla_stmts = None
                self.scopes[-1].vars[name.text] = Typedef(ty)
            elif ty != 'auto' and ty.kind == FUNC:
                # block-scope function declaration
                save_scopes = self.scopes
                o = self.gmap.get(name.text)
                if o is None:
                    self.scopes = [self.scopes[0]]
                    try:
                        o = self.declare_func(ty, name, attr, allattrs, asm_name)
                    finally:
                        self.scopes = save_scopes
                    # not visible at file scope after the block ends
                    self.scopes[0].vars.pop(name.text, None)
                    o.decl_scope_depth = len(self.scopes)
                self.scopes[-1].vars[name.text] = o
            elif attr.storage == 'extern':
                o = self.gmap.get(name.text)
                if o is None:
                    o = self._new_global(name.text, ty, attr, asm_name, name)
                    o.is_extern = True
                    self._apply_obj_attrs(o, allattrs, attr)
                    if attr.tls:
                        o.is_tls = True
                else:
                    if o.ty.kind == ARRAY and o.ty.len is None and ty.kind == ARRAY:
                        o.ty = ty
                self.scopes[-1].vars[name.text] = o
            elif attr.storage == 'static':
                if ty == 'auto':
                    self.error('static auto not supported')
                self.static_count += 1
                o = Obj(name.text, ty)
                o.tok = name
                o.is_static = True
                o.is_def = True
                o.asm_name = '_%s.%d' % (name.text, self.static_count) if asm_name is None else asm_name
                if attr.tls:
                    o.is_tls = True
                self._apply_obj_attrs(o, allattrs, attr)
                self.globals.append(o)
                self.scopes[-1].vars[name.text] = o
                if self.accept('='):
                    o.init = self.parse_global_initializer(o)
                    o.align = max(o.align, o.ty.align)
                else:
                    o.init = None
            else:
                if ty == 'auto':
                    self.expect('=')
                    e = self.assign()
                    ety = e.ty
                    if ety.kind == ARRAY:
                        e = self.decay(e)
                        ety = e.ty
                    elif ety.kind == FUNC:
                        e = self.decay(e)
                        ety = e.ty
                    o = self.new_local(name.text, ety.unqual() if not base == 'auto' else ety, name)
                    self._apply_obj_attrs(o, allattrs, attr)
                    self.scopes[-1].vars[name.text] = o
                    res.append(Node('expr', a=self.new_assign(Node('var', o.ty, val=o, tok=name), e, name, init=True), tok=name))
                else:
                    if attr.tls:
                        self.error("'_Thread_local' in block scope requires 'static' or 'extern'", name)
                    if ty.kind == VOID:
                        self.error("variable has incomplete type 'void'", name)
                    o = self.new_local(name.text, ty, name)
                    self._apply_obj_attrs(o, allattrs, attr)
                    if ty.kind == ARRAY and ty.has_vla():
                        self.vla_stmts = res
                        self.compute_vla_sizes(ty)
                        self.vla_stmts = None
                        o.has_vla = True
                        self.cur_fn.has_vla = True
                        res.append(Node('vla_alloc', val=o, a=Node('var', ty_ulong, val=ty.vla_size), tok=name))
                    elif ty.kind == PTR:
                        self.prepare_vla(ty, res)
                    self.scopes[-1].vars[name.text] = o
                    if self.accept('='):
                        res.extend(self.local_initializer(o, name))
                    elif ty.kind in (STRUCT, UNION) and not ty.rec.complete:
                        self.error("variable has incomplete type '%s'" % type_str(ty), name)
                    if o.cleanup:
                        fn = self.lookup(o.cleanup)
                        if not isinstance(fn, Obj):
                            self.error("cleanup function '%s' not found" % o.cleanup, name)
                        res.append(Node('cleanup_reg', val=(o, fn), tok=name))
                        self.cur_fn.labels['__has_cleanup__'] = True
            if self.accept(','):
                continue
            self.expect(';')
            return res

    def new_local(self, name, ty, tok=None):
        o = Obj(name, ty, True)
        o.tok = tok
        self.fn_locals.append(o)
        return o

    def new_temp(self, ty):
        return self.new_local(None, ty)

    def compute_vla_sizes(self, ty):
        """Emit code computing sizes of VLA types into hidden locals (into self.vla_stmts)."""
        if ty.kind != ARRAY:
            return
        self.compute_vla_sizes(ty.base)
        if ty.vla_len is None and not ty.base.has_vla():
            return
        if ty.vla_size is not None:
            return
        v = self.new_temp(ty_ulong)
        ty.vla_size = v
        if ty.vla_len is not None:
            n = self.cast(ty.vla_len, ty_ulong)
        else:
            n = Node('num', ty_ulong, val=ty.len)
        es = self.elem_size_node(ty.base)
        e = self.new_binary('mul', n, es, None)
        self.vla_stmts.append(Node('expr', a=self.new_assign(Node('var', ty_ulong, val=v), e, None, init=True)))

    def elem_size_node(self, ty):
        if ty.kind == ARRAY:
            if ty.vla_size is not None:
                return Node('var', ty_ulong, val=ty.vla_size)
            if ty.vla_len is not None or ty.base.has_vla():
                # size not precomputed (e.g. VLA type in a cast): compute inline
                n = self.cast(ty.vla_len, ty_ulong) if ty.vla_len is not None else Node('num', ty_ulong, val=ty.len)
                return self.new_binary('mul', n, self.elem_size_node(ty.base), None)
        return Node('num', ty_ulong, val=ty.size)

    def prepare_vla(self, ty, out):
        t = ty
        while t.kind == PTR:
            t = t.base
        if t.kind == ARRAY and t.has_vla() and self.cur_fn is not None:
            self.vla_stmts = out
            self.compute_vla_sizes(t)
            self.vla_stmts = None

    def stmt(self):
        t = self.toks[self.pos]
        toks = self.toks
        if t.kind == ID:
            s = t.text
            if s == 'if':
                self.next()
                self.expect('(')
                self.push_scope()
                c = self.to_cond(self.expr())
                self.expect(')')
                then = self.sub_stmt()
                els = None
                if self.accept('else'):
                    els = self.sub_stmt()
                self.pop_scope()
                return Node('if', a=c, b=then, c=els, tok=t)
            if s == 'while':
                self.next()
                self.expect('(')
                self.push_scope()
                c = self.to_cond(self.expr())
                self.expect(')')
                body = self.sub_stmt()
                self.pop_scope()
                return Node('while', a=c, b=body, tok=t)
            if s == 'do':
                self.next()
                self.push_scope()
                body = self.sub_stmt()
                self.expect('while')
                self.expect('(')
                c = self.to_cond(self.expr())
                self.expect(')')
                self.expect(';')
                self.pop_scope()
                return Node('do', a=c, b=body, tok=t)
            if s == 'for':
                self.next()
                self.expect('(')
                self.push_scope()
                init = None
                if self.is_decl_start():
                    init = Node('block', lst=self.local_decl())
                elif not self.accept(';'):
                    init = Node('expr', a=self.expr())
                    self.expect(';')
                cond = None
                if not self.is_(';'):
                    cond = self.to_cond(self.expr())
                self.expect(';')
                inc = None
                if not self.is_(')'):
                    inc = self.expr()
                self.expect(')')
                body = self.sub_stmt()
                self.pop_scope()
                return Node('for', a=init, b=cond, c=inc, d=body, tok=t)
            if s == 'switch':
                self.next()
                self.expect('(')
                self.push_scope()
                c = self.expr()
                if not c.ty.is_integer():
                    self.error('statement requires expression of integer type', t)
                c = self.cast(c, self.promote_type(c.ty))
                self.expect(')')
                sw = Node('switch', a=c, lst=[], val=None, tok=t)
                self.switches.append(sw)
                sw.b = self.sub_stmt()
                self.switches.pop()
                self.pop_scope()
                return sw
            if s == 'case':
                self.next()
                if not self.switches:
                    self.error("'case' statement not in switch statement", t)
                sw = self.switches[-1]
                lo = self.eval_int(self.const_expr())
                hi = lo
                if self.accept('...'):
                    hi = self.eval_int(self.const_expr())
                self.expect(':')
                cty = sw.a.ty
                lo = wrap_int(lo, cty)
                hi = wrap_int(hi, cty)
                n = Node('case', val=(lo, hi), tok=t)
                sw.lst.append(n)
                if self.is_('}'):
                    n.a = Node('block', lst=[])
                else:
                    n.a = self.stmt()
                return n
            if s == 'default':
                self.next()
                self.expect(':')
                if not self.switches:
                    self.error("'default' statement not in switch statement", t)
                n = Node('default', tok=t)
                self.switches[-1].val = n
                if self.is_('}'):
                    n.a = Node('block', lst=[])
                else:
                    n.a = self.stmt()
                return n
            if s == 'break':
                self.next()
                self.expect(';')
                return Node('break', tok=t)
            if s == 'continue':
                self.next()
                self.expect(';')
                return Node('continue', tok=t)
            if s == 'goto':
                self.next()
                if self.accept('*'):
                    e = self.expr()
                    self.expect(';')
                    return Node('goto_ind', a=e, tok=t)
                lt = self.expect_ident()
                self.expect(';')
                return Node('goto', val=self.resolve_label(lt.text), tok=t)
            if s == 'return':
                self.next()
                if self.accept(';'):
                    return Node('return', tok=t)
                e = self.expr()
                self.expect(';')
                rt = self.cur_fn.ty.ret
                if rt.kind == VOID:
                    if e.ty.kind != VOID:
                        self.warn('void function should not return a value', t)
                    return Node('block', lst=[Node('expr', a=e), Node('return', tok=t)])
                e = self.assign_conv(e, rt, t)
                return Node('return', a=e, tok=t)
            if s == '__asm__':
                return self.asm_stmt()
            if s == '__attribute__':
                self.attributes()
                if self.accept(';'):
                    return Node('block', lst=[])
                return self.stmt()
            if t.text not in self.keywords and toks[self.pos + 1].kind == PUNCT and toks[self.pos + 1].text == ':':
                self.next()
                self.next()
                self.attributes()
                name = self.resolve_label(t.text)
                if self.is_('}'):
                    st = Node('block', lst=[])
                elif self.is_decl_start():
                    # C23: labels before declarations
                    st = Node('block', lst=self.local_decl())
                else:
                    st = self.stmt()
                return Node('label', val=name, a=st, tok=t)
        elif t.kind == PUNCT:
            if t.text == '{':
                self.next()
                return self.compound_stmt()
            if t.text == ';':
                self.next()
                return Node('block', lst=[])
            if t.text == '[' and toks[self.pos + 1].text == '[':
                self.attributes()
                if self.accept(';'):
                    return Node('block', lst=[])
                return self.stmt()
        e = self.expr()
        self.expect(';')
        return Node('expr', a=e, tok=t)

    def sub_stmt(self):
        self.push_scope()
        try:
            return self.stmt()
        finally:
            self.pop_scope()

    def resolve_label(self, name):
        for s in reversed(self.scopes):
            if s.labels and name in s.labels:
                return s.labels[name]
        return name

    def asm_stmt(self):
        t = self.next()
        quals = []
        while self.toks[self.pos].text in ('volatile', 'inline', 'goto'):
            quals.append(self.next().text)
        self.expect('(')
        tmpl = ''
        while self.toks[self.pos].kind == STR:
            tmpl += self.string_text(self.next())
        outputs = []
        inputs = []
        clobbers = []
        labels = []

        def operands(lst, is_out):
            while not self.is_(':') and not self.is_(')'):
                name = None
                if self.accept('['):
                    name = self.next().text
                    self.expect(']')
                c = ''
                while self.toks[self.pos].kind == STR:
                    c += self.string_text(self.next())
                self.expect('(')
                e = self.expr()
                self.expect(')')
                if not is_out:
                    if e.ty.kind == ARRAY or e.ty.kind == FUNC:
                        if 'm' not in c:
                            e = self.decay(e)
                lst.append((name, c, e))
                if not self.accept(','):
                    break
        if self.accept(':'):
            operands(outputs, True)
            if self.accept(':'):
                operands(inputs, False)
                if self.accept(':'):
                    while self.toks[self.pos].kind == STR:
                        clobbers.append(self.string_text(self.next()))
                        if not self.accept(','):
                            break
                    if self.accept(':'):
                        while self.is_ident():
                            labels.append(self.resolve_label(self.next().text))
                            if not self.accept(','):
                                break
        self.expect(')')
        self.expect(';')
        return Node('asm', val=(tmpl, outputs, inputs, clobbers, labels, 'volatile' in quals), tok=t)

    # ------------------------------------------------------------------
    # initializers
    def initializer(self, ty):
        it = Init(ty, ty.kind == ARRAY and ty.len is None)
        self.init_one(it, None)
        if it.ty.kind == ARRAY and (it.is_flex or ty.len is None) and it.kids is not None:
            it.ty = array_of(ty.base, len(it.kids))
        return it

    def is_char_array(self, ty):
        return ty.kind == ARRAY and ty.base.is_integer() and ty.base.size <= 4

    def init_one(self, it, expr):
        """Initialize 'it' from the next initializer (or the pre-parsed expr)."""
        ty = it.ty
        t = self.toks[self.pos]
        if expr is None:
            if t.kind == PUNCT and t.text == '{':
                if self.is_char_array(ty) and self.toks[self.pos + 1].kind == STR:
                    j = self.pos + 1
                    while self.toks[j].kind == STR:
                        j += 1
                    if self.toks[j].text == '}' or (self.toks[j].text == ',' and self.toks[j + 1].text == '}'):
                        self.next()
                        self.string_init(it)
                        self.accept(',')
                        self.expect('}')
                        return
                if ty.kind in (ARRAY, STRUCT, UNION):
                    self.init_list(it)
                    return
                if ty.complex:
                    self.next()
                    base = cplx_base(ty)
                    re = self.assign()
                    im = Node('num', base, val=0.0)
                    if self.accept(',') and not self.is_('}'):
                        im = self.assign()
                    self.accept(',')
                    self.expect('}')
                    it.expr = self.c_make(self.cast(re, base), self.cast(im, base), complex_of(base))
                    return
                # braces around scalar
                self.next()
                if self.is_('}'):
                    self.next()
                    return
                self.init_one(it, None)
                while self.accept(','):
                    if self.is_('}'):
                        break
                    self.warn('excess elements in scalar initializer')
                    self.init_one(Init(ty), None)
                self.expect('}')
                return
            if t.kind == STR and self.is_char_array(ty):
                self.string_init(it)
                return
            expr = self.assign()
        if ty.kind in (STRUCT, UNION):
            e = self.rvalue(expr)
            if e.ty.kind in (STRUCT, UNION) and e.ty.rec is ty.rec:
                it.expr = e
                return
            # brace elision: initialize the first member
            self.elide_into(it, expr)
            return
        if ty.kind == ARRAY:
            if expr.ty.kind == ARRAY and expr.kind == 'var' and expr.val.is_string and self.is_char_array(ty):
                # string literal passed through (already parsed)
                data = expr.val.init.data
                es = ty.base.size
                n = len(data) // es
                if it.is_flex or ty.len is None:
                    it.kids = [None] * n
                cnt = min(len(it.kids), n)
                for i in range(cnt):
                    k = Init(ty.base)
                    k.expr = Node('num', ty.base, val=wrap_int(int.from_bytes(data[i * es:(i + 1) * es], 'little'), ty.base))
                    it.kids[i] = k
                return
            if ty.vector and expr.ty.vector and expr.ty.size == ty.size:
                it.expr = expr
                return
            if expr.ty.kind == ARRAY and is_compatible(expr.ty.base, ty.base, quals=False) and expr.kind in ('complit', 'var', 'member', 'deref'):
                it.expr = expr
                return
            self.elide_into(it, expr)
            return
        it.expr = expr

    def elide_into(self, it, expr):
        """Brace elision: 'it' is an aggregate initialized without braces; consume
        initializers for its subobjects starting with the already parsed expr."""
        path = self.next_pos(it, [])
        if path is None:
            return
        self.init_at(path, expr)
        # continue with following initializers that belong to this aggregate
        while self.is_(',') and not (self.is_at(1, '}') or self.is_at(1, '.') or self.is_at(1, '[')):
            npath = self.next_pos(it, path)
            if npath is None:
                return
            self.next()
            path = npath
            self.init_at(path, None)

    def kid(self, parent, idx):
        k = parent.kids[idx]
        if k is None:
            pty = parent.ty
            if pty.kind == ARRAY:
                k = Init(pty.base)
            else:
                m = pty.rec.members[idx]
                flex = (m.ty.kind == ARRAY and m.ty.len == 0 and pty.rec.flexible and idx == len(pty.rec.members) - 1)
                k = Init(m.ty, flex)
                if pty.kind == UNION:
                    parent.mem = m
            parent.kids[idx] = k
        return k

    def first_idx(self, it, start):
        ty = it.ty
        if ty.kind == ARRAY:
            if it.is_flex or ty.len is None:
                while len(it.kids) <= start:
                    it.kids.append(None)
                return start
            return start if start < len(it.kids) else None
        members = ty.rec.members
        i = start
        while i < len(members) and members[i].is_bitfield and members[i].name is None:
            i += 1
        if i >= len(members):
            return None
        if ty.kind == UNION and start > 0:
            return None
        return i

    def next_pos(self, top, path):
        """Advance the designation path to the next subobject (at the same depth, popping as needed)."""
        path = [list(p) for p in path]
        if not path:
            i = self.first_idx(top, 0)
            if i is None:
                return None
            self.select(top, i)
            return [[top, i]]
        while path:
            parent, idx = path[-1]
            if parent.ty.kind == UNION:
                path.pop()
                continue
            i = self.first_idx(parent, idx + 1)
            if i is not None:
                path[-1][1] = i
                self.select(parent, i)
                return path
            path.pop()
        return None

    def select(self, parent, idx):
        if parent.ty.kind == UNION:
            m = parent.ty.rec.members[idx]
            if parent.mem is not m:
                parent.kids = [None] * len(parent.ty.rec.members)
                parent.mem = m

    def init_at(self, path, expr):
        """Initialize the subobject designated by path (leaf) from the next initializer.
        With brace elision, the leaf may be an aggregate: descend (extending path)."""
        while True:
            parent, idx = path[-1]
            k = self.kid(parent, idx)
            ty = k.ty
            t = self.toks[self.pos]
            if expr is None and t.kind == PUNCT and t.text == '{':
                self.init_one(k, None)
                return
            if ty.kind in (STRUCT, UNION, ARRAY):
                if expr is None:
                    if t.kind == STR and self.is_char_array(ty):
                        self.string_init(k)
                        return
                    expr = self.assign()
                e = self.rvalue(expr) if ty.kind != ARRAY else expr
                if ty.kind in (STRUCT, UNION) and e.ty.kind in (STRUCT, UNION) and e.ty.rec is ty.rec:
                    k.expr = e
                    return
                if ty.kind == ARRAY and self.is_char_array(ty) and expr.kind == 'var' and expr.val.is_string:
                    self.init_one(k, expr)
                    return
                # descend into first subobject
                i = self.first_idx(k, 0)
                if i is None:
                    if ty.kind == ARRAY and ty.len == 0:
                        # zero-size array: ignore
                        return
                    self.error('initializer for empty aggregate')
                self.select(k, i)
                path.append([k, i])
                continue
            if expr is None:
                expr = self.assign()
            k.expr = expr
            k.kids = None
            return

    def init_list(self, it):
        self.expect('{')
        path = []
        first = True
        while True:
            if self.is_('}'):
                break
            if not first:
                self.expect(',')
                if self.is_('}'):
                    break
            first = False
            t = self.toks[self.pos]
            if (t.text == '[' and t.kind == PUNCT) or (t.text == '.' and t.kind == PUNCT and self.toks[self.pos + 1].kind == ID):
                self.designated(it)
                path = self.last_designation
                continue
            if self.is_ident() and self.is_at(1, ':') and it.ty.kind in (STRUCT, UNION):
                nt = self.next()
                self.next()
                mp = self.find_member_path(it.ty, nt.text)
                if mp is None:
                    self.error("no member named '%s'" % nt.text, nt)
                path = []
                cur = it
                for m in mp:
                    self.select(cur, m.idx)
                    path.append([cur, m.idx])
                    cur = self.kid(cur, m.idx)
                self.init_at(path, None)
                continue
            npath = self.next_pos(it, path)
            if npath is None:
                self._skip_excess()
                continue
            path = npath
            self.init_at(path, None)
        self.expect('}')

    def designated(self, top):
        """Parse a designation and its initializer."""
        start = self.pos
        path = []
        cur = top
        ranges = None
        while True:
            t = self.toks[self.pos]
            if t.kind == PUNCT and t.text == '[':
                if cur.ty.kind != ARRAY:
                    self.error('array designator used for non-array type', t)
                self.next()
                lo = self.eval_int(self.const_expr())
                hi = lo
                if self.accept('...'):
                    hi = self.eval_int(self.const_expr())
                self.expect(']')
                if cur.is_flex or cur.ty.len is None:
                    while len(cur.kids) <= hi:
                        cur.kids.append(None)
                if hi >= len(cur.kids) or lo < 0:
                    self.error('array designator index (%d) exceeds array bounds' % hi, t)
                if hi != lo and ranges is None:
                    ranges = (len(path), lo, hi, self.pos)
                path.append([cur, lo])
                cur = self.kid(cur, lo)
                continue
            if t.kind == PUNCT and t.text == '.' and cur.ty.kind in (STRUCT, UNION):
                self.next()
                nt = self.expect_ident()
                mp = self.find_member_path(cur.ty, nt.text)
                if mp is None:
                    self.error("no member named '%s' in '%s'" % (nt.text, type_str(cur.ty)), nt)
                for m in mp:
                    self.select(cur, m.idx)
                    path.append([cur, m.idx])
                    cur = self.kid(cur, m.idx)
                continue
            break
        self.accept('=')
        if ranges is None:
            # the leaf may itself be an aggregate initialized without braces
            self.init_designated_leaf(path)
            self.last_designation = path
            return
        depth, lo, hi, after = ranges
        vstart = self.pos
        base_parent = path[depth][0]
        if self.pos == after + (1 if self.toks[after].text == '=' else 0) and base_parent.ty.kind == ARRAY \
                and base_parent.ty.base.is_scalar() and not self.is_('{'):
            # simple '[a ... b] = expr': evaluate the expression once
            e = self.assign()
            if self.cur_fn is not None and not self.static_init:
                try:
                    self.eval_reloc(self.rvalue(e))
                    const = True
                except NotConst:
                    const = False
                if not const:
                    tmp = self.new_temp(base_parent.ty.base)
                    tv = Node('var', tmp.ty, val=tmp, tok=e.tok)
                    self.init_pre.append(Node('expr', a=self.new_assign(tv, e, e.tok, init=True)))
                    for idx in range(lo, hi + 1):
                        k = self.kid(base_parent, idx)
                        k.expr = tv
                        k.kids = None
                    self.last_designation = path[:depth] + [[base_parent, hi]]
                    return
            for idx in range(lo, hi + 1):
                k = self.kid(base_parent, idx)
                k.expr = e
                k.kids = None
            self.last_designation = path[:depth] + [[base_parent, hi]]
            return
        # re-run the tail of the designator for each index in the range
        base_parent = path[depth][0]
        for idx in range(lo, hi + 1):
            self.pos = after
            sub = path[:depth] + [[base_parent, idx]]
            cur = self.kid(base_parent, idx)
            # re-walk remaining designators
            while True:
                t = self.toks[self.pos]
                if t.kind == PUNCT and t.text == '[':
                    self.next()
                    i2 = self.eval_int(self.const_expr())
                    self.expect(']')
                    sub.append([cur, i2])
                    cur = self.kid(cur, i2)
                    continue
                if t.kind == PUNCT and t.text == '.':
                    self.next()
                    nt = self.expect_ident()
                    for m in self.find_member_path(cur.ty, nt.text):
                        self.select(cur, m.idx)
                        sub.append([cur, m.idx])
                        cur = self.kid(cur, m.idx)
                    continue
                break
            self.accept('=')
            self.init_designated_leaf(sub)
            path = sub
        self.last_designation = path

    def init_designated_leaf(self, path):
        parent, idx = path[-1]
        k = self.kid(parent, idx)
        if self.is_('{') or k.ty.kind not in (STRUCT, UNION, ARRAY):
            self.init_one(k, None)
            return
        # aggregate leaf without braces: brace elision from its first member, keeping the
        # cursor inside it so following initializers continue there
        self.init_at(path, None)

    def string_init(self, it):
        t = self.toks[self.pos]
        vals, ety = self.parse_string_concat()
        ty = it.ty
        if it.is_flex or ty.len is None:
            n = len(vals)
            it.kids = [None] * n
            it.ty = array_of(ty.base, n)
            ty = it.ty
        n = min(ty.len, len(vals))
        base = ty.base
        for i in range(n):
            k = Init(base)
            k.expr = Node('num', base, val=wrap_int(vals[i], base))
            it.kids[i] = k

    def _skip_excess(self):
        # skip an excess initializer element
        self.warn('excess elements in initializer')
        if self.is_('{'):
            self.skip_balanced()
        else:
            self.assign()

    def find_member_path(self, ty, name):
        for m in ty.rec.members:
            if m.name == name:
                return [m]
            if m.name is None and m.ty.kind in (STRUCT, UNION) and not m.is_bitfield:
                p = self.find_member_path(m.ty, name)
                if p is not None:
                    return [m] + p
        return None

    def local_initializer(self, o, tok):
        save_pre = self.init_pre
        self.init_pre = []
        try:
            it = self.initializer(o.ty)
            pre = self.init_pre
        finally:
            self.init_pre = save_pre
        if pre:
            return pre + self._local_init2(o, tok, it)
        return self._local_init2(o, tok, it)

    def _local_init2(self, o, tok, it):
        if o.ty.kind == ARRAY and o.ty.len is None:
            o.ty = it.ty if it.ty.len is not None else array_of(o.ty.base, len(it.kids))
        stmts = []
        ty = o.ty
        if ty.kind in (STRUCT, UNION) and it.expr is not None:
            stmts.append(Node('expr', a=self.new_assign(Node('var', ty, val=o, tok=tok), it.expr, tok, init=True), tok=tok))
            return stmts
        if ty.is_scalar():
            if it.expr is None:
                e = Node('num', ty_int, val=0)
            else:
                e = it.expr
            stmts.append(Node('expr', a=self.new_assign(Node('var', ty, val=o, tok=tok), e, tok, init=True), tok=tok))
            return stmts
        if ty.kind == ARRAY and ty.vla_len is not None:
            # VLA with initializer {} (C23) -> zero
            stmts.append(Node('memzero', val=o, a=Node('var', ty_ulong, val=ty.vla_size), tok=tok))
            return stmts
        # aggregate: zero then assign elements
        stmts.append(Node('memzero', val=o, tok=tok))
        self.init_assigns(it, Node('var', ty, val=o, tok=tok), stmts, tok)
        return stmts

    def init_assigns(self, it, lhs, out, tok):
        ty = it.ty
        if it.expr is not None:
            if ty.kind == ARRAY:
                # array from string literal handled via kids; other array exprs (GNU) copy
                out.append(Node('expr', a=Node('memcpy_init', ty, a=lhs, b=it.expr), tok=tok))
                return
            out.append(Node('expr', a=self.new_assign(lhs, it.expr, tok, init=True), tok=tok))
            return
        if it.kids is None:
            return
        if ty.kind == ARRAY:
            for i, k in enumerate(it.kids):
                if k is None:
                    continue
                if self.init_is_zero(k):
                    continue
                e = Node('deref', ty.base, a=self.ptr_add(self.decay(lhs), Node('num', ty_long, val=i), tok), tok=tok)
                self.init_assigns(k, e, out, tok)
            return
        if ty.kind in (STRUCT, UNION):
            for i, k in enumerate(it.kids):
                if k is None:
                    continue
                m = ty.rec.members[i]
                if ty.kind == UNION and it.mem is not None and m is not it.mem:
                    continue
                if self.init_is_zero(k):
                    continue
                e = Node('member', m.ty, a=lhs, val=m, tok=tok)
                if m.ty.kind == ARRAY and m.ty.len == 0 and k.kids:
                    # flexible array member init in local - extend not supported; write anyway
                    pass
                self.init_assigns(k, e, out, tok)

    def init_is_zero(self, it):
        if it.expr is not None:
            e = it.expr
            return e.kind == 'num' and (e.val == 0 and not (isinstance(e.val, float) and str(e.val) == '-0.0'))
        if it.kids is None:
            return True
        return all(k is None or self.init_is_zero(k) for k in it.kids)

    # ---- static initializer evaluation
    def global_init_data(self, it, ty, size=None):
        gi = GlobalInit(ty.size if size is None else size)
        self.write_init(gi, it, ty, 0)
        return gi

    def write_init(self, gi, it, ty, off):
        if it.expr is not None:
            e = it.expr
            if ty.kind in (STRUCT, UNION):
                # constant struct-valued expression: compound literal or variable with init
                src = self.static_struct_source(e)
                if src is None:
                    self.error('initializer element is not a compile-time constant', e.tok)
                gi.data[off:off + ty.size] = src.data[:ty.size]
                for (o2, tgt, add, sz) in src.relocs:
                    if o2 < ty.size:
                        gi.relocs.append((off + o2, tgt, add, sz))
                return
            if ty.kind == ARRAY:
                src = self.static_struct_source(e)
                if src is None:
                    self.error('initializer element is not a compile-time constant', e.tok)
                gi.data[off:off + ty.size] = src.data[:ty.size]
                return
            self.write_scalar(gi, e, ty, off)
            return
        if it.kids is None:
            return
        if ty.kind == ARRAY:
            bt = ty.base
            es = bt.size
            for i, k in enumerate(it.kids):
                if k is not None:
                    self.write_init(gi, k, bt, off + i * es)
            return
        if ty.kind in (STRUCT, UNION):
            for i, k in enumerate(it.kids):
                if k is None:
                    continue
                m = ty.rec.members[i]
                if ty.kind == UNION and it.mem is not None and m is not it.mem:
                    continue
                if m.is_bitfield:
                    v = self.eval_int(self.cast(k.expr, m.ty)) if k.expr is not None else 0
                    mask = (1 << m.bit_width) - 1
                    cs = m.csize
                    o = off + m.offset
                    cur = int.from_bytes(gi.data[o:o + cs], 'little')
                    cur &= ~(mask << m.bit_offset)
                    cur |= (v & mask) << m.bit_offset
                    gi.data[o:o + cs] = cur.to_bytes(cs, 'little')
                    continue
                mty = m.ty
                if mty.kind == ARRAY and mty.len == 0 and k.kids is not None:
                    mty = array_of(mty.base, len(k.kids))
                    need = off + m.offset + mty.size
                    if need > len(gi.data):
                        gi.data.extend(bytes(need - len(gi.data)))
                self.write_init(gi, k, mty, off + m.offset)

    def static_struct_source(self, e):
        while e.kind == 'cast':
            e = e.a
        if e.kind == 'var' and e.val.init is not None and not e.val.is_local:
            return e.val.init
        if e.kind == 'comma' and e.b.kind == 'var':
            return self.static_struct_source(e.b)
        if e.kind == 'complit' and e.val.init is not None:
            return e.val.init
        if e.kind == 'var' and e.val.is_local:
            return None
        return None

    def write_scalar(self, gi, e, ty, off):
        e = self.cast(e, ty)
        if ty.complex:
            try:
                re, im = self.complex_const(e)
            except NotConst:
                self.error('initializer element is not a compile-time constant', e.tok)
            fmt = '<f' if ty.kind == FLOAT else '<d'
            es = 4 if ty.kind == FLOAT else 8
            gi.data[off:off + es] = _struct.pack(fmt, re)
            gi.data[off + es:off + 2 * es] = _struct.pack(fmt, im)
            return
        if ty.is_float():
            try:
                v = self.eval_float(e)
            except NotConst:
                self.error('initializer element is not a compile-time constant', e.tok)
            if ty.kind == FLOAT:
                gi.data[off:off + 4] = _struct.pack('<f', v)
            else:
                gi.data[off:off + 8] = _struct.pack('<d', v)
            if ty.complex:
                pass
            return
        try:
            v = self.eval_reloc(e)
        except NotConst:
            self.error('initializer element is not a compile-time constant', e.tok)
        target, addend = v
        sz = ty.size
        if target is None:
            v = addend & ((1 << (sz * 8)) - 1)
            gi.data[off:off + sz] = v.to_bytes(sz, 'little')
        else:
            if sz != 8 and sz != 4:
                self.error('initializer element is not a compile-time constant', e.tok)
            gi.relocs.append((off, target, addend, sz))

    # ------------------------------------------------------------------
    # constant evaluation
    def eval_int(self, e):
        v = self.eval_const(e)
        if isinstance(v, float):
            return int(v)
        return v

    def const_expr(self):
        return self.cond()

    def eval_const(self, e):
        k = e.kind
        if k == 'num':
            return e.val
        ty = e.ty
        if k == 'cast':
            if ty.kind == VOID:
                raise NotConst()
            v = self.eval_const(e.a)
            if ty.is_float():
                v = float(v)
                return f32(v) if ty.kind == FLOAT else v
            if ty.is_integer() or ty.kind == PTR:
                if isinstance(v, float):
                    if v != v or v in (float('inf'), float('-inf')):
                        return 0
                    v = int(v)
                if ty.kind == PTR:
                    return v & 0xffffffffffffffff
                return wrap_int(v, ty)
            raise NotConst()
        if k in ('add', 'sub', 'mul', 'div', 'mod', 'band', 'bor', 'bxor', 'shl', 'shr'):
            if ty.kind == PTR:
                raise NotConst()
            a = self.eval_const(e.a)
            b = self.eval_const(e.b)
            return self.fold_binop(k, a, b, ty, e.a.ty)
        if k in ('eq', 'ne', 'lt', 'le', 'gt', 'ge'):
            if e.a.ty.kind == PTR or e.b.ty.kind == PTR:
                ra = self.eval_reloc(e.a)
                rb = self.eval_reloc(e.b)
                if ra[0] is not rb[0]:
                    if k in ('eq', 'ne') and (ra[0] is None or rb[0] is None):
                        # address of object vs null
                        return 0 if k == 'eq' else 1
                    raise NotConst()
                a, b = ra[1], rb[1]
            else:
                a = self.eval_const(e.a)
                b = self.eval_const(e.b)
            return int({'eq': a == b, 'ne': a != b, 'lt': a < b, 'le': a <= b, 'gt': a > b, 'ge': a >= b}[k])
        if k == 'land':
            if not self.eval_const(e.a):
                return 0
            return 1 if self.eval_const(e.b) else 0
        if k == 'lor':
            if self.eval_const(e.a):
                return 1
            return 1 if self.eval_const(e.b) else 0
        if k == 'not':
            if e.a.ty.kind == PTR:
                r = self.eval_reloc(e.a)
                if r[0] is not None:
                    return 0
                return 0 if r[1] else 1
            return 0 if self.eval_const(e.a) else 1
        if k == 'neg':
            v = self.eval_const(e.a)
            if isinstance(v, float):
                return -v
            return wrap_int(-v, ty)
        if k == 'bnot':
            return wrap_int(~self.eval_const(e.a), ty)
        if k == 'cond':
            c = e.a
            if c.ty.kind == PTR:
                r = self.eval_reloc(c)
                cv = r[0] is not None or r[1] != 0
            else:
                cv = self.eval_const(c)
            if e.b is None:
                return self.eval_const(self.cast(c, e.ty)) if cv else self.eval_const(e.c)
            return self.eval_const(e.b if cv else e.c)
        if k == 'comma':
            return self.eval_const(e.b)
        if k == 'tobool':
            if e.a.ty.kind == PTR:
                r = self.eval_reloc(e.a)
                return 1 if (r[0] is not None or r[1]) else 0
            return 1 if self.eval_const(e.a) else 0
        raise NotConst()

    def fold_binop(self, k, a, b, ty, lty):
        if isinstance(a, float) or isinstance(b, float) or ty.is_float():
            a = float(a)
            b = float(b)
            if k == 'add':
                r = a + b
            elif k == 'sub':
                r = a - b
            elif k == 'mul':
                r = a * b
            elif k == 'div':
                if b == 0:
                    if a == 0 or a != a:
                        r = float('nan')
                    else:
                        r = float('inf') if (a > 0) == (str(b)[0] != '-') else float('-inf')
                else:
                    r = a / b
            else:
                raise NotConst()
            return f32(r) if ty.kind == FLOAT else r
        if k == 'add':
            r = a + b
        elif k == 'sub':
            r = a - b
        elif k == 'mul':
            r = a * b
        elif k == 'div':
            if b == 0:
                raise NotConst()
            r = abs(a) // abs(b)
            if (a < 0) != (b < 0):
                r = -r
        elif k == 'mod':
            if b == 0:
                raise NotConst()
            r = abs(a) % abs(b)
            if a < 0:
                r = -r
        elif k == 'band':
            r = a & b
        elif k == 'bor':
            r = a | b
        elif k == 'bxor':
            r = a ^ b
        elif k == 'shl':
            if b < 0 or b >= ty.size * 8:
                r = 0
            else:
                r = a << b
        elif k == 'shr':
            if b < 0 or b >= ty.size * 8:
                r = 0 if (ty.unsigned or a >= 0) else -1
            else:
                r = a >> b
        else:
            raise NotConst()
        return wrap_int(r, ty)

    def eval_float(self, e):
        v = self.eval_const(e)
        return float(v)

    def eval_reloc(self, e):
        """Evaluate an address constant: returns (target Obj or None, addend)."""
        k = e.kind
        if k == 'num':
            if isinstance(e.val, float):
                return None, int(e.val)
            return None, e.val
        if k == 'addr':
            return self.eval_addr(e.a)
        if k == 'cast':
            if e.ty.is_integer() and e.ty.size < 8 and e.a.ty.kind == PTR:
                r = self.eval_reloc(e.a)
                if r[0] is not None:
                    raise NotConst()
                return None, wrap_int(r[1], e.ty)
            if e.a.ty.is_float():
                return None, self.eval_int(e)
            r = self.eval_reloc(e.a)
            if r[0] is None and e.ty.is_integer():
                return None, wrap_int(r[1], e.ty)
            return r
        if k == 'add' or k == 'sub':
            if e.ty.kind == PTR or e.a.ty.kind == PTR:
                t, a = self.eval_reloc(e.a)
                t2, b = self.eval_reloc(e.b)
                if k == 'add':
                    if t is not None and t2 is not None:
                        raise NotConst()
                    return (t or t2), a + b
                if t2 is not None:
                    if t is t2:
                        return None, a - b
                    raise NotConst()
                return t, a - b
            if e.ty.is_integer() and (e.a.ty.kind == PTR or e.b.ty.kind == PTR):
                t, a = self.eval_reloc(e.a)
                t2, b = self.eval_reloc(e.b)
                if k == 'sub' and t is t2:
                    return None, a - b
                raise NotConst()
        if k == 'div' and e.a.kind == 'sub' and e.a.a.ty.kind == PTR:
            # pointer difference / size
            t, a = self.eval_reloc(e.a)
            if t is None:
                b = self.eval_const(e.b)
                return None, a // b
        if k == 'var' and e.ty.kind in (ARRAY, FUNC):
            return e.val, 0
        if k == 'cond':
            c = e.a
            if c.ty.kind == PTR:
                r = self.eval_reloc(c)
                cv = r[0] is not None or r[1] != 0
            else:
                cv = self.eval_const(c)
            if e.b is None:
                return self.eval_reloc(c) if cv else self.eval_reloc(e.c)
            return self.eval_reloc(e.b if cv else e.c)
        if k == 'comma':
            return self.eval_reloc(e.b)
        if k == 'labeladdr':
            return ('label', e.val, self.cur_fn), 0
        return None, self.eval_const(e)

    def eval_addr(self, e):
        k = e.kind
        if k == 'var':
            o = e.val
            if o.is_local:
                raise NotConst()
            return o, 0
        if k == 'complit':
            o = e.val
            if o.is_local:
                raise NotConst()
            return o, 0
        if k == 'deref':
            return self.eval_reloc(e.a)
        if k == 'member':
            t, a = self.eval_addr(e.a)
            return t, a + e.val.offset
        if k == 'cast':
            return self.eval_addr(e.a)
        if k == 'comma':
            return self.eval_addr(e.b)
        raise NotConst()

    # ------------------------------------------------------------------
    # type conversion helpers
    def promote_type(self, ty):
        k = ty.kind
        if k in (BOOL, CHAR, SHORT):
            return ty_int
        if k == ENUM:
            return ty_uint if ty.unsigned and ty.size == 4 else (ty_int if ty.size < 4 or ty.size == 4 else (ty_ulong if ty.unsigned else ty_long))
        return ty

    def promote(self, e):
        ty = e.ty
        k = ty.kind
        if e.kind == 'member' and e.val.is_bitfield:
            w = e.val.bit_width
            if w < 32 or (w == 32 and not ty.unsigned):
                if ty.size <= 4 or w < 32:
                    return self.cast(e, ty_int)
            if ty.size <= 4:
                return self.cast(e, ty_uint if ty.unsigned else ty_int)
            return e
        if k in (BOOL, CHAR, SHORT):
            return self.cast(e, ty_int)
        if k == ENUM:
            return self.cast(e, self.promote_type(ty))
        return e

    def arith_common(self, a, b):
        ta = a.ty
        tb = b.ty
        if ta.kind == LDOUBLE or tb.kind == LDOUBLE:
            return ty_ldouble
        if ta.kind == DOUBLE or tb.kind == DOUBLE:
            return ty_double
        if ta.kind == FLOAT or tb.kind == FLOAT:
            return ty_float
        ta = self.promote_type(ta) if not (a.kind == 'member' and a.val.is_bitfield) else self.promote(a).ty
        tb = self.promote_type(tb) if not (b.kind == 'member' and b.val.is_bitfield) else self.promote(b).ty
        if ta.kind == tb.kind and ta.unsigned == tb.unsigned:
            return ta
        ra, rb = int_rank(ta), int_rank(tb)
        if ta.unsigned == tb.unsigned:
            return ta if ra >= rb else tb
        if ta.unsigned:
            u, s, ru, rs = ta, tb, ra, rb
        else:
            u, s, ru, rs = tb, ta, rb, ra
        if ru >= rs:
            return u
        if s.size > u.size:
            return s
        return {INT: ty_uint, LONG: ty_ulong, LLONG: ty_ullong, INT128: ty_uint128}.get(s.kind, ty_ulong)

    def decay(self, e):
        ty = e.ty
        if ty.kind == ARRAY:
            return Node('addr', pointer_to(ty.base), a=e, tok=e.tok)
        if ty.kind == FUNC:
            return Node('addr', pointer_to(ty), a=e, tok=e.tok)
        return e

    def rvalue(self, e):
        """Array/function decay for use as a value."""
        ty = e.ty
        k = ty.kind
        if (k == ARRAY and not ty.vector) or k == FUNC:
            return self.decay(e)
        if ty.atomic and (ty.is_integer() or k == PTR) and e.kind in ('var', 'deref', 'member') and not self.in_sizeof:
            return Node('atomic_load', ty.unqual(), lst=[Node('addr', pointer_to(ty), a=e, tok=e.tok)], tok=e.tok)
        return e

    def atomic_lvalue(self, e):
        t = e.ty
        return t.atomic and (t.is_integer() or t.kind == PTR) and not (e.kind == 'member' and e.val.is_bitfield)

    def cast(self, e, ty):
        et = e.ty
        if et is ty:
            return e
        if (ty.complex or et.complex) and ty.kind not in (STRUCT, UNION):
            if ty.complex and et.complex and ty.kind == et.kind:
                return e
            return self.complex_cast(e, ty)
        if ty.kind == VOID:
            return Node('cast', ty, a=e, tok=e.tok)
        e = self.rvalue(e)
        et = e.ty
        if et.kind == ty.kind and et.size == ty.size and et.unsigned == ty.unsigned and ty.kind not in (STRUCT, UNION, ARRAY) and et.complex == ty.complex:
            if et.kind == PTR or ty.kind == PTR:
                if e.kind == 'num':
                    return Node('num', ty, val=e.val, tok=e.tok)
                return Node('cast', ty, a=e, tok=e.tok) if et.base is not ty.base else e
            if e.kind == 'num':
                return Node('num', ty, val=e.val, tok=e.tok)
            if et.kind == ENUM or ty.kind == ENUM or et.const != ty.const or et.volatile != ty.volatile or et.is_plain_char != ty.is_plain_char:
                return Node('cast', ty, a=e, tok=e.tok)
            return e
        if e.kind == 'num' and (ty.is_arith() or ty.kind == PTR) and not ty.complex and not et.complex:
            v = e.val
            if ty.is_float():
                v = float(v)
                if ty.kind == FLOAT:
                    v = f32(v)
                return Node('num', ty, val=v, tok=e.tok)
            if isinstance(v, float):
                if v != v or abs(v) == float('inf'):
                    v = 0
                else:
                    if ty.kind == BOOL:
                        return Node('num', ty, val=1 if v else 0, tok=e.tok)
                    v = int(v)
                    if ty.unsigned and v < 0 and ty.kind != BOOL:
                        # UB; mimic arm64 saturation
                        v = 0
            if ty.kind == PTR:
                return Node('num', ty, val=v & 0xffffffffffffffff, tok=e.tok)
            return Node('num', ty, val=wrap_int(v, ty), tok=e.tok)
        return Node('cast', ty, a=e, tok=e.tok)

    def to_cond(self, e):
        e = self.rvalue(e)
        if e.ty.complex:
            return self.complex_to_bool(e)
        if not e.ty.is_scalar():
            self.error('statement requires expression of scalar type', e.tok)
        return e

    def assign_conv(self, e, ty, tok=None):
        """Convert e to type ty as if by assignment."""
        e = self.rvalue(e)
        if ty.vector or e.ty.vector:
            if ty.vector and e.ty.vector and ty.size == e.ty.size:
                return e
            if ty.vector and e.ty.is_arith():
                return self.vector_splat(e, ty)
            self.error('incompatible vector types in assignment', tok or e.tok)
        if ty.kind in (STRUCT, UNION):
            if e.ty.kind not in (STRUCT, UNION) or e.ty.rec is not ty.rec:
                if ty.kind == UNION and ty.rec.transparent:
                    # transparent union: pass first member compatible
                    return e
                self.error('incompatible type in assignment (%s to %s)' % (type_str(e.ty), type_str(ty)), tok or e.tok)
            return e
        if ty.kind == PTR and e.ty.is_integer() and not is_null_const(e):
            pass
        if ty.kind == BOOL:
            return self.to_bool(e)
        if not (e.ty.is_scalar()) and ty.is_scalar():
            self.error('incompatible type in assignment (%s to %s)' % (type_str(e.ty), type_str(ty)), tok or e.tok)
        return self.cast(e, ty)

    def to_bool(self, e):
        e = self.rvalue(e)
        if e.ty.complex:
            return self.complex_to_bool(e)
        if e.kind == 'num':
            return Node('num', ty_bool, val=1 if e.val else 0, tok=e.tok)
        if e.ty.kind == BOOL:
            return e
        return Node('cast', ty_bool, a=e, tok=e.tok)

    # ------------------------------------------------------------------
    # expression construction
    def new_binary(self, kind, a, b, tok):
        a = self.rvalue(a)
        b = self.rvalue(b)
        ta, tb = a.ty, b.ty
        if ta.vector or tb.vector:
            return self.vector_binary(kind, a, b, tok)
        if ta.complex or tb.complex:
            if kind in ('gt', 'ge', 'lt', 'le'):
                self.error('invalid operands to comparison (complex)', tok)
            return self.complex_binary(kind, a, b, tok)
        if kind == 'add':
            if ta.is_arith() and tb.is_arith():
                return self.arith_node(kind, a, b, tok)
            if ta.kind == PTR and tb.is_integer():
                return self.ptr_add(a, b, tok)
            if tb.kind == PTR and ta.is_integer():
                return self.ptr_add(b, a, tok)
            self.error('invalid operands to binary + (%s and %s)' % (type_str(ta), type_str(tb)), tok)
        if kind == 'sub':
            if ta.is_arith() and tb.is_arith():
                return self.arith_node(kind, a, b, tok)
            if ta.kind == PTR and tb.is_integer():
                return self.ptr_add(a, self.new_unary_neg(self.cast(self.promote(b), ty_long), tok), tok)
            if ta.kind == PTR and tb.kind == PTR:
                es = self.elem_size_node(ta.base) if ta.base.kind != VOID else Node('num', ty_long, val=1)
                d = Node('sub', ty_long, a=self.cast(a, ty_long), b=self.cast(b, ty_long), tok=tok)
                if es.kind == 'num':
                    if es.val == 1:
                        return d
                    if es.val == 0:
                        es = Node('num', ty_long, val=1)
                    return self.arith_node('div', d, Node('num', ty_long, val=es.val), tok)
                return Node('div', ty_long, a=d, b=self.cast(es, ty_long), tok=tok)
            self.error('invalid operands to binary - (%s and %s)' % (type_str(ta), type_str(tb)), tok)
        if kind in ('mul', 'div'):
            if not (ta.is_arith() and tb.is_arith()):
                self.error('invalid operands to binary expression (%s and %s)' % (type_str(ta), type_str(tb)), tok)
            return self.arith_node(kind, a, b, tok)
        if kind in ('mod', 'band', 'bor', 'bxor'):
            if not (ta.is_integer() and tb.is_integer()):
                self.error('invalid operands to binary expression (%s and %s)' % (type_str(ta), type_str(tb)), tok)
            return self.arith_node(kind, a, b, tok)
        if kind in ('shl', 'shr'):
            if not (ta.is_integer() and tb.is_integer()):
                self.error('invalid operands to binary expression (%s and %s)' % (type_str(ta), type_str(tb)), tok)
            a = self.promote(a)
            b = self.promote(b)
            if a.kind == 'num' and b.kind == 'num':
                return Node('num', a.ty, val=self.fold_binop(kind, a.val, b.val, a.ty, a.ty), tok=tok)
            return Node(kind, a.ty, a=a, b=b, tok=tok)
        if kind in ('eq', 'ne', 'lt', 'le', 'gt', 'ge'):
            if ta.is_arith() and tb.is_arith():
                ct = self.arith_common(a, b)
                a = self.cast(a, ct)
                b = self.cast(b, ct)
                if a.kind == 'num' and b.kind == 'num':
                    av, bv = a.val, b.val
                    r = {'eq': av == bv, 'ne': av != bv, 'lt': av < bv, 'le': av <= bv, 'gt': av > bv, 'ge': av >= bv}[kind]
                    return Node('num', ty_int, val=int(r), tok=tok)
            elif ta.kind == PTR or tb.kind == PTR:
                if ta.kind != PTR:
                    a = self.cast(a, tb)
                elif tb.kind != PTR:
                    b = self.cast(b, ta)
            else:
                self.error('invalid operands to comparison (%s and %s)' % (type_str(ta), type_str(tb)), tok)
            if kind == 'gt':
                return Node('lt', ty_int, a=b, b=a, tok=tok)
            if kind == 'ge':
                return Node('le', ty_int, a=b, b=a, tok=tok)
            return Node(kind, ty_int, a=a, b=b, tok=tok)
        if kind in ('land', 'lor'):
            if not (ta.is_scalar() and tb.is_scalar()):
                self.error('invalid operands to logical operator', tok)
            if a.kind == 'num' and b.kind == 'num' and not isinstance(a.val, float) and not isinstance(b.val, float):
                if kind == 'land':
                    return Node('num', ty_int, val=int(bool(a.val) and bool(b.val)), tok=tok)
                return Node('num', ty_int, val=int(bool(a.val) or bool(b.val)), tok=tok)
            return Node(kind, ty_int, a=a, b=b, tok=tok)
        self.error('unknown binary operator ' + kind, tok)

    def arith_node(self, kind, a, b, tok):
        ct = self.arith_common(a, b)
        a = self.cast(a, ct)
        b = self.cast(b, ct)
        if a.kind == 'num' and b.kind == 'num' and not ct.complex:
            try:
                return Node('num', ct, val=self.fold_binop(kind, a.val, b.val, ct, ct), tok=tok)
            except NotConst:
                pass
        return Node(kind, ct, a=a, b=b, tok=tok)

    def new_unary_neg(self, e, tok):
        e = self.rvalue(e)
        if e.ty.vector:
            return self.vector_unary('neg', e, tok)
        if e.ty.complex:
            return self.complex_unary('neg', e, tok)
        e = self.promote(e)
        if e.kind == 'num':
            v = -e.val
            return Node('num', e.ty, val=v if isinstance(v, float) else wrap_int(v, e.ty), tok=tok)
        return Node('neg', e.ty, a=e, tok=tok)

    def ptr_add(self, p, i, tok):
        base = p.ty.base
        if base.kind == VOID or base.kind == FUNC:
            es = Node('num', ty_long, val=1)
        else:
            es = self.elem_size_node(base)
            if es.kind == 'num':
                es = Node('num', ty_long, val=es.val)
            else:
                es = self.cast(es, ty_long)
        i = self.cast(self.promote(i), ty_long)
        if es.kind == 'num' and es.val == 1:
            off = i
        elif es.kind == 'num' and i.kind == 'num':
            off = Node('num', ty_long, val=wrap_int(i.val * es.val, ty_long))
        else:
            off = Node('mul', ty_long, a=i, b=es, tok=tok)
        if off.kind == 'num' and p.kind == 'add' and p.ty.kind == PTR and p.b.kind == 'num':
            # fold (p + c1) + c2
            return Node('add', p.ty, a=p.a, b=Node('num', ty_long, val=p.b.val + off.val), tok=tok)
        return Node('add', p.ty, a=p, b=off, tok=tok)

    def check_lvalue(self, e, tok):
        k = e.kind
        if k in ('var', 'deref', 'member', 'complit', 'str_lit'):
            if k == 'member' and not self.is_lvalue(e.a) and e.a.kind != 'deref':
                pass
            return
        if k == 'cast' and e.ty.kind == e.a.ty.kind and self.opts.get('lenient', True):
            # GCC's old cast-as-lvalue extension is not supported
            pass
        self.error('expression is not assignable', tok)

    def is_lvalue(self, e):
        return e.kind in ('var', 'deref', 'member', 'complit', 'str_lit')

    def new_assign(self, lhs, rhs, tok, init=False):
        if not init:
            self.check_lvalue(lhs, tok)
            if lhs.ty.kind == ARRAY and not lhs.ty.vector:
                self.error('array type is not assignable', tok)
        if lhs.ty.const and not init:
            self.warn('assignment to const-qualified lvalue', tok)
        rhs = self.assign_conv(rhs, lhs.ty.unqual() if lhs.ty.kind not in (STRUCT, UNION) else lhs.ty, tok)
        if self.atomic_lvalue(lhs) and not init:
            return Node('atomic_assign', lhs.ty.unqual(), lst=[Node('addr', pointer_to(lhs.ty), a=lhs, tok=tok), rhs], tok=tok)
        return Node('assign', lhs.ty, a=lhs, b=rhs, tok=tok)

    # ------------------------------------------------------------------
    # expressions
    def expr(self):
        e = self.assign()
        while self.is_(','):
            tok = self.next()
            b = self.assign()
            b = self.rvalue(b)
            e = Node('comma', b.ty, a=e, b=b, tok=tok)
        return e

    def assign(self):
        lhs = self.cond()
        t = self.toks[self.pos]
        if t.kind == PUNCT and t.text in _ASSIGN_OPS:
            self.next()
            rhs = self.assign()
            op = _ASSIGN_OPS[t.text]
            if op is None:
                return self.new_assign(lhs, rhs, t)
            return self.opassign(op, lhs, rhs, t)
        return lhs

    def opassign(self, op, lhs, rhs, tok):
        self.check_lvalue(lhs, tok)
        rhs = self.rvalue(rhs)
        lt = lhs.ty
        if lt.complex or rhs.ty.complex or lt.kind == INT128 or rhs.ty.kind == INT128 or lt.vector:
            return self.complex_opassign(op, lhs, rhs, tok)
        amap = {'add': 'add', 'sub': 'sub', 'band': 'and', 'bor': 'or', 'bxor': 'xor'}
        if self.atomic_lvalue(lhs) and op in amap and rhs.ty.is_integer():
            addr = Node('addr', pointer_to(lt), a=lhs, tok=tok)
            if lt.kind == PTR:
                es = self.elem_size_node(lt.base) if lt.base.kind not in (VOID, FUNC) else Node('num', ty_long, val=1)
                r = self.new_binary('mul', self.cast(rhs, ty_long), self.cast(es, ty_long), tok)
            else:
                r = self.cast(rhs, lt.unqual())
            return Node('atomic_rmw', lt.unqual(), val=(amap[op], True), lst=[addr, r], tok=tok)
        if lt.kind == PTR:
            if op not in ('add', 'sub') or not rhs.ty.is_integer():
                self.error('invalid operands to compound assignment', tok)
            base = lt.base
            es = self.elem_size_node(base) if base.kind not in (VOID, FUNC) else Node('num', ty_long, val=1)
            r = self.cast(self.promote(rhs), ty_long)
            if es.kind == 'num':
                if es.val != 1:
                    r = self.arith_node('mul', r, Node('num', ty_long, val=es.val), tok)
            else:
                r = Node('mul', ty_long, a=r, b=self.cast(es, ty_long), tok=tok)
            return Node('opassign', lt, a=lhs, b=r, val=op, tok=tok, c=None)
        if not lt.is_arith() or not rhs.ty.is_arith():
            self.error('invalid operands to compound assignment (%s and %s)' % (type_str(lt), type_str(rhs.ty)), tok)
        # compute in common type
        if op in ('shl', 'shr'):
            ct = self.promote(Node('var', lt)).ty if lt.kind != BOOL else ty_int
            ct = self.promote_type(lt)
            r = self.promote(rhs)
        else:
            dummy = Node('var', lt)
            if lhs.kind == 'member' and lhs.val.is_bitfield:
                dummy = lhs
            ct = self.arith_common(dummy, rhs)
            if op in ('mod', 'band', 'bor', 'bxor') and not (lt.is_integer() and rhs.ty.is_integer()):
                self.error('invalid operands to compound assignment', tok)
            r = self.cast(rhs, ct)
        return Node('opassign', lt, a=lhs, b=r, val=op, c=ct, tok=tok)

    def cond(self):
        c = self.binary(1)
        if self.is_('?'):
            tok = self.next()
            c = self.rvalue(c)
            if c.ty.complex:
                c = self.complex_to_bool(c)
            if self.is_(':'):
                # GNU a ?: b
                self.next()
                els = self.rvalue(self.cond())
                return self.make_cond(c, None, els, tok)
            then = self.rvalue(self.expr())
            self.expect(':')
            els = self.rvalue(self.cond())
            return self.make_cond(c, then, els, tok)
        return c

    def unqual_deep(self, t):
        if t.kind == ARRAY:
            b = self.unqual_deep(t.base)
            if b is t.base:
                return t.unqual()
            n = t.copy()
            n.base = b
            n.const = n.volatile = n.restrict = n.atomic = False
            return n
        return t.unqual()

    def composite(self, a, b):
        if a.kind == ARRAY and b.kind == ARRAY:
            base = self.composite(a.base, b.base)
            if a.len is not None and a.vla_len is None:
                n = a.len
            else:
                n = b.len if b.vla_len is None else None
            t = array_of(base, n)
            return t.qualified(a.const or b.const, a.volatile or b.volatile)
        if a.kind == PTR and b.kind == PTR:
            return pointer_to(self.composite(a.base, b.base)).qualified(a.const or b.const, a.volatile or b.volatile)
        if a.kind == FUNC and b.kind == FUNC:
            if a.oldstyle and not b.oldstyle:
                return b
            return a
        return a.unqual().qualified(a.const or b.const, a.volatile or b.volatile) if a.kind not in (STRUCT, UNION) else a

    def make_cond(self, c, then, els, tok):
        gnu = then is None
        t1 = c.ty if gnu else then.ty
        t2 = els.ty
        if (t1.complex or t2.complex) and t1.is_arith() and t2.is_arith() and not gnu:
            ct = complex_of(self.c_common(then, els))
            then = self.cast(then, ct)
            els = self.cast(els, ct)
            rt = ct
        elif t1.is_arith() and t2.is_arith():
            ct = self.arith_common(c if gnu else then, els)
            if gnu:
                res = Node('cond', ct, a=c, b=None, c=self.cast(els, ct), tok=tok)
                res.d = ct
                return res
            then = self.cast(then, ct)
            els = self.cast(els, ct)
            rt = ct
        elif t1.kind == VOID or t2.kind == VOID:
            rt = ty_void
        elif t1.kind == PTR and t2.kind == PTR:
            cq = t1.base.const or t2.base.const
            vq = t1.base.volatile or t2.base.volatile
            if t1.base.kind == VOID and not is_null_const(then if not gnu else c):
                rt = pointer_to(t1.base.qualified(cq, vq))
            elif t2.base.kind == VOID and not is_null_const(els):
                rt = pointer_to(t2.base.qualified(cq, vq))
            elif is_null_const(els):
                rt = t1
            elif not gnu and is_null_const(then):
                rt = t2
            else:
                rt = pointer_to(self.composite(t1.base, t2.base).qualified(
                    t1.base.const or t2.base.const, t1.base.volatile or t2.base.volatile))
            if not gnu:
                then = self.cast(then, rt)
            els = self.cast(els, rt)
        elif t1.kind == PTR and t2.is_integer():
            rt = t1
            els = self.cast(els, rt)
        elif t2.kind == PTR and t1.is_integer():
            rt = t2
            if not gnu:
                then = self.cast(then, rt)
        elif t1.kind in (STRUCT, UNION) and t2.kind in (STRUCT, UNION):
            rt = t1
        else:
            self.error('incompatible operand types in conditional (%s and %s)' % (type_str(t1), type_str(t2)), tok)
        if c.kind == 'num' and not gnu and not isinstance(c.val, float):
            # fold constant condition (keep types)
            r = then if c.val else els
            if r.ty is not rt and rt.kind != VOID and r.ty.kind not in (STRUCT, UNION):
                r = self.cast(r, rt)
            if r.kind == 'num':
                return r
        n = Node('cond', rt, a=c, b=then, c=els, tok=tok)
        if gnu:
            n.d = rt
        return n

    def binary(self, minp):
        lhs = self.cast_expr()
        toks = self.toks
        while True:
            t = toks[self.pos]
            if t.kind != PUNCT:
                return lhs
            p = _BINOP_PREC.get(t.text)
            if p is None or p < minp:
                return lhs
            self.next()
            rhs = self.binary(p + 1)
            lhs = self.new_binary(_BINOP_KIND[t.text], lhs, rhs, t)

    def cast_expr(self):
        t = self.toks[self.pos]
        if t.kind == PUNCT and t.text == '(' and self.is_typename(self.toks[self.pos + 1]):
            save = self.pos
            self.next()
            ty = self.typename()
            self.expect(')')
            if self.is_('{'):
                # compound literal
                self.pos = save
                return self.postfix()
            e = self.cast_expr()
            e = self.rvalue(e)
            if ty.kind in (STRUCT, UNION):
                if e.ty.kind in (STRUCT, UNION) and e.ty.rec is ty.rec:
                    return e
                if ty.kind == UNION:
                    # GNU cast to union
                    o = self.anon_obj(ty)
                    for m in ty.rec.members:
                        if is_compatible(m.ty.unqual(), e.ty.unqual(), quals=False):
                            return self.complit_from_member(ty, m, e, t)
                self.error('used type where arithmetic or pointer type is required', t)
            if ty.vector or e.ty.vector:
                return self.vector_cast(e, ty, t)
            if ty.kind != VOID and not ty.is_scalar():
                self.error('cast to non-scalar type', t)
            if ty.kind != VOID and not e.ty.is_scalar():
                self.error('operand of type %s where arithmetic or pointer type is required' % type_str(e.ty), t)
            r = self.cast(e, ty.unqual() if ty.kind != VOID else ty)
            if r is e and ty.kind != VOID:
                r = Node('cast', ty, a=e, tok=t)
            return r
        return self.unary()

    def anon_obj(self, ty):
        if self.cur_fn is not None:
            return self.new_temp(ty)
        self.anon_count += 1
        o = Obj(None, ty)
        o.asm_name = 'l_.compoundliteral.%d' % self.anon_count
        o.is_static = True
        o.is_def = True
        self.globals.append(o)
        return o

    def complit_from_member(self, ty, m, e, tok):
        o = self.anon_obj(ty)
        if o.is_local:
            lhs = Node('var', ty, val=o, tok=tok)
            st = [Node('memzero', val=o, tok=tok),
                  Node('expr', a=self.new_assign(Node('member', m.ty, a=lhs, val=m, tok=tok), e, tok, init=True))]
            return Node('complit', ty, val=o, lst=st, tok=tok)
        it = Init(ty)
        it.mem = m
        k = Init(m.ty)
        k.expr = e
        it.kids[m.idx] = k
        o.init = self.global_init_data(it, ty)
        return Node('complit', ty, val=o, lst=None, tok=tok)

    def unary(self):
        t = self.toks[self.pos]
        if t.kind == PUNCT:
            s = t.text
            if s == '+':
                self.next()
                e = self.rvalue(self.cast_expr())
                if e.ty.vector:
                    return e
                if not e.ty.is_arith():
                    self.error('invalid argument type to unary +', t)
                return self.promote(e)
            if s == '-':
                self.next()
                e = self.rvalue(self.cast_expr())
                if e.ty.vector:
                    return self.vector_unary('neg', e, t)
                if not e.ty.is_arith():
                    self.error('invalid argument type to unary -', t)
                return self.new_unary_neg(e, t)
            if s == '&':
                self.next()
                e = self.cast_expr()
                if e.kind == 'member' and e.val.is_bitfield:
                    self.error('address of bit-field requested', t)
                if e.kind not in ('var', 'deref', 'member', 'complit', 'str_lit') and e.ty.kind != FUNC:
                    if e.kind == 'cast' and e.a.kind in ('var', 'deref', 'member'):
                        e = e.a
                    elif e.kind == 'stmtexpr' or e.kind == 'call' or e.kind == 'cond' or e.kind == 'comma' or e.kind == 'assign':
                        # address of struct rvalue (e.g. &(f().x)) - materialize
                        pass
                    else:
                        self.error('cannot take the address of an rvalue', t)
                if e.kind == 'var' and e.val.is_local:
                    e.val.reg = False
                if e.ty.kind == FUNC:
                    return Node('addr', pointer_to(e.ty), a=e, tok=t)
                return Node('addr', pointer_to(e.ty), a=e, tok=t)
            if s == '*':
                self.next()
                e = self.rvalue(self.cast_expr())
                if e.ty.kind != PTR:
                    self.error('indirection requires pointer operand (%s invalid)' % type_str(e.ty), t)
                if e.ty.base.kind == FUNC:
                    return e if False else Node('deref', e.ty.base, a=e, tok=t)
                if e.ty.base.kind == VOID:
                    return Node('deref', ty_void, a=e, tok=t)
                return Node('deref', e.ty.base, a=e, tok=t)
            if s == '!':
                self.next()
                e = self.rvalue(self.cast_expr())
                if e.ty.complex:
                    e = self.complex_to_bool(e)
                if not e.ty.is_scalar():
                    self.error('invalid argument type to unary !', t)
                if e.kind == 'num' and not isinstance(e.val, float):
                    return Node('num', ty_int, val=0 if e.val else 1, tok=t)
                return Node('not', ty_int, a=e, tok=t)
            if s == '~':
                self.next()
                e = self.rvalue(self.cast_expr())
                if e.ty.vector:
                    return self.vector_unary('bnot', e, t)
                if e.ty.complex:
                    return self.complex_unary('conj', e, t)
                e = self.promote(e)
                if not e.ty.is_integer():
                    self.error('invalid argument type to unary ~', t)
                if e.kind == 'num':
                    return Node('num', e.ty, val=wrap_int(~e.val, e.ty), tok=t)
                return Node('bnot', e.ty, a=e, tok=t)
            if s == '++' or s == '--':
                self.next()
                e = self.unary()
                return self.incdec(e, s == '++', True, t)
            if s == '&&':
                self.next()
                lt = self.expect_ident()
                self.cur_fn.labels['__addr_taken__'] = True
                return Node('labeladdr', pointer_to(ty_void), val=self.resolve_label(lt.text), tok=t)
        elif t.kind == ID:
            s = t.text
            if s == 'sizeof':
                self.next()
                if self.is_('(') and self.is_typename(self.toks[self.pos + 1]):
                    save = self.pos
                    self.next()
                    ty = self.typename()
                    self.expect(')')
                    if self.is_('{'):
                        self.pos = save
                        self.in_sizeof += 1
                        e = self.unary()
                        self.in_sizeof -= 1
                        ty = e.ty
                else:
                    self.in_sizeof += 1
                    e = self.unary()
                    self.in_sizeof -= 1
                    ty = e.ty
                    if e.kind == 'member' and e.val.is_bitfield:
                        self.error('invalid application of sizeof to bit-field', t)
                return self.sizeof_node(ty, t)
            if s in ('_Alignof', '__alignof__', 'alignof'):
                self.next()
                if self.is_('(') and self.is_typename(self.toks[self.pos + 1]):
                    self.next()
                    ty = self.typename()
                    self.expect(')')
                    a = ty.align
                    if ty.kind == ARRAY:
                        b = ty
                        while b.kind == ARRAY:
                            b = b.base
                        a = max(a, b.align)
                else:
                    self.in_sizeof += 1
                    e = self.unary()
                    self.in_sizeof -= 1
                    a = e.ty.align
                    if e.kind == 'var':
                        a = max(a, e.val.align)
                return Node('num', ty_ulong, val=a, tok=t)
            if s == '__extension__':
                self.next()
                return self.cast_expr()
            if s == '__real__' or s == '__imag__':
                self.next()
                e = self.cast_expr()
                if e.ty.complex:
                    return self.c_re(e) if s == '__real__' else self.c_im(e)
                if s == '__real__':
                    return e
                return Node('comma', e.ty, a=Node('cast', ty_void, a=e), b=Node('num', e.ty, val=0), tok=t) if not self.is_pure(e) else Node('num', e.ty, val=0, tok=t)
        return self.postfix()

    def sizeof_node(self, ty, tok):
        if ty.kind == ARRAY and ty.has_vla():
            if ty.vla_size is None:
                if self.cur_fn is None:
                    self.error('VLA sizeof at file scope', tok)
                stmts = []
                self.vla_stmts = stmts
                self.compute_vla_sizes(ty)
                self.vla_stmts = None
                return Node('stmtexpr', ty_ulong, lst=stmts + [Node('expr', a=Node('var', ty_ulong, val=ty.vla_size))], tok=tok)
            return Node('var', ty_ulong, val=ty.vla_size, tok=tok)
        if ty.kind == FUNC or ty.kind == VOID:
            return Node('num', ty_ulong, val=1, tok=tok)
        if ty.kind in (STRUCT, UNION) and not ty.rec.complete:
            self.error("invalid application of 'sizeof' to an incomplete type '%s'" % type_str(ty), tok)
        if ty.kind == ARRAY and ty.len is None:
            self.error("invalid application of 'sizeof' to an incomplete type", tok)
        return Node('num', ty_ulong, val=ty.size, tok=tok)

    def incdec(self, e, inc, pre, tok):
        self.check_lvalue(e, tok)
        ty = e.ty
        if ty.kind == PTR:
            base = ty.base
            es = self.elem_size_node(base) if base.kind not in (VOID, FUNC) else Node('num', ty_long, val=1)
            if es.kind != 'num':
                es = self.cast(es, ty_long)
            else:
                es = Node('num', ty_long, val=es.val)
        elif ty.is_arith():
            if ty.is_float():
                es = Node('num', ty, val=1.0)
            else:
                es = Node('num', ty_int, val=1)
        else:
            self.error('cannot increment value of type %s' % type_str(ty), tok)
        kind = ('pre' if pre else 'post') + ('inc' if inc else 'dec')
        if self.atomic_lvalue(e) and ty.kind != BOOL:
            addr = Node('addr', pointer_to(ty), a=e, tok=tok)
            d = self.cast(es, ty_long if ty.kind == PTR else ty.unqual())
            return Node('atomic_rmw', ty.unqual(), val=('add' if inc else 'sub', pre), lst=[addr, d], tok=tok)
        if ty.kind == INT128 or ty.complex:
            one = Node('num', ty_int, val=1)
            if pre:
                return self.complex_opassign('add' if inc else 'sub', e, one, tok)
            # post: ({ p = &e; t = *p; *p = t +/- 1; t; })
            pty = pointer_to(ty)
            pt = self.new_temp(pty)
            tt = self.new_temp(ty.unqual())
            pv = Node('var', pty, val=pt, tok=tok)
            tv = Node('var', tt.ty, val=tt, tok=tok)
            st = [Node('expr', a=Node('assign', pty, a=pv, b=Node('addr', pty, a=e, tok=tok), tok=tok)),
                  Node('expr', a=Node('assign', tt.ty, a=tv, b=Node('deref', ty, a=pv, tok=tok), tok=tok)),
                  Node('expr', a=self.new_assign(Node('deref', ty, a=pv, tok=tok), self.new_binary('add' if inc else 'sub', tv, one, tok), tok)),
                  Node('expr', a=tv)]
            return Node('stmtexpr', tt.ty, lst=st, tok=tok)
        return Node(kind, ty, a=e, b=es, tok=tok)

    def postfix(self):
        t = self.toks[self.pos]
        if t.kind == PUNCT and t.text == '(' and self.is_typename(self.toks[self.pos + 1]):
            # compound literal
            self.next()
            ty = self.typename()
            self.expect(')')
            if not self.is_('{'):
                self.error("expected '{' for compound literal")
            e = self.compound_literal(ty, t)
        else:
            e = self.primary()
        toks = self.toks
        while True:
            t = toks[self.pos]
            if t.kind != PUNCT:
                return e
            s = t.text
            if s == '[':
                self.next()
                idx = self.expr()
                self.expect(']')
                if e.ty.vector:
                    base = e.ty.base
                    p = Node('addr', pointer_to(base), a=e, tok=t)
                    e = Node('deref', base, a=self.ptr_add(p, self.rvalue(idx), t), tok=t)
                    continue
                a = self.rvalue(e)
                b = self.rvalue(idx)
                if a.ty.kind != PTR and b.ty.kind == PTR:
                    a, b = b, a
                if a.ty.kind != PTR:
                    if a.ty.vector:
                        pass
                    self.error('subscripted value is not an array or pointer', t)
                if not b.ty.is_integer():
                    self.error('array subscript is not an integer', t)
                e = Node('deref', a.ty.base, a=self.ptr_add(a, b, t), tok=t)
                continue
            if s == '(':
                self.next()
                e = self.funcall(e, t)
                continue
            if s == '.':
                self.next()
                nt = self.expect_ident()
                if e.ty.kind not in (STRUCT, UNION):
                    self.error("member reference base type '%s' is not a structure or union" % type_str(e.ty), nt)
                e = self.member_access(e, nt)
                continue
            if s == '->':
                self.next()
                nt = self.expect_ident()
                p = self.rvalue(e)
                if p.ty.kind != PTR or p.ty.base.kind not in (STRUCT, UNION):
                    self.error("member reference type '%s' is not a pointer to a structure" % type_str(p.ty), nt)
                e = self.member_access(Node('deref', p.ty.base, a=p, tok=t), nt)
                continue
            if s == '++' or s == '--':
                self.next()
                e = self.incdec(e, s == '++', False, t)
                continue
            return e

    def member_access(self, e, nt):
        ty = e.ty
        if not ty.rec.complete:
            self.error("incomplete definition of type '%s'" % type_str(ty), nt)
        path = self.find_member_path(ty, nt.text)
        if path is None:
            self.error("no member named '%s' in '%s'" % (nt.text, type_str(ty)), nt)
        for m in path:
            mt = m.ty
            if ty.const or ty.volatile:
                mt = mt.qualified(ty.const, ty.volatile)
            e = Node('member', mt, a=e, val=m, tok=nt)
            ty = mt
        return e

    def compound_literal(self, ty, tok):
        if self.cur_fn is None or self.in_sizeof and self.cur_fn is None:
            self.anon_count += 1
            o = Obj(None, ty)
            o.asm_name = 'l_.compoundliteral.%d' % self.anon_count
            o.is_static = True
            o.is_def = True
            self.globals.append(o)
            o.init = self.parse_global_initializer(o)
            return Node('complit', o.ty, val=o, tok=tok)
        o = self.new_temp(ty)
        if ty.kind == ARRAY and ty.has_vla():
            self.error('compound literal has variable-length array type', tok)
        st = self.local_initializer(o, tok)
        return Node('complit', o.ty, val=o, lst=st, tok=tok)

    def funcall(self, fn, tok):
        # fn: expression; handle builtins specially
        if fn.kind == 'builtin_name':
            return self.builtin_call(fn, tok)
        f = self.rvalue(fn)
        if f.ty.kind == PTR and f.ty.base.kind == FUNC:
            fty = f.ty.base
        else:
            self.error('called object type %s is not a function or function pointer' % type_str(f.ty), tok)
        args = []
        params = fty.params
        i = 0
        while not self.is_(')'):
            if i:
                self.expect(',')
            a = self.rvalue(self.assign())
            if i < len(params) and not fty.oldstyle:
                pty = params[i][1]
                if pty.kind == UNION and pty.rec.transparent and a.ty.kind != UNION:
                    # transparent union argument: pass as first member's type
                    a = self.cast(a, pty.rec.members[0].ty)
                    a = self.complit_from_member(pty, pty.rec.members[0], a, tok)
                else:
                    a = self.assign_conv(a, pty.unqual(), tok)
            else:
                if fty.oldstyle and i < len(params):
                    pty = params[i][1]
                    if pty.kind in (STRUCT, UNION):
                        pass
                # default argument promotions
                if a.ty.kind == FLOAT:
                    a = self.cast(a, ty_double)
                elif a.ty.is_integer():
                    a = self.promote(a)
                elif a.ty.kind in (STRUCT, UNION, PTR) or a.ty.is_float():
                    pass
                else:
                    if a.ty.kind == VOID:
                        self.error('argument may not have void type', tok)
            args.append(a)
            i += 1
        self.next()
        if i < len(params) and not fty.oldstyle:
            self.error('too few arguments to function call, expected %d, have %d' % (len(params), i), tok)
        if i > len(params) and not fty.variadic and not fty.oldstyle:
            self.error('too many arguments to function call, expected %d, have %d' % (len(params), i), tok)
        rt = fty.ret
        n = Node('call', rt.unqual() if rt.kind not in (STRUCT, UNION) else rt, a=f, lst=args, val=fty, tok=tok)
        if rt.kind in (STRUCT, UNION) and self.cur_fn is not None:
            n.c = self.new_temp(rt)   # return buffer
        if f.kind == 'addr' and f.a.kind == 'var':
            name = f.a.val.name
            if name in ('setjmp', '_setjmp', 'sigsetjmp', '__sigsetjmp', 'vfork', 'savectx', 'getcontext') and self.cur_fn is not None:
                self.cur_fn.has_setjmp = True
            if name == 'alloca' and self.cur_fn is not None:
                return Node('alloca', pointer_to(ty_void), a=self.cast(args[0], ty_ulong), tok=tok)
        return n

    # ------------------------------------------------------------------
    def parse_string_concat(self):
        """Parse adjacent string literals. Returns (list of code units, element type)."""
        toks = []
        while self.toks[self.pos].kind == STR:
            toks.append(self.next())
        prefix = ''
        for t in toks:
            i = t.text.index('"')
            p = t.text[:i]
            if p and p != prefix:
                if prefix and prefix != 'u8' and p != 'u8':
                    self.error('unsupported non-standard concatenation of string literals', t)
                if p != 'u8' or not prefix:
                    prefix = p
        wide = prefix in ('L', 'u', 'U')
        vals = []
        for t in toks:
            i = t.text.index('"')
            body = t.text[i + 1:-1]
            vals.extend(decode_escapes(body, wide))
        if prefix == 'u':
            out = []
            for v in vals:
                if v > 0xffff:
                    v -= 0x10000
                    out.append(0xd800 + (v >> 10))
                    out.append(0xdc00 + (v & 0x3ff))
                else:
                    out.append(v)
            vals = out
            ety = ty_ushort
        elif prefix == 'U':
            ety = ty_uint
        elif prefix == 'L':
            ety = ty_int
        elif prefix == 'u8':
            ety = ty_uchar if self.c23 else ty_char
        else:
            ety = ty_char
        if not wide:
            vals = [v & 0xff for v in vals]
        vals.append(0)
        return vals, ety

    def string_literal(self, tok):
        vals, ety = self.parse_string_concat()
        ty = array_of(ety, len(vals))
        key = (ety.size, ety.unsigned, tuple(vals))
        o = self.strings.get(key)
        if o is None:
            o = Obj(None, ty)
            o.is_string = True
            o.is_static = True
            o.is_def = True
            o.asm_name = 'l_.str.%d' % len(self.strings)
            gi = GlobalInit(ty.size)
            sz = ety.size
            data = bytearray()
            for v in vals:
                data += (v & ((1 << (8 * sz)) - 1)).to_bytes(sz, 'little')
            gi.data = data
            o.init = gi
            o.is_const_data = True
            self.strings[key] = o
            self.globals.append(o)
        return Node('var', ty, val=o, tok=tok)

    def parse_number(self, t):
        s = t.text
        if t.val is not None:
            return t.val
        sl = s.lower().replace("'", '')
        is_hex = sl.startswith('0x')
        if sl[-1] in 'ij' or (len(sl) > 1 and sl[-2] in 'ij' and sl[-1] in 'fl') or (len(sl) > 2 and sl[-3:-1] in ('fi', 'li') ):
            if not is_hex or 'p' in sl:
                body = sl.replace('i', '').replace('j', '')
                t2 = Tok(NUM, body, t.space, False, t.file, t.line)
                n = self.parse_number(t2)
                base = n.ty if n.ty.is_float() else ty_double
                v = float(n.val)
                return Node('cplx', complex_of(base), a=Node('num', base, val=0.0), b=Node('num', base, val=f32(v) if base.kind == FLOAT else v), tok=t)
        if (('.' in sl or 'e' in sl) and not is_hex) or (is_hex and 'p' in sl):
            # floating constant
            suf = ''
            body = sl
            while body and body[-1] in 'fl':
                suf = body[-1] + suf
                body = body[:-1]
            if body.endswith('df') or body.endswith('dd') or body.endswith('dl'):
                self.error('decimal floating point is not supported', t)
            if body.endswith('f16') or body.endswith('f32') or body.endswith('f64'):
                body = body[:-3]
                suf = 'f'
            try:
                if is_hex:
                    v = float.fromhex(body)
                else:
                    v = float(body)
            except (ValueError, OverflowError):
                self.error('invalid floating constant %s' % s, t)
            if suf == 'f':
                r = Node('num', ty_float, val=f32(v), tok=t)
            elif suf == 'l':
                r = Node('num', ty_ldouble, val=v, tok=t)
            elif suf == '':
                r = Node('num', ty_double, val=v, tok=t)
            else:
                self.error('invalid suffix on floating constant %s' % s, t)
            return r
        # integer
        body = sl
        suf = ''
        while body and body[-1] in 'ul':
            suf = body[-1] + suf
            body = body[:-1]
        if body.endswith('wb'):
            body = body[:-2]
            if body.endswith('u'):
                body = body[:-1]
                suf = 'u'
        elif body.endswith('uwb'):
            body = body[:-3]
            suf = 'u'
        if not suf:
            while body and body[-1] in 'ul':
                suf = body[-1] + suf
                body = body[:-1]
        try:
            if body.startswith('0x'):
                v = int(body[2:], 16)
                base = 16
            elif body.startswith('0b'):
                v = int(body[2:], 2)
                base = 2
            elif body.startswith('0') and len(body) > 1:
                v = int(body, 8)
                base = 8
            else:
                v = int(body, 10)
                base = 10
        except ValueError:
            self.error("invalid integer constant '%s'" % s, t)
        u = 'u' in suf
        lcount = suf.count('l')
        if suf.replace('u', '') not in ('', 'l', 'll') or suf.count('u') > 1:
            self.error("invalid suffix on integer constant '%s'" % s, t)
        if lcount == 2:
            cands = [ty_ullong] if u else ([ty_llong, ty_ullong] if base != 10 else [ty_llong])
        elif lcount == 1:
            cands = [ty_ulong] if u else ([ty_long, ty_ulong] if base != 10 else [ty_long])
        else:
            if u:
                cands = [ty_uint, ty_ulong]
            elif base == 10:
                cands = [ty_int, ty_long]
            else:
                cands = [ty_int, ty_uint, ty_long, ty_ulong]
        ty = None
        for c in cands:
            bits = c.size * 8 - (0 if c.unsigned else 1)
            if v < (1 << bits):
                ty = c
                break
        if ty is None:
            ty = ty_ulong
            if v >= 1 << 64:
                self.warn('integer constant is too large for its type', t)
        return Node('num', ty, val=wrap_int(v, ty), tok=t)

    def primary(self):
        t = self.toks[self.pos]
        k = t.kind
        if k == NUM:
            self.next()
            n = self.parse_number(t)
            if n.kind == 'cplx':
                return n
            return Node('num', n.ty, val=n.val, tok=t)
        if k == STR:
            return self.string_literal(t)
        if k == CHR:
            self.next()
            v = char_value(t.text)
            p = t.text[0]
            if p == 'L':
                ty = ty_int
            elif t.text.startswith('u8'):
                ty = ty_uchar if self.c23 else ty_char
                return Node('num', ty_int if not self.c23 else ty, val=v, tok=t) if not self.c23 else Node('num', ty, val=v, tok=t)
            elif p == 'u':
                ty = ty_ushort
            elif p == 'U':
                ty = ty_uint
            else:
                ty = ty_int
            return Node('num', ty, val=v, tok=t)
        if k == PUNCT:
            if t.text == '(':
                self.next()
                if self.is_('{'):
                    # statement expression
                    if self.cur_fn is None:
                        self.error('statement expression not allowed at file scope', t)
                    self.next()
                    blk = self.compound_stmt()
                    self.expect(')')
                    stmts = blk.lst
                    ty = ty_void
                    if stmts and stmts[-1].kind == 'expr':
                        last = stmts[-1].a
                        last = self.rvalue(last)
                        stmts[-1].a = last
                        ty = last.ty
                    elif stmts and stmts[-1].kind == 'label' and stmts[-1].a.kind == 'expr':
                        last = self.rvalue(stmts[-1].a.a)
                        stmts[-1].a.a = last
                        ty = last.ty
                    return Node('stmtexpr', ty, lst=stmts, tok=t)
                e = self.expr()
                self.expect(')')
                return e
        if k == ID:
            s = t.text
            if s in self.keywords:
                if s == '_Generic':
                    return self.generic_selection()
                if s in ('true', 'false') and self.c23:
                    self.next()
                    return Node('num', ty_bool, val=1 if s == 'true' else 0, tok=t)
                if s == 'nullptr' and self.c23:
                    self.next()
                    return Node('num', pointer_to(ty_void), val=0, tok=t)
                if s == '__builtin_va_list':
                    pass
                self.error("expected expression before '%s'" % s, t)
            self.next()
            v = self.lookup(s)
            if v is None:
                if s.startswith('__builtin_') or s.startswith('__sync_') or s.startswith('__atomic_') or s in ('__func__', '__FUNCTION__', '__PRETTY_FUNCTION__', '__c11_atomic_is_lock_free'):
                    if s in ('__func__', '__FUNCTION__', '__PRETTY_FUNCTION__'):
                        return self.func_name_var(t)
                    return Node('builtin_name', val=s, tok=t)
                if self.is_('('):
                    # implicit function declaration
                    if s in LIBC_BUILTINS:
                        o = self.implicit_builtin_decl(s, t)
                    else:
                        if not self.implicit_int_ok and not self.opts.get('allow_implicit', False):
                            self.error("call to undeclared function '%s'; ISO C99 and later do not support implicit function declarations" % s, t)
                        self.warn("implicit declaration of function '%s'" % s, t)
                        o = Obj(s, func_type(ty_int, [], False, True))
                        o.is_func = True
                        o.asm_name = '_' + s
                        o.tok = t
                        self.gmap[s] = o
                        self.globals.append(o)
                        self.scopes[0].vars[s] = o
                    return Node('var', o.ty, val=o, tok=t)
                self.error("use of undeclared identifier '%s'" % s, t)
            if isinstance(v, Obj):
                return Node('var', v.ty, val=v, tok=t)
            if isinstance(v, EnumConst):
                return Node('num', v.ty, val=v.val, tok=t)
            if isinstance(v, Typedef):
                self.error("unexpected type name '%s': expected expression" % s, t)
        self.error("expected expression before '%s'" % (t.text or 'end of file'), t)

    def implicit_builtin_decl(self, name, tok):
        o = self.gmap.get(name)
        if o is not None:
            return o
        r, ps, va = LIBC_BUILTINS[name]
        fty = func_type(_sig_type(r), [(None, _sig_type(p)) for p in ps], va)
        o = Obj(name, fty)
        o.is_func = True
        o.asm_name = '_' + name
        o.tok = tok
        o.is_builtin = True
        self.gmap[name] = o
        self.globals.append(o)
        self.scopes[0].vars[name] = o
        return o

    def func_name_var(self, t):
        fn = self.cur_fn
        if fn is None:
            name = ''
        else:
            name = fn.name
        if getattr(self, 'func_name_obj', None) is not None and self.func_name_obj[0] is fn:
            o = self.func_name_obj[1]
        else:
            data = name.encode('latin-1') + b'\0'
            ty = array_of(ty_char.qualified(const=True), len(data))
            o = Obj('__func__', ty)
            o.is_static = True
            o.is_def = True
            self.static_count += 1
            o.asm_name = 'l___func__.%d' % self.static_count
            gi = GlobalInit(len(data))
            gi.data = bytearray(data)
            o.init = gi
            o.is_const_data = True
            self.globals.append(o)
            self.func_name_obj = (fn, o)
        return Node('var', o.ty, val=o, tok=t)

    def generic_selection(self):
        t = self.next()
        self.expect('(')
        if self.is_typename():
            cty = self.typename()
        else:
            self.in_sizeof += 1
            c = self.assign()
            self.in_sizeof -= 1
            cty = self.rvalue(c).ty.unqual()
            if cty.kind == PTR and cty.base is not None:
                pass
        res = None
        default = None
        while self.accept(','):
            if self.accept('default'):
                self.expect(':')
                e = self.assign()
                default = e
                continue
            ty = self.typename()
            self.expect(':')
            e = self.assign()
            if res is None and is_compatible(cty, ty.unqual() if ty.kind != PTR else ty):
                res = e
            elif res is None and cty.kind == ENUM and ty.kind == INT and ty.unsigned == cty.unsigned:
                res = e
        self.expect(')')
        if res is None:
            res = default
        if res is None:
            self.error("controlling expression type '%s' not compatible with any generic association type" % type_str(cty), t)
        return res

    # ------------------------------------------------------------------
    # builtins
    def builtin_call(self, fn, tok):
        name = fn.val
        if name == '__builtin_va_arg':
            ap = self.assign()
            self.expect(',')
            ty = self.typename()
            self.expect(')')
            return Node('va_arg', ty, a=ap, tok=tok)
        if name == '__builtin_offsetof':
            ty = self.typename()
            self.expect(',')
            off = 0
            cur = ty
            first = True
            while True:
                if first or self.accept('.'):
                    nt = self.expect_ident()
                    if cur.kind not in (STRUCT, UNION):
                        self.error('offsetof of non-struct', nt)
                    path = self.find_member_path(cur, nt.text)
                    if path is None:
                        self.error("no member named '%s'" % nt.text, nt)
                    for m in path:
                        off += m.offset
                        cur = m.ty
                    first = False
                    continue
                if self.accept('['):
                    idx = self.expr()
                    self.expect(']')
                    if cur.kind != ARRAY:
                        self.error('subscript of non-array in offsetof')
                    try:
                        off += self.eval_int(idx) * cur.base.size
                    except NotConst:
                        self.expect(')')
                        return Node('add', ty_ulong, a=Node('num', ty_ulong, val=off), b=self.cast(Node('mul', ty_long, a=self.cast(idx, ty_long), b=Node('num', ty_long, val=cur.base.size)), ty_ulong))
                    cur = cur.base
                    continue
                break
            self.expect(')')
            return Node('num', ty_ulong, val=off, tok=tok)
        if name == '__builtin_types_compatible_p':
            a = self.typename()
            self.expect(',')
            b = self.typename()
            self.expect(')')
            return Node('num', ty_int, val=1 if is_compatible(a.unqual(), b.unqual()) else 0, tok=tok)
        if name == '__builtin_choose_expr':
            c = self.eval_int(self.const_expr())
            self.expect(',')
            a = self.assign()
            self.expect(',')
            b = self.assign()
            self.expect(')')
            return a if c else b
        if name == '__builtin_constant_p':
            self.in_sizeof += 1
            e = self.assign()
            self.in_sizeof -= 1
            self.expect(')')
            e2 = self.rvalue(e)
            v = 1 if self.gcc_const_p(e2) else 0
            if e.kind == 'var' and e.val.is_string:
                v = 1
            return Node('num', ty_int, val=v, tok=tok)
        # generic argument list
        args = []
        while not self.is_(')'):
            if args:
                self.expect(',')
            args.append(self.assign())
        self.next()
        return self.builtin_expr(name, args, tok)

    def builtin_expr(self, name, args, tok):
        def arg(i):
            return self.rvalue(args[i])
        if name in ('__builtin_va_start', '__builtin_c23_va_start'):
            if not self.cur_fn or not self.cur_fn.ty.variadic:
                self.error("'va_start' used in function with fixed arguments", tok)
            return Node('va_start', ty_void, a=args[0], tok=tok)
        if name == '__builtin_va_end':
            return Node('cast', ty_void, a=arg(0), tok=tok)
        if name == '__builtin_va_copy':
            return Node('cast', ty_void, a=self.new_assign(args[0], args[1], tok), tok=tok)
        if name in ('__builtin_expect', '__builtin_expect_with_probability'):
            r = self.cast(arg(0), ty_long)
            for x in args[1:]:
                x = self.rvalue(x)
                if not self.is_pure(x):
                    r = Node('comma', r.ty, a=Node('cast', ty_void, a=x), b=r, tok=tok)
            return r
        if name == '__builtin_assume_aligned':
            return arg(0)
        if name in ('__builtin_unreachable',):
            return Node('unreachable', ty_void, tok=tok)
        if name in ('__builtin_trap', '__builtin_debugtrap'):
            return Node('trap', ty_void, tok=tok)
        if name == '__builtin_assume':
            return Node('cast', ty_void, a=arg(0), tok=tok)
        if name == '__builtin_prefetch':
            return Node('cast', ty_void, a=arg(0), tok=tok)
        if name == '__builtin_alloca' or name == '__builtin_alloca_with_align':
            if self.cur_fn:
                self.cur_fn.calls_alloca = True
            return Node('alloca', pointer_to(ty_void), a=self.cast(arg(0), ty_ulong), tok=tok)
        if name in ('__builtin_huge_val', '__builtin_inf', '__builtin_huge_vall', '__builtin_infl'):
            return Node('num', ty_double, val=float('inf'), tok=tok)
        if name in ('__builtin_huge_valf', '__builtin_inff'):
            return Node('num', ty_float, val=float('inf'), tok=tok)
        if name in ('__builtin_nan', '__builtin_nanl', '__builtin_nans', '__builtin_nansl'):
            return Node('num', ty_double, val=float('nan'), tok=tok)
        if name in ('__builtin_nanf', '__builtin_nansf'):
            return Node('num', ty_float, val=float('nan'), tok=tok)
        if name == '__builtin_classify_type':
            t = args[0].ty
            c = 1 if t.is_integer() else 8 if t.is_float() else 5 if t.kind == PTR else 12 if t.kind == STRUCT else 13 if t.kind == UNION else 0
            return Node('num', ty_int, val=c, tok=tok)
        if name == '__builtin_object_size' or name == '__builtin_dynamic_object_size':
            t = self.eval_int(args[1])
            return Node('num', ty_ulong, val=0 if t & 2 else 0xffffffffffffffff, tok=tok)
        if name in ('__builtin_frame_address', '__builtin_return_address'):
            return Node('frameaddr' if 'frame' in name else 'retaddr', pointer_to(ty_void), val=self.eval_int(args[0]), tok=tok)
        if name == '__builtin_LINE':
            return Node('num', ty_int, val=tok.line, tok=tok)
        if name == '__builtin_FILE':
            t2 = Tok(STR, '"%s"' % tok.file, False, False, tok.file, tok.line)
            save = self.toks
            return self.make_string_node(tok.file)
        if name == '__builtin_FUNCTION':
            return self.func_name_var(tok)
        if name in ('__builtin_bswap16', '__builtin_bswap32', '__builtin_bswap64'):
            ty = {'16': ty_ushort, '32': ty_uint, '64': ty_ulong}[name[-2:]]
            a = self.cast(arg(0), ty)
            if a.kind == 'num':
                v = int.from_bytes(a.val.to_bytes(ty.size, 'little'), 'big')
                return Node('num', ty, val=v, tok=tok)
            return Node('builtin', ty, val=name, lst=[a], tok=tok)
        for base in ('__builtin_clz', '__builtin_ctz', '__builtin_popcount', '__builtin_ffs', '__builtin_parity', '__builtin_clrsb'):
            if name.startswith(base) and name[len(base):] in ('', 'l', 'll'):
                suf = name[len(base):]
                aty = {'': ty_uint, 'l': ty_ulong, 'll': ty_ullong}[suf]
                if base in ('__builtin_ffs', '__builtin_clrsb'):
                    aty = {'': ty_int, 'l': ty_long, 'll': ty_llong}[suf]
                a = self.cast(arg(0), aty)
                if a.kind == 'num':
                    v = a.val & ((1 << (aty.size * 8)) - 1)
                    bits = aty.size * 8
                    if base == '__builtin_clz':
                        r = bits - v.bit_length() if v else bits
                    elif base == '__builtin_ctz':
                        r = (v & -v).bit_length() - 1 if v else bits
                    elif base == '__builtin_popcount':
                        r = bin(v).count('1')
                    elif base == '__builtin_ffs':
                        r = (v & -v).bit_length() if v else 0
                    elif base == '__builtin_parity':
                        r = bin(v).count('1') & 1
                    else:
                        sv = wrap_int(v, aty)
                        x = sv ^ (sv >> (bits - 1))
                        x &= (1 << bits) - 1
                        r = bits - x.bit_length() - 1
                    return Node('num', ty_int, val=r, tok=tok)
                return Node('builtin', ty_int, val=base, lst=[a], tok=tok)
        if name in ('__builtin_isnan', '__builtin_isinf', '__builtin_isfinite', '__builtin_isnormal',
                    '__builtin_signbit', '__builtin_signbitf', '__builtin_signbitl', '__builtin_isinf_sign'):
            a = arg(0)
            if a.ty.is_integer():
                a = self.cast(a, ty_double)
            return Node('builtin', ty_int, val=name.rstrip('fl') if name.startswith('__builtin_signbit') else name, lst=[a], tok=tok)
        if name in ('__builtin_isgreater', '__builtin_isgreaterequal', '__builtin_isless',
                    '__builtin_islessequal', '__builtin_islessgreater', '__builtin_isunordered'):
            a, b = arg(0), arg(1)
            ct = self.arith_common(a, b)
            if not ct.is_float():
                ct = ty_double
            return Node('builtin', ty_int, val=name, lst=[self.cast(a, ct), self.cast(b, ct)], tok=tok)
        if name == '__builtin_fpclassify':
            vals = [self.cast(arg(i), ty_int) for i in range(5)]
            x = arg(5)
            if x.ty.is_integer():
                x = self.cast(x, ty_double)
            return Node('builtin', ty_int, val=name, lst=vals + [x], tok=tok)
        if name in ('__builtin_fabs', '__builtin_fabsf', '__builtin_fabsl', '__builtin_sqrt', '__builtin_sqrtf', '__builtin_sqrtl'):
            ty = ty_float if name.endswith('f') else ty_double
            return Node('builtin', ty, val=name.rstrip('fl') if name.endswith(('ff', 'sf', 'tf', 'lf', 'sl', 'tl')) or name[-1] in 'fl' else name, lst=[self.cast(arg(0), ty)], tok=tok)
        if name in ('__builtin_conj', '__builtin_conjf', '__builtin_conjl'):
            a = arg(0)
            a = self.cast(a, complex_of(ty_float if name.endswith('f') else ty_double)) if not a.ty.complex else a
            return self.complex_unary('conj', a, tok)
        if name in ('__builtin_creal', '__builtin_crealf', '__builtin_creall', '__builtin_cimag', '__builtin_cimagf', '__builtin_cimagl'):
            a = arg(0)
            if not a.ty.complex:
                a = self.cast(a, complex_of(ty_float if name.endswith('f') else ty_double))
            pre = []
            re, im = self.c_parts(a, pre)
            r = re if 'creal' in name else im
            if pre:
                r = Node('stmtexpr', r.ty, lst=pre + [Node('expr', a=r)], tok=tok)
            return r
        if name == '__builtin_complex':
            a, b = arg(0), arg(1)
            ct = self.arith_common(a, b)
            return self.c_make(self.cast(a, ct), self.cast(b, ct), complex_of(ct), tok=tok)
        if name in ('__builtin_copysign', '__builtin_copysignf', '__builtin_copysignl'):
            ty = ty_float if name.endswith('f') else ty_double
            return Node('builtin', ty, val='__builtin_copysign', lst=[self.cast(arg(0), ty), self.cast(arg(1), ty)], tok=tok)
        m = None
        for op in ('add', 'sub', 'mul'):
            if name == '__builtin_%s_overflow' % op or name == '__builtin_%s_overflow_p' % op:
                m = (op, None)
            for pfx, sgn in (('s', False), ('u', True)):
                for suf, sz in (('', 4), ('l', 8), ('ll', 8)):
                    if name == '__builtin_%s%s%s_overflow' % (pfx, op, suf):
                        m = (op, {(False, 4): ty_int, (True, 4): ty_uint, (False, 8): ty_long, (True, 8): ty_ulong}[(sgn, sz)])
            if m:
                break
        if m is not None:
            op, fty = m
            a, b = arg(0), arg(1)
            if name.endswith('_p'):
                rty = args[2].ty
                tmp = self.new_temp(rty)
                p = Node('addr', pointer_to(rty), a=Node('var', rty, val=tmp))
            else:
                p = arg(2)
                if p.ty.kind != PTR:
                    self.error('result argument to overflow builtin must be a pointer', tok)
                rty = p.ty.base
            if fty is not None:
                a = self.cast(a, fty)
                b = self.cast(b, fty)
            return Node('overflow', ty_bool, val=op, lst=[a, b, p], c=rty, tok=tok)
        if name.startswith('__sync_') or name.startswith('__atomic_') or name == '__c11_atomic_is_lock_free':
            return self.atomic_builtin(name, args, tok)
        if name.startswith('__builtin___') and name.endswith('_chk'):
            # fortified variants: call the plain function, dropping the size argument
            base = name[len('__builtin___'):-4]
            nargs = args[:-1]
            if base in ('snprintf', 'vsnprintf'):
                nargs = args[:2] + args[4:]
            elif base in ('sprintf', 'vsprintf'):
                nargs = args[:1] + args[3:]
            return self.call_named(base, nargs, tok)
        if name.startswith('__builtin_'):
            base = name[len('__builtin_'):]
            if base in ('abort', 'exit') or base in LIBC_BUILTINS or self.lookup(base) is not None:
                return self.call_named(base, args, tok)
            # math functions etc.
            return self.call_named(base, args, tok)
        self.error("use of unknown builtin '%s'" % name, tok)

    def is_pure(self, e):
        k = e.kind
        if k in ('num', 'var'):
            return True
        if k in ('call', 'assign', 'opassign', 'preinc', 'predec', 'postinc', 'postdec', 'stmtexpr', 'va_arg',
                 'atomic_rmw', 'atomic_cas', 'atomic_store', 'alloca', 'complit'):
            return False
        for c in (e.a, e.b, e.c):
            if isinstance(c, Node) and not self.is_pure(c):
                return False
        return True

    def gcc_const_p(self, e):
        """Approximate GCC's __builtin_constant_p folding."""
        k = e.kind
        if k == 'num':
            return True
        if k == 'comma':
            return False
        if not e.ty.is_scalar():
            return False
        if k == 'land' or k == 'lor':
            for x in (e.a, e.b):
                try:
                    v = self.eval_const(x)
                except NotConst:
                    continue
                if (k == 'land' and not v) or (k == 'lor' and v):
                    return self.is_pure(e.a) and self.is_pure(e.b)
        if k == 'mul':
            for x in (e.a, e.b):
                if x.kind == 'num' and x.val == 0:
                    return self.is_pure(e.a) and self.is_pure(e.b)
        if k == 'cond' and e.b is not None:
            if self.gcc_const_p(e.a):
                try:
                    cv = self.eval_const(e.a)
                except NotConst:
                    # folded via land/lor
                    cv = 0 if e.a.kind == 'land' else 1
                return self.gcc_const_p(e.b if cv else e.c)
        if k == 'cast':
            return self.gcc_const_p(e.a) if e.a.ty.is_scalar() else False
        try:
            self.eval_const(e)
            return True
        except NotConst:
            return False

    def make_string_node(self, s):
        data = s.encode('latin-1')
        vals = list(data) + [0]
        ty = array_of(ty_char, len(vals))
        key = (1, False, tuple(vals))
        o = self.strings.get(key)
        if o is None:
            o = Obj(None, ty)
            o.is_string = True
            o.is_static = True
            o.is_def = True
            o.asm_name = 'l_.str.%d' % len(self.strings)
            gi = GlobalInit(ty.size)
            gi.data = bytearray(vals)
            o.init = gi
            self.strings[key] = o
            self.globals.append(o)
        return Node('var', ty, val=o)

    def call_named(self, name, args, tok):
        v = self.lookup(name)
        if not isinstance(v, Obj):
            v = self.gmap.get(name)
        if v is None or not v.is_func:
            if name in LIBC_BUILTINS:
                v = self.implicit_builtin_decl(name, tok)
            else:
                v = Obj(name, func_type(ty_double if name[-1] not in 'fl' else (ty_float if name[-1] == 'f' else ty_double), [], False, True))
                v.is_func = True
                v.asm_name = '_' + name
                v.tok = tok
                self.gmap[name] = v
                self.globals.append(v)
        fn = Node('var', v.ty, val=v, tok=tok)
        # emulate funcall argument conversion
        f = self.decay(fn)
        fty = v.ty
        cargs = []
        for i, a in enumerate(args):
            a = self.rvalue(a)
            if i < len(fty.params) and not fty.oldstyle:
                a = self.assign_conv(a, fty.params[i][1].unqual(), tok)
            else:
                if a.ty.kind == FLOAT:
                    a = self.cast(a, ty_double)
                elif a.ty.is_integer():
                    a = self.promote(a)
            cargs.append(a)
        rt = fty.ret
        n = Node('call', rt, a=f, lst=cargs, val=fty, tok=tok)
        if rt.kind in (STRUCT, UNION) and self.cur_fn is not None:
            n.c = self.new_temp(rt)
        if name == 'alloca':
            return Node('alloca', pointer_to(ty_void), a=self.cast(cargs[0], ty_ulong), tok=tok)
        return n

    def atomic_builtin(self, name, args, tok):
        res = self.atomic_builtin2(name, args, tok)
        # evaluate ignored (memory order / weak) arguments for their side effects
        nused = {'__atomic_load_n': 1, '__atomic_load': 2, '__atomic_store_n': 2, '__atomic_store': 2,
                 '__atomic_exchange_n': 2, '__atomic_exchange': 3, '__atomic_compare_exchange_n': 3,
                 '__atomic_compare_exchange': 3, '__atomic_test_and_set': 1, '__atomic_clear': 1,
                 '__atomic_thread_fence': 0, '__atomic_signal_fence': 0}.get(name)
        if nused is None and name.startswith('__atomic_') and 'lock_free' not in name:
            nused = 2
        if nused is not None:
            for a in args[nused:]:
                a = self.rvalue(a)
                if a.kind != 'num':
                    e = Node('cast', ty_void, a=a, tok=tok)
                    res = Node('comma', res.ty, a=e, b=res, tok=tok)
        return res

    def atomic_builtin2(self, name, args, tok):
        def arg(i):
            return self.rvalue(args[i])
        if name in ('__sync_synchronize', '__atomic_thread_fence', '__atomic_signal_fence'):
            for a in args:
                pass
            return Node('fence', ty_void, tok=tok)
        if name in ('__atomic_always_lock_free', '__atomic_is_lock_free', '__c11_atomic_is_lock_free'):
            sz = self.eval_int(args[0])
            return Node('num', ty_bool, val=1 if sz in (1, 2, 4, 8) else 0, tok=tok)
        p = arg(0)
        if p.ty.kind != PTR:
            self.error('address argument to atomic builtin must be a pointer', tok)
        vty = p.ty.base.unqual()
        if vty.kind == VOID:
            vty = ty_char
        ops = {'fetch_and_add': ('add', False), 'fetch_and_sub': ('sub', False), 'fetch_and_or': ('or', False),
               'fetch_and_and': ('and', False), 'fetch_and_xor': ('xor', False), 'fetch_and_nand': ('nand', False),
               'add_and_fetch': ('add', True), 'sub_and_fetch': ('sub', True), 'or_and_fetch': ('or', True),
               'and_and_fetch': ('and', True), 'xor_and_fetch': ('xor', True), 'nand_and_fetch': ('nand', True)}
        if name.startswith('__sync_'):
            op = name[len('__sync_'):]
            for suf in ('_1', '_2', '_4', '_8', '_16'):
                if op.endswith(suf):
                    op = op[:-len(suf)]
            if op in ops:
                o, post = ops[op]
                return Node('atomic_rmw', vty, val=(o, post), lst=[p, self.cast(arg(1), vty)], tok=tok)
            if op == 'lock_test_and_set':
                return Node('atomic_rmw', vty, val=('xchg', False), lst=[p, self.cast(arg(1), vty)], tok=tok)
            if op == 'lock_release':
                return Node('atomic_store', ty_void, lst=[p, Node('num', vty, val=0)], tok=tok)
            if op == 'val_compare_and_swap':
                return Node('atomic_cas', vty, val='val', lst=[p, self.cast(arg(1), vty), self.cast(arg(2), vty)], tok=tok)
            if op == 'bool_compare_and_swap':
                return Node('atomic_cas', ty_bool, val='bool', lst=[p, self.cast(arg(1), vty), self.cast(arg(2), vty)], tok=tok)
            self.error("unsupported builtin '%s'" % name, tok)
        op = name[len('__atomic_'):]
        if op in ('load_n',):
            return Node('atomic_load', vty, lst=[p], tok=tok)
        if op == 'load':
            # __atomic_load(ptr, ret, order)
            r = arg(1)
            return Node('assign', vty, a=Node('deref', vty, a=r), b=Node('atomic_load', vty, lst=[p], tok=tok), tok=tok)
        if op == 'store_n':
            return Node('atomic_store', ty_void, lst=[p, self.cast(arg(1), vty)], tok=tok)
        if op == 'store':
            v = arg(1)
            return Node('atomic_store', ty_void, lst=[p, Node('deref', vty, a=v)], tok=tok)
        if op == 'exchange_n':
            return Node('atomic_rmw', vty, val=('xchg', False), lst=[p, self.cast(arg(1), vty)], tok=tok)
        if op == 'exchange':
            v = arg(1)
            r = arg(2)
            return Node('assign', vty, a=Node('deref', vty, a=r), b=Node('atomic_rmw', vty, val=('xchg', False), lst=[p, Node('deref', vty, a=v)], tok=tok), tok=tok)
        if op in ('compare_exchange_n', 'compare_exchange'):
            exp = arg(1)
            des = arg(2)
            if op == 'compare_exchange':
                des = Node('deref', vty, a=des)
            else:
                des = self.cast(des, vty)
            return Node('atomic_cas', ty_bool, val='exch', lst=[p, exp, des], tok=tok)
        if op in ('test_and_set',):
            return Node('ne', ty_int, a=Node('atomic_rmw', ty_uchar, val=('xchg', False), lst=[self.cast(p, pointer_to(ty_uchar)), Node('num', ty_uchar, val=1)], tok=tok), b=Node('num', ty_int, val=0), tok=tok) if False else self.cast(Node('atomic_rmw', ty_uchar, val=('xchg', False), lst=[self.cast(p, pointer_to(ty_uchar)), Node('num', ty_uchar, val=1)], tok=tok), ty_bool)
        if op == 'clear':
            return Node('atomic_store', ty_void, lst=[self.cast(p, pointer_to(ty_uchar)), Node('num', ty_uchar, val=0)], tok=tok)
        aops = {'fetch_add': ('add', False), 'fetch_sub': ('sub', False), 'fetch_and': ('and', False),
                'fetch_or': ('or', False), 'fetch_xor': ('xor', False), 'fetch_nand': ('nand', False),
                'add_fetch': ('add', True), 'sub_fetch': ('sub', True), 'and_fetch': ('and', True),
                'or_fetch': ('or', True), 'xor_fetch': ('xor', True), 'nand_fetch': ('nand', True)}
        if op in aops:
            o, post = aops[op]
            v = arg(1)
            if vty.kind == PTR:
                v = self.cast(v, ty_long)
                return Node('atomic_rmw', vty, val=(o, post), lst=[p, v], tok=tok)
            return Node('atomic_rmw', vty, val=(o, post), lst=[p, self.cast(v, vty)], tok=tok)
        self.error("unsupported builtin '%s'" % name, tok)


# ----------------------------------------------------------------------
# _Complex support (C99): complex values are pairs of floating values in
# memory; arithmetic is lowered to operations on the real/imaginary parts.
_CPLX_TYPES = {}
_CPLX_MEMBERS = {}


def complex_of(base):
    k = base.kind
    t = _CPLX_TYPES.get(k)
    if t is None:
        t = base.unqual().copy()
        t.complex = True
        t.size = base.size * 2
        t.align = base.align
        _CPLX_TYPES[k] = t
    return t


def cplx_base(ty):
    return {FLOAT: ty_float, DOUBLE: ty_double, LDOUBLE: ty_ldouble}[ty.kind]


def cplx_member(ty, part):
    key = (ty.kind, part)
    m = _CPLX_MEMBERS.get(key)
    if m is None:
        b = cplx_base(ty)
        m = Member('__real__' if part == 0 else '__imag__', b, 0 if part == 0 else b.size)
        _CPLX_MEMBERS[key] = m
    return m


class ComplexMixin:
    def c_re(self, e):
        if e.kind == 'cplx':
            return e.a
        m = cplx_member(e.ty, 0)
        return Node('member', m.ty, a=e, val=m, tok=e.tok)

    def c_im(self, e):
        if e.kind == 'cplx':
            return e.b
        m = cplx_member(e.ty, 1)
        return Node('member', m.ty, a=e, val=m, tok=e.tok)

    def c_make(self, re, im, ty, pre=None, tok=None):
        n = Node('cplx', ty, a=re, b=im, tok=tok)
        if pre:
            return Node('stmtexpr', ty, lst=pre + [Node('expr', a=n)], tok=tok)
        return n

    def c_parts(self, e, pre):
        """Return (re, im) expressions for e (complex or real); may add temp stmts to pre."""
        e = self.rvalue(e)
        if not e.ty.complex:
            if self.is_pure(e) or self.cur_fn is None:
                return e, None
            tmp = self.new_temp(e.ty.unqual())
            tv = Node('var', tmp.ty, val=tmp, tok=e.tok)
            pre.append(Node('expr', a=Node('assign', tmp.ty, a=tv, b=e, tok=e.tok)))
            return tv, None
        if e.kind == 'cplx' and self.is_pure(e.a) and self.is_pure(e.b):
            return e.a, e.b
        if self.cur_fn is None or (self.is_pure(e) and e.kind in ('var', 'member', 'deref')):
            return self.c_re(e), self.c_im(e)
        tmp = self.new_temp(e.ty)
        tv = Node('var', tmp.ty, val=tmp, tok=e.tok)
        pre.append(Node('expr', a=Node('assign', tmp.ty, a=tv, b=e, tok=e.tok)))
        return self.c_re(tv), self.c_im(tv)

    def c_common(self, a, b):
        ba = cplx_base(a.ty) if a.ty.complex else a.ty
        bb = cplx_base(b.ty) if b.ty.complex else b.ty
        da = Node('num', ba, val=0)
        db = Node('num', bb, val=0)
        ct = self.arith_common(da, db)
        if not ct.is_float():
            ct = ty_double
        return ct

    def complex_cast(self, e, ty):
        e = self.rvalue(e)
        if ty.complex:
            base = cplx_base(ty)
            if not e.ty.complex:
                if not e.ty.is_arith():
                    self.error('invalid conversion to complex type', e.tok)
                return self.c_make(self.cast(e, base), Node('num', base, val=0.0), complex_of(base), tok=e.tok)
            if e.ty.kind == ty.kind:
                return e
            pre = []
            re, im = self.c_parts(e, pre)
            return self.c_make(self.cast(re, base), self.cast(im, base), complex_of(base), pre, e.tok)
        # complex -> real / integer / bool
        if ty.kind == BOOL:
            return self.complex_to_bool(e)
        if ty.kind == VOID:
            return Node('cast', ty_void, a=e, tok=e.tok)
        return self.cast(self.c_re(e), ty)

    def complex_to_bool(self, e):
        pre = []
        re, im = self.c_parts(e, pre)
        z = Node('num', re.ty, val=0.0)
        r = Node('lor', ty_int, a=Node('ne', ty_int, a=re, b=z), b=Node('ne', ty_int, a=im, b=Node('num', im.ty, val=0.0)))
        if pre:
            r = Node('stmtexpr', ty_int, lst=pre + [Node('expr', a=r)])
        return r

    def complex_binary(self, kind, a, b, tok):
        a = self.rvalue(a)
        b = self.rvalue(b)
        if kind in ('land', 'lor'):
            if a.ty.complex:
                a = self.complex_to_bool(a)
            if b.ty.complex:
                b = self.complex_to_bool(b)
            return self.new_binary(kind, a, b, tok)
        if not (a.ty.is_arith() and b.ty.is_arith()):
            self.error('invalid operands to complex arithmetic', tok)
        ct = self.c_common(a, b)
        cty = complex_of(ct)
        pre = []
        ar, ai = self.c_parts(a, pre)
        br, bi = self.c_parts(b, pre)
        ar = self.cast(ar, ct)
        br = self.cast(br, ct)
        if ai is not None:
            ai = self.cast(ai, ct)
        if bi is not None:
            bi = self.cast(bi, ct)
        zero = Node('num', ct, val=0.0)

        def bin(k, x, y):
            return self.arith_node(k, x, y, tok)
        if kind in ('add', 'sub'):
            re = bin(kind, ar, br)
            if ai is None and bi is None:
                im = zero
            elif bi is None:
                im = ai
            elif ai is None:
                im = bi if kind == 'add' else self.new_unary_neg(bi, tok)
            else:
                im = bin(kind, ai, bi)
            return self.c_make(re, im, cty, pre, tok)
        if kind == 'mul':
            if ai is None:
                return self.c_make(bin('mul', ar, br), bin('mul', ar, bi), cty, pre, tok)
            if bi is None:
                return self.c_make(bin('mul', ar, br), bin('mul', ai, br), cty, pre, tok)
            re = bin('sub', bin('mul', ar, br), bin('mul', ai, bi))
            im = bin('add', bin('mul', ar, bi), bin('mul', ai, br))
            return self.c_make(re, im, cty, pre, tok)
        if kind == 'div':
            if bi is None:
                return self.c_make(bin('div', ar, br), bin('div', ai if ai is not None else zero, br), cty, pre, tok)
            name = '__divsc3' if ct.kind == FLOAT else '__divdc3'
            o = self.gmap.get(name)
            if o is None:
                o = Obj(name, func_type(cty, [(None, ct)] * 4, False))
                o.is_func = True
                o.asm_name = '_' + name
                o.tok = tok
                self.gmap[name] = o
                self.globals.append(o)
            fn = Node('addr', pointer_to(o.ty), a=Node('var', o.ty, val=o))
            call = Node('call', cty, a=fn, lst=[ar, ai if ai is not None else zero, br, bi], val=o.ty, tok=tok)
            if pre:
                return Node('stmtexpr', cty, lst=pre + [Node('expr', a=call)], tok=tok)
            return call
        if kind in ('eq', 'ne'):
            ai = ai if ai is not None else zero
            bi = bi if bi is not None else zero
            if kind == 'eq':
                r = Node('land', ty_int, a=Node('eq', ty_int, a=ar, b=br), b=Node('eq', ty_int, a=ai, b=bi), tok=tok)
            else:
                r = Node('lor', ty_int, a=Node('ne', ty_int, a=ar, b=br), b=Node('ne', ty_int, a=ai, b=bi), tok=tok)
            if pre:
                r = Node('stmtexpr', ty_int, lst=pre + [Node('expr', a=r)], tok=tok)
            return r
        self.error('invalid operands to binary expression (complex)', tok)

    def complex_unary(self, op, e, tok):
        pre = []
        re, im = self.c_parts(e, pre)
        if op == 'neg':
            return self.c_make(self.new_unary_neg(re, tok), self.new_unary_neg(im, tok), e.ty, pre, tok)
        if op == 'conj':
            return self.c_make(re, self.new_unary_neg(im, tok), e.ty, pre, tok)
        self.error('invalid complex unary operation', tok)

    def complex_opassign(self, op, lhs, rhs, tok):
        # p = &lhs; *p = *p op rhs
        lt = lhs.ty
        pty = pointer_to(lt)
        tmp = self.new_temp(pty)
        tv = Node('var', pty, val=tmp, tok=tok)
        st = [Node('expr', a=Node('assign', pty, a=tv, b=Node('addr', pty, a=lhs, tok=tok), tok=tok))]
        d = Node('deref', lt, a=tv, tok=tok)
        val = self.complex_binary(op, d, rhs, tok) if (lt.complex or rhs.ty.complex) else self.new_binary(op, d, rhs, tok)
        st.append(Node('expr', a=self.new_assign(Node('deref', lt, a=tv, tok=tok), val, tok)))
        return Node('stmtexpr', lt, lst=st + [Node('expr', a=Node('deref', lt, a=tv, tok=tok))], tok=tok)

    def complex_const(self, e):
        """Evaluate a constant complex expression -> (re, im) floats."""
        e = self.rvalue(e)
        if not e.ty.complex:
            return float(self.eval_const(e)), 0.0
        if e.kind == 'cplx':
            return float(self.eval_const(e.a)), float(self.eval_const(e.b))
        if e.kind == 'stmtexpr' and e.lst and e.lst[-1].kind == 'expr':
            return self.complex_const(e.lst[-1].a)
        src = self.static_struct_source(e)
        if src is not None:
            sz = cplx_base(e.ty).size
            fmt = '<f' if sz == 4 else '<d'
            return _struct.unpack(fmt, bytes(src.data[:sz]))[0], _struct.unpack(fmt, bytes(src.data[sz:2 * sz]))[0]
        raise NotConst()


for _k, _v in list(ComplexMixin.__dict__.items()):
    if not _k.startswith('__'):
        setattr(Parser, _k, _v)



class VectorMixin:
    def vector_parts(self, e, pre):
        """Return a node usable multiple times to access vector e (temp if needed)."""
        e = self.rvalue(e)
        if e.kind in ('var',) or self.cur_fn is None:
            return e
        tmp = self.new_temp(e.ty)
        tv = Node('var', tmp.ty, val=tmp, tok=e.tok)
        pre.append(Node('expr', a=Node('assign', tmp.ty, a=tv, b=e, tok=e.tok)))
        return tv

    def vec_elem(self, v, i):
        base = v.ty.base
        p = Node('addr', pointer_to(base), a=v, tok=v.tok)
        return Node('deref', base, a=self.ptr_add(p, Node('num', ty_long, val=i), v.tok), tok=v.tok)

    def vector_build(self, vty, elems, pre, tok):
        """Build a vector value from element expressions."""
        if self.cur_fn is None:
            it = Init(vty)
            for i, el in enumerate(elems):
                k = Init(vty.base)
                k.expr = el
                it.kids[i] = k
            o = self.anon_obj(vty)
            o.init = self.global_init_data(it, vty)
            return Node('complit', vty, val=o, tok=tok)
        tmp = self.new_temp(vty)
        tv = Node('var', vty, val=tmp, tok=tok)
        st = list(pre)
        for i, el in enumerate(elems):
            st.append(Node('expr', a=Node('assign', vty.base, a=self.vec_elem(tv, i), b=self.cast(el, vty.base), tok=tok)))
        st.append(Node('expr', a=tv))
        return Node('stmtexpr', vty, lst=st, tok=tok)

    def vector_splat(self, e, vty):
        pre = []
        if not self.is_pure(e) and self.cur_fn is not None:
            tmp = self.new_temp(e.ty.unqual())
            tv = Node('var', tmp.ty, val=tmp, tok=e.tok)
            pre.append(Node('expr', a=Node('assign', tmp.ty, a=tv, b=e, tok=e.tok)))
            e = tv
        return self.vector_build(vty, [e] * vty.len, pre, e.tok)

    def cmp_result_type(self, vty):
        es = vty.base.size
        et = {1: ty_schar, 2: ty_short, 4: ty_int, 8: ty_long, 16: ty_int128}[es]
        t = array_of(et, vty.len)
        t.vector = True
        t.align = vty.align
        return t

    def vector_binary(self, kind, a, b, tok):
        a = self.rvalue(a)
        b = self.rvalue(b)
        if kind in ('land', 'lor'):
            self.error('invalid operands to logical operator (vector)', tok)
        vty = a.ty if a.ty.vector else b.ty
        pre = []
        if a.ty.vector and b.ty.vector:
            if a.ty.size != b.ty.size:
                self.error('cannot combine vectors of different size', tok)
            av = self.vector_parts(a, pre)
            bv = self.vector_parts(b, pre)
            ea = [self.vec_elem(av, i) for i in range(vty.len)]
            eb = [self.vec_elem(bv, i) for i in range(vty.len)]
        else:
            s = b if a.ty.vector else a
            if not self.is_pure(s) and self.cur_fn is not None:
                tmp = self.new_temp(s.ty.unqual())
                tv = Node('var', tmp.ty, val=tmp, tok=tok)
                pre.append(Node('expr', a=Node('assign', tmp.ty, a=tv, b=s, tok=tok)))
                s = tv
            s = self.cast(s, vty.base)
            v = self.vector_parts(a if a.ty.vector else b, pre)
            ev = [self.vec_elem(v, i) for i in range(vty.len)]
            es = [s] * vty.len
            ea, eb = (ev, es) if a.ty.vector else (es, ev)
        if kind in ('eq', 'ne', 'lt', 'le', 'gt', 'ge'):
            rty = self.cmp_result_type(vty)
            elems = [self.new_unary_neg(self.new_binary(kind, x, y, tok), tok) for x, y in zip(ea, eb)]
            return self.vector_build(rty, elems, pre, tok)
        elems = []
        for x, y in zip(ea, eb):
            r = self.new_binary(kind, x, y, tok)
            elems.append(self.cast(r, vty.base))
        return self.vector_build(vty, elems, pre, tok)

    def vector_unary(self, op, e, tok):
        pre = []
        v = self.vector_parts(e, pre)
        vty = v.ty
        elems = []
        for i in range(vty.len):
            x = self.vec_elem(v, i)
            if op == 'neg':
                r = self.new_unary_neg(x, tok)
            else:
                r = Node('bnot', self.promote(x).ty, a=self.promote(x), tok=tok)
            elems.append(self.cast(r, vty.base))
        return self.vector_build(vty, elems, pre, tok)

    def vector_cast(self, e, ty, tok):
        e = self.rvalue(e)
        if ty.vector and e.ty.vector:
            if ty.size != e.ty.size:
                self.error('invalid conversion between vector types of different size', tok)
            return self.reinterpret(e, ty, tok)
        if ty.vector:
            if e.ty.is_scalar() and e.ty.size == ty.size:
                return self.reinterpret(e, ty, tok)
            self.error('invalid conversion to vector type', tok)
        # vector -> scalar of the same size
        if ty.kind == VOID:
            return Node('cast', ty_void, a=e, tok=tok)
        if ty.is_scalar() and ty.size == e.ty.size:
            return self.reinterpret(e, ty, tok)
        self.error('invalid conversion from vector type', tok)

    def reinterpret(self, e, ty, tok):
        """Reinterpret the bytes of e as type ty."""
        if self.cur_fn is None:
            self.error('vector reinterpretation not supported in static initializers', tok)
        src = e
        pre = []
        if e.ty.vector or e.ty.kind in (STRUCT, UNION):
            if e.kind not in ('var', 'deref', 'member', 'complit'):
                src = self.vector_parts(e, pre)
        else:
            tmp = self.new_temp(e.ty.unqual())
            src = Node('var', tmp.ty, val=tmp, tok=tok)
            pre.append(Node('expr', a=Node('assign', tmp.ty, a=src, b=e, tok=tok)))
        p = Node('cast', pointer_to(ty), a=Node('addr', pointer_to(src.ty), a=src, tok=tok), tok=tok)
        r = Node('deref', ty, a=p, tok=tok)
        if pre:
            return Node('stmtexpr', ty, lst=pre + [Node('expr', a=r)], tok=tok)
        return r


for _k, _v in list(VectorMixin.__dict__.items()):
    if not _k.startswith('__'):
        setattr(Parser, _k, _v)
