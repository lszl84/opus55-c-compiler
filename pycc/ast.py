"""AST node and object definitions."""


class Node:
    __slots__ = ('kind', 'ty', 'a', 'b', 'c', 'd', 'val', 'tok', 'lst')

    def __init__(self, kind, ty=None, a=None, b=None, c=None, d=None, val=None, tok=None, lst=None):
        self.kind = kind
        self.ty = ty
        self.a = a
        self.b = b
        self.c = c
        self.d = d
        self.val = val
        self.tok = tok
        self.lst = lst

    def __repr__(self):
        return 'Node(%s,%r)' % (self.kind, self.val)


class Obj:
    __slots__ = ('name', 'ty', 'is_local', 'is_static', 'is_extern', 'is_def', 'is_func', 'is_inline',
                 'init', 'asm_name', 'offset', 'params', 'body', 'locals', 'tentative', 'referenced',
                 'align', 'is_tls', 'section', 'weak', 'visibility', 'alias', 'is_param', 'used',
                 'gnu_inline', 'noreturn', 'constructor', 'destructor', 'tok', 'has_extern_decl',
                 'all_inline', 'labels', 'sym', 'va_stack_off', 'stack_args_size', 'refs', 'emitted',
                 'is_string', 'reg', 'cleanup', 'uid', 'weakref', 'nocommon', 'is_const_data',
                 'has_vla', 'calls_alloca', 'has_setjmp', 'func_name', 'is_builtin', 'decl_scope_depth',
                 'packed_param', 'ret_obj', 'struct_ret_ptr', 'attrs')
    _uid = 0

    def __init__(self, name, ty, is_local=False):
        self.name = name
        self.ty = ty
        self.is_local = is_local
        self.is_static = False
        self.is_extern = False
        self.is_def = False
        self.is_func = False
        self.is_inline = False
        self.init = None
        self.asm_name = None
        self.offset = 0
        self.params = None
        self.body = None
        self.locals = None
        self.tentative = False
        self.referenced = False
        self.align = ty.align if ty is not None else 1
        self.is_tls = False
        self.section = None
        self.weak = False
        self.visibility = None
        self.alias = None
        self.is_param = False
        self.used = False
        self.gnu_inline = False
        self.noreturn = False
        self.constructor = None
        self.destructor = None
        self.tok = None
        self.has_extern_decl = False
        self.all_inline = True
        self.labels = None
        self.sym = None
        self.va_stack_off = 0
        self.stack_args_size = 0
        self.refs = None
        self.emitted = False
        self.is_string = False
        self.reg = None
        self.cleanup = None
        Obj._uid += 1
        self.uid = Obj._uid
        self.weakref = False
        self.nocommon = False
        self.is_const_data = False
        self.has_vla = False
        self.calls_alloca = False
        self.has_setjmp = False
        self.func_name = None
        self.is_builtin = False
        self.decl_scope_depth = 0
        self.packed_param = None
        self.ret_obj = None
        self.struct_ret_ptr = None
        self.attrs = None

    def __repr__(self):
        return 'Obj(%s)' % self.name


class GlobalInit:
    """Static initializer data: bytes + relocations (offset, obj or label, addend)."""
    __slots__ = ('data', 'relocs')

    def __init__(self, size):
        self.data = bytearray(size)
        self.relocs = []
