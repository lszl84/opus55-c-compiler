"""Mach-O 64-bit (arm64) relocatable object file writer."""
import struct

# relocation types
ARM64_RELOC_UNSIGNED = 0
ARM64_RELOC_SUBTRACTOR = 1
ARM64_RELOC_BRANCH26 = 2
ARM64_RELOC_PAGE21 = 3
ARM64_RELOC_PAGEOFF12 = 4
ARM64_RELOC_GOT_LOAD_PAGE21 = 5
ARM64_RELOC_GOT_LOAD_PAGEOFF12 = 6
ARM64_RELOC_POINTER_TO_GOT = 7
ARM64_RELOC_TLVP_LOAD_PAGE21 = 8
ARM64_RELOC_TLVP_LOAD_PAGEOFF12 = 9
ARM64_RELOC_ADDEND = 10

N_EXT = 0x01
N_SECT = 0x0e
N_UNDF = 0x0
N_PEXT = 0x10
N_WEAK_REF = 0x40
N_WEAK_DEF = 0x80
N_NO_DEAD_STRIP = 0x20

S_REGULAR = 0
S_ZEROFILL = 1
S_CSTRING_LITERALS = 2
S_MOD_INIT_FUNC_POINTERS = 9
S_MOD_TERM_FUNC_POINTERS = 10
S_THREAD_LOCAL_REGULAR = 0x11
S_THREAD_LOCAL_ZEROFILL = 0x12
S_THREAD_LOCAL_VARIABLES = 0x13
S_ATTR_PURE_INSTRUCTIONS = 0x80000000
S_ATTR_SOME_INSTRUCTIONS = 0x400


class Section:
    def __init__(self, seg, name, flags=0, align=0):
        self.seg = seg
        self.name = name
        self.flags = flags
        self.align = align          # log2
        self.data = bytearray()
        self.zsize = 0              # for zerofill
        self.relocs = []            # (offset, type, symbol, pcrel, length, addend_for_ADDEND)
        self.index = 0
        self.addr = 0

    @property
    def is_zerofill(self):
        t = self.flags & 0xff
        return t in (S_ZEROFILL, S_THREAD_LOCAL_ZEROFILL)

    def size(self):
        return self.zsize if self.is_zerofill else len(self.data)

    def align_to(self, a):
        """Align current end to a (bytes); returns offset."""
        if a > (1 << self.align):
            la = 0
            while (1 << la) < a:
                la += 1
            self.align = la
        if self.is_zerofill:
            self.zsize = (self.zsize + a - 1) // a * a
            return self.zsize
        n = len(self.data)
        pad = (-n) % a
        if pad:
            if self.flags & S_ATTR_PURE_INSTRUCTIONS:
                # pad with brk/nops (4-byte granularity)
                while pad >= 4 and len(self.data) % 4 == 0:
                    self.data += b'\x1f\x20\x03\xd5'
                    pad -= 4
            self.data += bytes(pad)
        return len(self.data)


class Symbol:
    __slots__ = ('name', 'section', 'value', 'external', 'weak', 'private_extern', 'index', 'defined', 'weak_ref', 'no_dead_strip', 'alt_entry')

    def __init__(self, name):
        self.name = name
        self.section = None
        self.value = 0
        self.external = False
        self.weak = False
        self.private_extern = False
        self.index = -1
        self.defined = False
        self.weak_ref = False
        self.no_dead_strip = False
        self.alt_entry = False


class ObjectFile:
    def __init__(self, min_os=(11, 0)):
        self.sections = []
        self.secmap = {}
        self.symbols = {}
        self.min_os = min_os
        self.text = self.section('__TEXT', '__text', S_ATTR_PURE_INSTRUCTIONS | S_ATTR_SOME_INSTRUCTIONS, 2)

    def section(self, seg, name, flags=0, align=0):
        key = (seg, name)
        s = self.secmap.get(key)
        if s is None:
            s = Section(seg, name, flags, align)
            self.secmap[key] = s
            self.sections.append(s)
        return s

    def sym(self, name):
        s = self.symbols.get(name)
        if s is None:
            s = Symbol(name)
            self.symbols[name] = s
        return s

    def define(self, name, section, value, external=False, weak=False, private_extern=False):
        s = self.sym(name)
        s.section = section
        s.value = value
        s.defined = True
        s.external = external
        s.weak = weak
        s.private_extern = private_extern
        return s

    def write(self, path):
        data = self.build()
        with open(path, 'wb') as f:
            f.write(data)

    def build(self):
        # order sections: non-zerofill first, zerofill last
        secs = [s for s in self.sections if not s.is_zerofill and (s.size() > 0 or s is self.text)]
        zsecs = [s for s in self.sections if s.is_zerofill and s.size() > 0]
        allsecs = secs + zsecs
        for i, s in enumerate(allsecs):
            s.index = i + 1
        # addresses
        addr = 0
        for s in allsecs:
            a = 1 << s.align
            addr = (addr + a - 1) // a * a
            s.addr = addr
            addr += s.size()
        vmsize = addr
        # symbols: locals, external defined, undefined
        used = set()
        for s in allsecs:
            for r in s.relocs:
                if r[2] is not None and not isinstance(r[2], int):
                    used.add(r[2])
        locs = []
        exts = []
        undefs = []
        for name, sym in self.symbols.items():
            if sym.defined:
                if sym.external:
                    exts.append(sym)
                else:
                    locs.append(sym)
            else:
                if name in used or sym.external:
                    undefs.append(sym)
        exts.sort(key=lambda s: s.name)
        undefs.sort(key=lambda s: s.name)
        ordered = locs + exts + undefs
        for i, s in enumerate(ordered):
            s.index = i
        # string table
        strtab = bytearray(b' \0')
        stroffs = {}
        for s in ordered:
            stroffs[s.name] = len(strtab)
            strtab += s.name.encode('latin-1') + b'\0'
        while len(strtab) % 8:
            strtab += b'\0'
        ncmds = 4
        nsects = len(allsecs)
        seg_cmdsize = 72 + 80 * nsects
        sizeofcmds = seg_cmdsize + 24 + 24 + 80
        header_size = 32
        off = header_size + sizeofcmds
        # section data offsets
        sec_offsets = {}
        file_off = off
        for s in secs:
            a = 1 << s.align
            file_off = (file_off + a - 1) // a * a
            sec_offsets[s.index] = file_off
            file_off += len(s.data)
        data_start = header_size + sizeofcmds
        # relocations
        reloc_offsets = {}
        reloc_data = bytearray()
        file_off = (file_off + 7) // 8 * 8
        reloc_base = file_off
        for s in allsecs:
            if not s.relocs:
                continue
            reloc_offsets[s.index] = reloc_base + len(reloc_data)
            # emit in reverse order like clang
            for r in reversed(s.relocs):
                reloc_data += self.encode_relocs(r)
        file_off = reloc_base + len(reloc_data)
        symoff = (file_off + 7) // 8 * 8
        nsyms = len(ordered)
        symtab = bytearray()
        for s in ordered:
            if s.defined:
                ntype = N_SECT
                if s.external:
                    ntype |= N_EXT
                if s.private_extern:
                    ntype |= N_PEXT
                sect = s.section.index
                value = s.section.addr + s.value
                desc = 0
                if s.weak:
                    desc |= N_WEAK_DEF
                if s.no_dead_strip:
                    desc |= N_NO_DEAD_STRIP
                if s.alt_entry:
                    desc |= 0x200
            else:
                ntype = N_UNDF | N_EXT
                sect = 0
                value = 0
                desc = 0
                if s.weak_ref:
                    desc |= N_WEAK_REF
            symtab += struct.pack('<IBBHQ', stroffs[s.name], ntype, sect, desc, value)
        stroff = symoff + len(symtab)
        # build header and load commands
        out = bytearray()
        out += struct.pack('<IiiIIIII', 0xfeedfacf, 0x0100000c, 0, 1, ncmds, sizeofcmds, 0, 0)
        # segment
        seg_fileoff = data_start
        seg_filesize = 0
        if secs:
            last = secs[-1]
            seg_filesize = sec_offsets[last.index] + len(last.data) - data_start
        out += struct.pack('<II16sQQQQiiII', 0x19, seg_cmdsize, b'', 0, vmsize, seg_fileoff, seg_filesize, 7, 7, nsects, 0)
        for s in allsecs:
            offset = sec_offsets.get(s.index, 0)
            nrel = len(s.relocs) * 1
            # count actual relocation entries (ADDEND pairs)
            nrel = sum(self.reloc_count(r) for r in s.relocs)
            out += struct.pack('<16s16sQQIIIIIIII', s.name.encode(), s.seg.encode(), s.addr, s.size(),
                               offset, s.align, reloc_offsets.get(s.index, 0), nrel, s.flags, 0, 0, 0)
        # LC_BUILD_VERSION
        maj, mnr = self.min_os
        out += struct.pack('<IIIIII', 0x32, 24, 1, (maj << 16) | (mnr << 8), 0, 0)
        # LC_SYMTAB
        out += struct.pack('<IIIIII', 0x2, 24, symoff, nsyms, stroff, len(strtab))
        # LC_DYSYMTAB
        out += struct.pack('<20I', 0xb, 80, 0, len(locs), len(locs), len(exts), len(locs) + len(exts), len(undefs),
                           0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0)
        assert len(out) == data_start
        for s in secs:
            o = sec_offsets[s.index]
            if len(out) < o:
                out += bytes(o - len(out))
            out += s.data
        if len(out) < reloc_base:
            out += bytes(reloc_base - len(out))
        out += reloc_data
        if len(out) < symoff:
            out += bytes(symoff - len(out))
        out += symtab
        out += strtab
        return bytes(out)

    def reloc_count(self, r):
        off, typ, sym, pcrel, length, addend = r
        if addend and typ in (ARM64_RELOC_PAGE21, ARM64_RELOC_PAGEOFF12, ARM64_RELOC_BRANCH26):
            return 2
        if typ == ARM64_RELOC_SUBTRACTOR:
            return 1
        return 1

    def encode_relocs(self, r):
        off, typ, sym, pcrel, length, addend = r
        out = bytearray()
        if isinstance(sym, int):
            symnum = sym
            ext = 0
        else:
            symnum = self.symbols[sym].index
            ext = 1
        if addend and typ in (ARM64_RELOC_PAGE21, ARM64_RELOC_PAGEOFF12, ARM64_RELOC_BRANCH26):
            a = addend & 0xffffff
            out += struct.pack('<II', off, a | (0 << 24) | (2 << 25) | (0 << 27) | (ARM64_RELOC_ADDEND << 28))
        out += struct.pack('<II', off, symnum | (pcrel << 24) | (length << 25) | (ext << 27) | (typ << 28))
        return out
