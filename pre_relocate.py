#!/usr/bin/env python3
"""Convert a PIE (ET_DYN) x86-64 ELF binary into a fixed-base ET_EXEC binary
by baking all R_X86_64_RELATIVE relocations on disk.

Eliminates per-process COW Private_Dirty pages in .data.rel.ro (~24.5 MiB per
agy process) and cuts dynamic loader relocations from ~1.23M down to ~78.

Trade-off: disables ASLR for the main executable image (heap, Go heap, stacks,
libc, and mmap remain ASLR-randomized). Re-run after binary updates.
"""
import os
import stat
import struct
import sys

DEFAULT_BASE = 0x40000000  # 1 GiB, 2 MiB-aligned

ET_EXEC = 2
ET_DYN = 3
EM_X86_64 = 62

PT_LOAD = 1
PT_DYNAMIC = 2
PT_GNU_STACK = 0x6474E551

SHF_ALLOC = 0x2

R_X86_64_RELATIVE = 8

DT_NULL = 0
DT_PLTGOT = 3
DT_STRTAB = 5
DT_SYMTAB = 6
DT_RELA = 7
DT_RELASZ = 8
DT_RELAENT = 9
DT_INIT = 12
DT_FINI = 13
DT_JMPREL = 23
DT_INIT_ARRAY = 25
DT_FINI_ARRAY = 26
DT_PREINIT_ARRAY = 32
DT_GNU_HASH = 0x6FFFFEF5
DT_VERSYM = 0x6FFFFFF0
DT_RELACOUNT = 0x6FFFFFF9
DT_FLAGS_1 = 0x6FFFFFFB
DT_VERDEF = 0x6FFFFFFC
DT_VERNEED = 0x6FFFFFFE

DF_1_PIE = 0x08000000

DT_PTR_TAGS = {
    DT_PLTGOT, DT_STRTAB, DT_SYMTAB, DT_RELA, DT_INIT, DT_FINI,
    DT_JMPREL, DT_INIT_ARRAY, DT_FINI_ARRAY, DT_PREINIT_ARRAY,
    DT_GNU_HASH, DT_VERSYM, DT_VERDEF, DT_VERNEED,
}


def pre_relocate(src_path, dst_path, base=DEFAULT_BASE):
    with open(src_path, "rb") as f:
        buf = bytearray(f.read())

    # 1. Parse ELF64 header
    if buf[:4] != b"\x7fELF" or buf[4] != 2 or buf[5] != 1:
        raise ValueError("not a 64-bit little-endian ELF")
    e_type, e_machine, e_version, e_entry, e_phoff, e_shoff, e_flags, e_ehsize, e_phentsize, e_phnum, e_shentsize, e_shnum, e_shstrndx = struct.unpack_from(
        "<HHIQQQIHHHHHH", buf, 16
    )
    if e_type != ET_DYN or e_machine != EM_X86_64:
        raise ValueError(f"expected x86-64 ET_DYN PIE, got type={e_type} machine={e_machine}")

    # 2. Parse program headers & build vaddr -> file offset map
    loads = []
    dyn_off = dyn_sz = 0
    for i in range(e_phnum):
        off = e_phoff + i * e_phentsize
        p_type, p_flags, p_offset, p_vaddr, p_paddr, p_filesz, p_memsz, p_align = struct.unpack_from("<IIQQQQQQ", buf, off)
        if p_type == PT_LOAD:
            loads.append((p_vaddr, p_vaddr + p_filesz, p_offset))
        elif p_type == PT_DYNAMIC:
            dyn_off, dyn_sz = p_offset, p_filesz

    def v2f(vaddr):
        for lo, hi, foff in loads:
            if lo <= vaddr < hi:
                return foff + (vaddr - lo)
        raise ValueError(f"vaddr 0x{vaddr:x} not in any file-backed PT_LOAD")

    # 3. Parse section headers
    shstr_off = struct.unpack_from("<Q", buf, e_shoff + e_shstrndx * e_shentsize + 24)[0]
    secs = {}
    for i in range(e_shnum):
        off = e_shoff + i * e_shentsize
        sh_name, sh_type, sh_flags, sh_addr, sh_offset, sh_size, sh_link, sh_info, sh_addralign, sh_entsize = struct.unpack_from(
            "<IIQQQQIIQQ", buf, off
        )
        end = buf.find(b"\x00", shstr_off + sh_name)
        name = buf[shstr_off + sh_name : end].decode("ascii", "replace")
        secs[name] = (off, sh_flags, sh_addr, sh_offset, sh_size, sh_entsize)

    # 4. Bake R_X86_64_RELATIVE in .rela.dyn & keep non-relative entries
    rela_sh_off, _, rela_vaddr, rela_foff, rela_sz, rela_ent = secs[".rela.dyn"]
    assert rela_ent == 24
    n_rela = rela_sz // 24
    kept = bytearray()
    baked_cnt = 0
    for i in range(n_rela):
        r_off, r_info, r_addend = struct.unpack_from("<QQq", buf, rela_foff + i * 24)
        r_type = r_info & 0xFFFFFFFF
        if r_type == R_X86_64_RELATIVE:
            target_foff = v2f(r_off)
            struct.pack_into("<Q", buf, target_foff, (base + r_addend) & 0xFFFFFFFFFFFFFFFF)
            baked_cnt += 1
        else:
            kept += struct.pack("<QQq", r_off + base, r_info, r_addend)

    # Rewrite .rela.dyn with only kept non-relative entries and zero remainder
    buf[rela_foff : rela_foff + len(kept)] = kept
    buf[rela_foff + len(kept) : rela_foff + rela_sz] = bytes(rela_sz - len(kept))
    # Update .rela.dyn sh_size
    struct.pack_into("<Q", buf, rela_sh_off + 32, len(kept))

    # 5. Shift .rela.plt r_offset by +base
    if ".rela.plt" in secs:
        _, _, _, plt_foff, plt_sz, plt_ent = secs[".rela.plt"]
        for i in range(plt_sz // plt_ent):
            p = plt_foff + i * plt_ent
            r_off = struct.unpack_from("<Q", buf, p)[0]
            struct.pack_into("<Q", buf, p, r_off + base)

    # 6. Shift defined symbols in .dynsym by +base
    if ".dynsym" in secs:
        _, _, _, sym_foff, sym_sz, sym_ent = secs[".dynsym"]
        for i in range(sym_sz // sym_ent):
            p = sym_foff + i * sym_ent
            st_shndx = struct.unpack_from("<H", buf, p + 6)[0]
            st_value = struct.unpack_from("<Q", buf, p + 8)[0]
            if st_shndx != 0 and st_value != 0:
                struct.pack_into("<Q", buf, p + 8, st_value + base)

    # 7. Update .dynamic entries
    for i in range(dyn_sz // 16):
        p = dyn_off + i * 16
        d_tag, d_val = struct.unpack_from("<QQ", buf, p)
        if d_tag == DT_NULL:
            break
        if d_tag in DT_PTR_TAGS and d_val != 0:
            struct.pack_into("<Q", buf, p + 8, d_val + base)
        elif d_tag == DT_RELASZ:
            struct.pack_into("<Q", buf, p + 8, len(kept))
        elif d_tag == DT_RELACOUNT:
            struct.pack_into("<Q", buf, p + 8, 0)
        elif d_tag == DT_FLAGS_1:
            struct.pack_into("<Q", buf, p + 8, d_val & ~DF_1_PIE)

    # 8. Shift Program Headers p_vaddr / p_paddr by +base
    for i in range(e_phnum):
        off = e_phoff + i * e_phentsize
        p_type, p_flags, p_offset, p_vaddr, p_paddr, p_filesz, p_memsz, p_align = struct.unpack_from("<IIQQQQQQ", buf, off)
        if p_type == PT_GNU_STACK:
            continue
        if p_type == PT_LOAD or p_vaddr != 0:
            struct.pack_into("<QQ", buf, off + 16, p_vaddr + base, p_paddr + base)

    # 9. Shift SHF_ALLOC Section Headers sh_addr by +base
    for i in range(e_shnum):
        off = e_shoff + i * e_shentsize
        sh_flags, sh_addr = struct.unpack_from("<QQ", buf, off + 8)
        if sh_flags & SHF_ALLOC:
            struct.pack_into("<Q", buf, off + 16, sh_addr + base)

    # 10. Flip ET_DYN -> ET_EXEC and shift e_entry by +base
    struct.pack_into("<H", buf, 16, ET_EXEC)
    struct.pack_into("<Q", buf, 24, e_entry + base)

    tmp_path = dst_path + ".tmp"
    with open(tmp_path, "wb") as f:
        f.write(buf)
        f.flush()
        os.fsync(f.fileno())
    os.chmod(tmp_path, stat.S_IMODE(os.stat(src_path).st_mode))
    os.replace(tmp_path, dst_path)
    print(f"pre-relocated {src_path} -> {dst_path} @ 0x{base:x}: baked {baked_cnt} R_X86_64_RELATIVE, kept {len(kept)//24} relocs")


if __name__ == "__main__":
    if len(sys.argv) < 3:
        print(f"usage: {sys.argv[0]} <src_pie_elf> <dst_fixed_elf> [hex_base]")
        sys.exit(1)
    b = int(sys.argv[3], 16) if len(sys.argv) > 3 else DEFAULT_BASE
    pre_relocate(sys.argv[1], sys.argv[2], b)
