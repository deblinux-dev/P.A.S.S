#!/usr/bin/env python3
# ============================================================
# tnp_textdiff.py — B-2055 вектор 7: полный диф байт-кода
# .text висящего процесса vs файла на диске.
#
# Задача: убедиться, что в памяти bun под TNP отличаются от файла
# ТОЛЬКО ожидаемые латки (E9 disp32 у CPUID-сайтов, ud2 0F 0B у
# TZCNT/LZCNT/CPUID-сайтов) — исключить случайные порчи от чужих
# патчей (класс B-2044: int3-гонки, чужие хуки).
#
# Входы (Windows, машина user):
#   1. minidump висящего bun: PowerShell:
#        tnp_minidump.ps1 <pid> C:\temp\bun_hang.dmp
#      (MiniDumpWriteDump с MiniDumpWithFullMemory) — ИЛИ
#      Task Manager → Create dump file.
#   2. bun.exe с диска (тот же бинарник, что запускался).
#   3. PASS_TNP_LOG того прогона (список сайтов+латок: строки
#      "TNP: сайт <rva> форма=.. len=.." / E9tramp) — опционально:
#      тогда диф можно сверить с журналом ожидаемых отличий.
#
# Запуск (песочница/любой python3 с pefile):
#   python3 tnp_textdiff.py <dump.dmp> <bun.exe> [pass_log]
#
# Вывод:
#   - все расхождения .text (RVA, в файле, в памяти, класс:
#     ожидаемая-латка / НЕОЖИДАННОЕ);
#   - сводка: N ожидаемых (по журналу), M неожиданных.
# ============================================================
import struct, sys

def read_minidump_text(dmp_path):
    """Найти список памяти: Memory64ListStream (type 9, FullMemory)
    или MemoryListStream (type 5, Task Manager-дампы)."""
    data = open(dmp_path, 'rb').read()
    assert data[:4] == b'MDMP', 'не minidump'
    nstreams = struct.unpack_from('<I', data, 8)[0]
    pos = 32                                   # MINIDUMP_DIRECTORY: type,sz,rva
    mem5 = None
    mem64 = None
    for _ in range(nstreams):
        stype, ssize, srva = struct.unpack_from('<III', data, pos)
        if stype == 9:
            mem64 = srva                       # тело Memory64ListStream
        if stype == 5:
            mem5 = srva                        # тело MemoryListStream
        pos += 12
    if mem64 is not None:
        return data, ('64', mem64)
    if mem5 is not None:
        return data, ('5', mem5)
    raise SystemExit('в дампе нет ни Memory64ListStream, ни MemoryListStream '
                     '(нужен FullMemory-дамп или дамп с памятью)')

def mem64_list(data, off):
    n, base_rva = struct.unpack_from('<QQ', data, off)
    out = []
    p = off + 16
    cur_rva = base_rva
    for _ in range(n):
        start, sz = struct.unpack_from('<QQ', data, p)
        out.append((start, sz, cur_rva))
        cur_rva += sz
        p += 16
    return out

def mem5_list(data, off):
    """MINIDUMP_MEMORY_LIST: N × {StartOfMemoryRange u64, DataSize u32, Rva u32}"""
    n, = struct.unpack_from('<I', data, off)
    out = []
    p = off + 4
    for _ in range(n):
        start, sz, rva = struct.unpack_from('<QII', data, p)
        out.append((start, sz, rva))
        p += 16
    return out

def read_mem(data, ranges, va, size):
    for start, sz, frva in ranges:
        if start <= va < start + sz:
            take = min(size, start + sz - va)
            return data[frva + (va - start): frva + (va - start) + take]
    return b''

def pe_text(path):
    import pefile
    pe = pefile.PE(path, fast_load=True)
    ib = pe.OPTIONAL_HEADER.ImageBase
    for s in pe.sections:
        if s.Name.rstrip(b'\0') == b'.text':
            raw = open(path, 'rb').read()
            return (ib + s.VirtualAddress, s.Misc_VirtualSize,
                    raw[s.PointerToRawData:s.PointerToRawData + s.SizeOfRawData])
    raise SystemExit('.text не найден')

def main():
    if len(sys.argv) < 3:
        print(__doc__); return 2
    dmp, exe = sys.argv[1], sys.argv[2]
    log = sys.argv[3] if len(sys.argv) > 3 else None
    data, (kind, moff) = read_minidump_text(dmp)
    ranges = mem64_list(data, moff) if kind == '64' else mem5_list(data, moff)
    va, tsz, tbytes = pe_text(exe)
    print(f'.text: VA={va:#x} size={tsz:#x}; дамп: {len(ranges)} диапазонов')
    diffs = []
    CH = 4096
    for i in range(0, tsz, CH):
        file_chunk = tbytes[i:i+CH]
        mem = read_mem(data, ranges, va + i, len(file_chunk))
        if mem == file_chunk:
            continue
        for k in range(len(file_chunk)):
            if k >= len(mem) or file_chunk[k] != mem[k]:
                diffs.append(i + k)
    # группировка подряд идущих
    groups = []
    for r in diffs:
        if groups and r - groups[-1][1] <= 4:
            groups[-1][1] = r
        else:
            groups.append([r, r])
    expected = 0
    unexpected = []
    for g0, g1 in groups:
        off0 = g0 - (g0 & 0xFFFFFFFF) # noqa
        rva = g0
        f = tbytes[g0:min(g1, g0+8) + 1]
        m = read_mem(data, ranges, va + g0, min(g1 - g0 + 8, 16))
        cls = '?'
        if f[0] in (0x0F,) and len(f) >= 2 and f[1] == 0xA2 and m[0] == 0xE9:
            cls = 'E9-латка CPUID (ожидаемо)'
        elif f[0] == 0xF3 and f[1] == 0x0F and m[0] == 0xE9:
            cls = 'E9-латка TZCNT/LZCNT (ожидаемо)'
        elif m[0] == 0x0F and m[1] == 0x0B:
            cls = 'ud2-патч (ожидаемо)'
        elif f[0] == 0x0F and f[1] == 0xA2 and m[0] == 0x0F and m[1] == 0x0B:
            cls = 'ud2-патч CPUID (ожидаемо)'
        if cls.startswith('ожидаемо') or 'E9-латка' in cls or 'ud2' in cls:
            expected += 1
        else:
            unexpected.append((rva, f.hex(), m.hex()))
        print(f'  {rva:#010x}: файл={f.hex()} память={m[:8].hex()}… {cls}')
    print(f'\nитого: {len(groups)} расхождений; {expected} ожидаемых латок, '
          f'{len(unexpected)} НЕОЖИДАННЫХ')
    for rva, f, m in unexpected[:20]:
        print(f'  !! {rva:#x}: файл={f} память={m}')
    return 0 if not unexpected else 1

if __name__ == '__main__':
    sys.exit(main())
