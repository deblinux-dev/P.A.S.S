/* B-2037: полная сверка эмуляции PCMPESTRI/PCMPESTRM/PCMPISTRI/PCMPISTRM
 * со скалярной эталонной реализацией по SDM (Vol.2A, 4.6).
 * Эталон написан независимо от emu.c:string_op.
 * Под PASS интринсики идут через string_op; скалярная часть — нативно.
 * Любое расхождение = bug эмуляции (номер imm8 + операнды печатаются). */
#include <intrin.h>
#include "pcmp_sw.h"
#include <stdio.h>
#include <string.h>

/* ── эталон ── */
typedef struct { int ecx; unsigned short mask; int cf; int zf; int sf; } refres_t;

static int elem(const unsigned char *p, int i, int sz) {
    return (sz == 1) ? p[i] : (p[2*i] | (p[2*i+1] << 8));
}
static int elem_s(const unsigned char *p, int i, int sz, int sgn) {
    int v = elem(p, i, sz);
    if (!sgn) return v;
    return (sz == 2) ? (short)v : (signed char)v;
}

static refres_t ref(const unsigned char *A, const unsigned char *B,
                    unsigned imm, int len1, int len2 /* =ne cap applied*/,
                    int is_estr, int abs1, int abs2)
{
    refres_t r; r.ecx = -1; r.mask = 0; r.cf = 0; r.zf = 0; r.sf = 0;
    int sz = (imm & 1) ? 2 : 1;
    int ne = 16 / sz;
    int sgn = (imm >> 1) & 1;
    int agg = (imm >> 2) & 3;
    int pol = (imm >> 4) & 3;
    int msb = (imm >> 6) & 1;
    int v1[16], v2[16];
    for (int i = 0; i < ne; i++) { v1[i] = i < len1; v2[i] = i < len2; }

    int BR[16][16];
    for (int j = 0; j < ne; j++) for (int i = 0; i < ne; i++) {
        int res;
        if (agg == 0) {                       /* equal any */
            res = (v1[i] && v2[j]) ? (elem(B,j,sz) == elem(A,i,sz)) : 0;
        } else if (agg == 1) {                /* ranges */
            if (!(v1[i] && v2[j])) res = 0;
            else {
                int x = elem_s(B, j, sz, sgn);
                int y = elem_s(A, i, sz, sgn);
                res = (i & 1) ? (x <= y) : (x >= y);
            }
        } else if (agg == 2) {                /* equal each */
            if (!v1[i] && !v2[j]) res = 1;
            else if (v1[i] && v2[j]) res = (elem(B,j,sz) == elem(A,i,sz));
            else res = 0;
        } else {                              /* equal ordered */
            if (!v1[i]) res = 1;
            else if (!v2[j]) res = 0;
            else res = (elem(B,j,sz) == elem(A,i,sz));
        }
        BR[j][i] = res;
    }

    int R1[16];
    for (int k = 0; k < ne; k++) R1[k] = 0;
    if (agg == 0) {
        for (int j = 0; j < ne; j++) {
            int acc = 0;
            for (int i = 0; i < ne; i++) acc |= BR[j][i];
            R1[j] = acc;
        }
    } else if (agg == 1) {
        for (int j = 0; j < ne; j++) {
            int acc = 0;
            for (int k = 0; k + 1 < ne; k += 2)
                acc |= (BR[j][k] && BR[j][k+1]);
            R1[j] = acc;
        }
    } else if (agg == 2) {
        for (int i = 0; i < ne; i++) R1[i] = BR[i][i];
    } else {
        for (int j = 0; j < ne; j++) {
            int acc = 1;
            for (int i = 0; i + j < ne; i++) acc &= BR[j+i][i];
            R1[j] = acc;
        }
    }

    int R2[16];
    for (int i = 0; i < ne; i++) {
        if (pol == 0) R2[i] = R1[i];
        else if (pol == 1) R2[i] = !R1[i];
        else if (pol == 2) R2[i] = R1[i] && v2[i];
        else R2[i] = v2[i] ? !R1[i] : R1[i];
    }

    if (!msb) {
        r.mask = 0;
        for (int i = 0; i < ne; i++) if (R2[i]) r.mask |= (1u << i);
    } else {
        r.mask = 0;
        for (int i = 0; i < ne; i++) {
            unsigned short e = R2[i] ? ((sz == 1) ? 0xFF : 0xFFFF) : 0;
            r.mask |= (unsigned short)(e << (sz == 1 ? i : 2*i));
            /* для word маска 8 полей — уже покрыто сдвигом 2*i; старшие
             * биты 8..15 останутся 0 при ne=8 */
        }
        if (sz == 2) { /* word: каждое поле 16 бит, 8 полей — упаковка в 128 бит не влезает в unsigned short!
                          для word+msb=1 использую только факт совпадения полей через ecx ниже */
        }
    }
    int idx = -1;
    if (!msb) {
        for (int i = 0; i < ne; i++) if (R2[i]) { idx = i; break; }
    } else {
        for (int i = ne - 1; i >= 0; i--) if (R2[i]) { idx = i; break; }
    }
    r.ecx = (idx < 0) ? ne : idx;
    r.cf = (idx >= 0) ? 1 : 0;
    if (is_estr) {
        r.zf = (abs2 < (unsigned)ne) ? 1 : 0;
        r.sf = (abs1 < (unsigned)ne) ? 1 : 0;
    } else {
        r.zf = (len2 < ne) ? 1 : 0;
        r.sf = (len1 < ne) ? 1 : 0;
    }
    return r;
}

/* сличение ECX: интринсики возвращают ecx (или mask); флаги через
 * _mm_cmpestra недоступны — проверяем только данные (ecx/mask). */
static int fails = 0, total = 0;

static void chk_stri(const char *tag, unsigned char *A, unsigned char *B,
                     unsigned imm, int len1, int len2, int is_estr,
                     int abs1, int abs2, int got_ecx)
{
    total++;
    refres_t r = ref(A, B, imm, len1, len2, is_estr, abs1, abs2);
    if (got_ecx != r.ecx) {
        if (fails < 25) {
            printf("MISMATCH %s imm=%02x len1=%d len2=%d: got=%d want=%d\n",
                   tag, imm, len1, len2, got_ecx, r.ecx);
            printf("  A="); for (int i = 0; i < 16; i++) printf("%02x", A[i]);
            printf("\n  B="); for (int i = 0; i < 16; i++) printf("%02x", B[i]);
            printf("\n");
        }
        fails++;
    }
}

static unsigned short got_mask(const __m128i m, int sz, int msb) {
    /* вынуть XMM0-маску в unsigned short по правилам: msb=0 → биты IntRes2;
       msb=1 → элементы FF/FFFF: для word не влезает — сверяем 16-битно */
    unsigned short lo = (unsigned short)_mm_cvtsi128_si32(m);
    return lo;
}

static void run_estr(unsigned char *A, unsigned char *B, int l1, int l2, int abs1_, int abs2_)
{
    __m128i a = _mm_loadu_si128((const __m128i*)A);
    __m128i b = _mm_loadu_si128((const __m128i*)B);
    for (unsigned imm = 0; imm < 256; imm++) {
        int sz = (imm & 1) ? 2 : 1;
        int ne = 16 / sz;
        int cl1 = (l1 > ne) ? ne : l1;
        int cl2 = (l2 > ne) ? ne : l2;
        int got = mm_cmpestri_sw(a, cl1, b, cl2, imm);
        chk_stri("estri", A, B, imm, cl1, cl2, 1, (unsigned)abs1_, (unsigned)abs2_, got);
        __m128i m = mm_cmpestrm_sw(a, cl1, b, cl2, imm);
        /* маску сверяем только для msb=0 (bit-mask) и word/msb=1 игнорируем
           (128-битное представление); msb=1 byte: байты FF */
        int msb = (imm >> 6) & 1;
        if (!msb) {
            unsigned short g = (unsigned short)_mm_cvtsi128_si32(m) & (sz == 1 ? 0xFFFF : 0x00FF);
            refres_t r = ref(A, B, imm, cl1, cl2, 1, (unsigned)abs1_, (unsigned)abs2_);
            unsigned short want = r.mask & (sz == 1 ? 0xFFFF : 0x00FF);
            total++;
            if (g != want) {
                if (fails < 25) printf("MISMATCH estrm imm=%02x l1=%d l2=%d: got=%04x want=%04x\n", imm, cl1, cl2, g, want);
                fails++;
            }
        }
    }
    (void)abs2_;
}

static void run_istr(unsigned char *A, unsigned char *B)
{
    __m128i a = _mm_loadu_si128((const __m128i*)A);
    __m128i b = _mm_loadu_si128((const __m128i*)B);
    /* длины эталона: до первого NUL */
    int sz = 1; /* imm меняется в цикле; для длины используется ТЕКУЩИЙ sz!
                   чтобы эталон совпал, пересчитаем длину внутри сравнения по imm */
    for (unsigned imm = 0; imm < 256; imm++) {
        int szw = (imm & 1) ? 2 : 1;
        int ne = 16 / szw;
        int l1 = ne, l2 = ne;
        for (int i = 0; i < ne; i++) { int e = elem(A, i, szw); if (e == 0) { l1 = i; break; } }
        for (int j = 0; j < ne; j++) { int e = elem(B, j, szw); if (e == 0) { l2 = j; break; } }
        int got = mm_cmpistri_sw(a, b, imm);
        chk_stri("istri", A, B, imm, l1, l2, 0, 0, 0, got);
        int msb = (imm >> 6) & 1;
        if (!msb) {
            __m128i m = mm_cmpistrm_sw(a, b, imm);
            unsigned short g = (unsigned short)_mm_cvtsi128_si32(m) & (szw == 1 ? 0xFFFF : 0x00FF);
            refres_t r = ref(A, B, imm, l1, l2, 0, 0, 0);
            unsigned short want = r.mask & (szw == 1 ? 0xFFFF : 0x00FF);
            total++;
            if (g != want) {
                if (fails < 25) printf("MISMATCH istrm imm=%02x: got=%04x want=%04x\n", imm, g, want);
                fails++;
            }
        }
    }
    (void)sz;
}

int main(void) {
    unsigned char A[16], B[16];
    /* набор операндных пар */
    for (int t = 0; t < 24; t++) {
        for (int i = 0; i < 16; i++) {
            A[i] = (unsigned char)((i * 37 + t * 11 + (i == t ? 0x80 : 0)) & 0xFF);
            B[i] = (unsigned char)((i * 53 + t * 29 + (i == 15 - t ? 0x7F : 0)) & 0xFF);
        }
        unsigned char *ap = A, *bp = B;
        if (t == 5) { memcpy(B, A, 16); bp = ap; }           /* равные */
        if (t == 6) { memset(A, 0, 16); }                     /* пустая A */
        if (t == 7) { memset(B, 0, 16); }                     /* пустая B */
        if (t == 8) { memset(A, 0xAA, 16); memset(B, 0xAA, 16); } /* без NUL равные */
        if (t == 9) { A[3] = 0; B[3] = 0; }                   /* NUL посреди */
        if (t == 10) { A[0] = 0; B[7] = 0; }
        if (t == 11) { for (int i = 0; i < 16; i++) B[i] = A[i] ? A[i] : 1; } /* диапазоны */
        if (t == 12) { for (int i = 0; i < 16; i++) { A[i] = (unsigned char)('a' + i); B[i] = (unsigned char)('A' + i); } }

        /* PCMPESTRI/STRM: явные длины — прогон набора длин */
        int lens[5] = {0, 1, 4, 15, 16};
        for (int li = 0; li < 5; li++) for (int lj = 0; lj < 5; lj++)
            run_estr(ap, bp, lens[li], lens[lj], lens[li], lens[lj]);

        /* PCMPISTRI/STRM: неявные NUL-длины */
        run_istr(ap, bp);
    }
    printf("PCMP-TEST: total=%d fails=%d\n", total, fails);
    return fails ? 1 : 0;
}


