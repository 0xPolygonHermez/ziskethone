// runtime.cpp — freestanding C/C++ runtime for the cpp-guest ZisK build.
//
// This is the self-contained (no-libziskos) variant: the guest links ONLY
// against this object + the cross toolchain's libgcc-free objects (the
// toolchain's libgcc/libstdc++ are built for rv64imac — the compressed 'c'
// extension ZisK does not run), so we must supply everything libc/libgcc/
// libstdc++ would normally provide and that the guest actually references:
//
//   * the bump allocator backing malloc/realloc/free and operator new,
//   * strlen/strcmp (the mem* family — memcpy/memmove/memset/memcmp — is the ZisK
//     memory ABI's DMA ops in zkvm_mem.s),
//   * the libgcc integer builtins the compiler emits calls to
//     (__bswap{di,si}2, __clzdi2),
//   * loud `halt()` + abort() that stop the emulator,
//   * no-op libc stdio/env stubs (fprintf/getenv/… + _impure_ptr) so the
//     guest's debug-logging sites link without being individually #ifdef'd,
//   * the libstdc++/__cxa ABI symbols the STL pulls in, including the
//     integer-only std::__detail::_Prime_rehash_policy.
//
// Everything here is the minimal set the current builds reference (audited
// across the zevm/evmone backends, the SW-secp variant, and the selftest ELFs
// via nm on the linked ELFs); a new reference shows up as a clear undefined-
// symbol link error — add its stub here. Nothing here may perform
// non-deterministic work — the few trapping stubs must never execute during a
// valid run.

#include <cstddef>
#include <cstdint>
#include <new>
#include <unordered_map>   // declares std::__detail::_Prime_rehash_policy
#include <utility>

#include <zeg/bswap.hpp>   // zeg::bswap64 — the shared byte-swap implementation
#include <zeg/zisk_io.hpp> // uart_puts: say why the guest stopped

extern "C" {

// Linker-script symbols bounding the heap region (see zisk.ld).
extern char _heap_bottom;
extern char _heap_top;

// Address of _heap_top, as a word in .rodata (_start.s). The heap ends at the end of
// RAM, 0x1_4000_0000, beyond the 2 GiB that -mcmodel=medany reaches from the code, so
// code must not take &_heap_top itself (the link fails with a truncated relocation):
// it reads this word. Static initialisers may still name &_heap_top, since those are
// absolute 64-bit data relocations.
extern char *const zeg_heap_top;

// Abnormal termination (abort / fatal / unreachable stubs). Unlike a clean
// program exit (handled in _start.s via `ecall a7=93`), an abort must FAIL the
// run — there is no "exit with error" syscall on ZisK. So, mirroring _start.s's
// dispatch on marchid == ARCH_ID_ZISK (0xFFFEEEE, true on ziskemu and real ZisK):
//   * pure ZisK  -> execute an illegal `unimp` instruction, trapping the VM /
//                   making proof generation fail (a real abort, not a silent stop);
//   * plain QEMU -> write the magic value to the QEMU exit address.
//
// Exported (zeg_zisk_halt) so stdcxx_stubs.cpp shares this single definition.
extern "C" [[noreturn]] void zeg_zisk_halt() {
    unsigned long marchid;
    asm volatile("csrr %0, marchid" : "=r"(marchid));
    if (marchid == 0xFFFEEEEUL) {
        asm volatile("unimp");                                      // illegal instruction -> trap
    } else {
        *reinterpret_cast<volatile unsigned int *>(0x100000) = 0x5555;  // QEMU exit
    }
    for (;;) {}
}
[[noreturn]] static void halt() { zeg_zisk_halt(); }

// ===========================================================================
// Bump allocator. Single-shot execution: free() is a no-op. ~2 GB heap.
// (No calloc: nothing links it.) malloc'd memory is NOT guaranteed zero: the
// main heap grows into space the per-tx arena already used and reset, so
// callers must initialise what they read. Only memory taken before the first
// transaction (nothing has been reset yet) is still ZisK's fresh zero RAM.
// ===========================================================================
static char *g_next = nullptr;

// Per-transaction arena (zeg/tx_arena.hpp): [g_tx_low, _heap_top), growing
// down toward g_next. Also the main heap's limit, so malloc's check stays a
// single compare.
static char *g_tx_low = &_heap_top;
#if defined(ZEG_HEAP_STATS)
static char *g_tx_min = &_heap_top;   // lowest g_tx_low seen (heap_stats.hpp)
#endif

// memcpy is the ZisK memory ABI's (zkvm_mem.s, one DMA op);
// declare it so realloc can use it. -fno-builtin (see zisk/CMakeLists.txt) keeps
// this an out-of-line call to that symbol rather than an inlined byte loop.
void *memcpy(void *dst, const void *src, size_t n);

// Out of memory: the main heap (growing up) met the per-tx arena (growing
// down). Say which side asked, so a block that fails this way is told apart
// from a guest bug, then stop.
[[noreturn]] static void out_of_memory(const char *who) {
    zeg::zisk::uart_puts("guest: out of memory (");
    zeg::zisk::uart_puts(who);
    zeg::zisk::uart_puts(")\n");
    halt();
}

static inline char *heap_alloc(size_t size) {
    if (!g_next) g_next = &_heap_bottom;
    size = (size + 15) & ~size_t(15);            // 16-byte align (max_align_t)
    char *p = g_next;
    if (p + size > g_tx_low) out_of_memory("heap");
    g_next += size;
    return p;
}

extern "C" void *zeg_tx_arena_alloc(size_t size) noexcept {
    if (!g_next) g_next = &_heap_bottom;
    size = (size + 15) & ~size_t(15);
    if (size > static_cast<size_t>(g_tx_low - g_next)) out_of_memory("tx arena");
    g_tx_low -= size;
#if defined(ZEG_HEAP_STATS)
    if (g_tx_low < g_tx_min) g_tx_min = g_tx_low;
#endif
    return g_tx_low;
}

extern "C" void zeg_tx_arena_reset() noexcept { g_tx_low = zeg_heap_top; }

#if defined(ZEG_HEAP_STATS)
// zeg/heap_stats.hpp: main heap in use, deepest tx arena so far, and the gap
// left between them now.
extern "C" void zeg_heap_stats(size_t *used, size_t *tx_peak, size_t *free_bytes) noexcept {
    char *next = g_next ? g_next : &_heap_bottom;
    *used = static_cast<size_t>(next - &_heap_bottom);
    *tx_peak = static_cast<size_t>(zeg_heap_top - g_tx_min);
    *free_bytes = static_cast<size_t>(g_tx_low - next);
}
#endif

void *malloc(size_t size) { return heap_alloc(size); }
void  free(void *) {}

// Bump-allocator realloc: allocate fresh and copy the *requested* new size
// worth (we don't track old sizes; callers only read the bytes they wrote).
void *realloc(void *ptr, size_t size) {
    if (!ptr) return heap_alloc(size);
    char *p = heap_alloc(size);
    // Copy the old block up to the new size via the DMA-accelerated memcpy. Safe
    // because the heap is one contiguous region and old blocks stay mapped (the
    // source range ends below p + size <= g_tx_low, and the DMA memcpy handles
    // the overlap when ptr was the last block). Bytes past the old allocation
    // are unspecified (possibly reused arena memory): callers only read what
    // they wrote, and evmone's Memory::grow zeroes its new part itself.
    memcpy(p, ptr, size);
    return p;
}

void *aligned_alloc(size_t alignment, size_t size) {
    if (!g_next) g_next = &_heap_bottom;
    uintptr_t cur = reinterpret_cast<uintptr_t>(g_next);
    uintptr_t aligned = (cur + (alignment - 1)) & ~(uintptr_t)(alignment - 1);
    g_next = reinterpret_cast<char *>(aligned);
    return heap_alloc(size);
}

// ===========================================================================
// Freestanding str* (no libc). The mem* family (memcpy/memmove/memset/memcmp)
// is the ZisK memory ABI (zkvm_mem.h), one DMA op per call instead of a byte loop.
// Only strlen/strcmp stay here — there are no DMA str* operations.
// ===========================================================================
size_t strlen(const char *s) { size_t n = 0; while (s[n]) ++n; return n; }

int strcmp(const char *a, const char *b) {
    while (*a && (*a == *b)) { ++a; ++b; }
    return (int)(unsigned char)*a - (int)(unsigned char)*b;
}

// ===========================================================================
// libgcc integer builtins (rv64ima has no Zbb, so the compiler emits libcalls
// for byte-swap / count-leading-zero idioms it doesn't inline).
// ===========================================================================

// The implementation is the shared zeg::bswap64 (zeg/bswap.hpp); zevm uses that
// inline directly and never routes through this symbol.
uint64_t __bswapdi2(uint64_t x) { return zeg::bswap64(x); }

uint32_t __bswapsi2(uint32_t x) {
    return (x >> 24) | ((x >> 8) & 0xFF00u) | ((x << 8) & 0xFF0000u) | (x << 24);
}

int __clzdi2(uint64_t x) {          // x != 0 (undefined for 0, per libgcc)
    // Binary search instead of a shift loop: 6 mask-tests (~25 steps) flat,
    // where the loop cost grew with the leading-zero count — up to ~190 steps
    // for small values, the common case.
    int n = 0;
    if (!(x & 0xFFFFFFFF00000000ull)) { n += 32; x <<= 32; }
    if (!(x & 0xFFFF000000000000ull)) { n += 16; x <<= 16; }
    if (!(x & 0xFF00000000000000ull)) { n += 8;  x <<= 8; }
    if (!(x & 0xF000000000000000ull)) { n += 4;  x <<= 4; }
    if (!(x & 0xC000000000000000ull)) { n += 2;  x <<= 2; }
    if (!(x & 0x8000000000000000ull)) { n += 1; }
    return n;
}

// ===========================================================================
// Forbidden / abnormal terminations: trap loudly.
// ===========================================================================
void abort() { halt(); }

// ===========================================================================
// No-op libc stdio / env stubs, so the guest's remaining diagnostics
// (std::fprintf(stderr, …) before a fatal, and anything libc/libstdc++
// references) link. The ZEG_* debug switches don't depend on getenv here:
// zeg::debug_env is a constant null under ZEG_ZISK, so they are compiled out
// (zeg/debug_env.hpp). stderr/stdout expand to (_impure_ptr->_stdXXX), so
// provide a dummy _impure_ptr too.
// ===========================================================================
// Layout-compatible enough: newlib's `stderr` macro reads _impure_ptr->_stderr,
// but our stub printf-family ignores the FILE* argument, so any readable
// pointer works. Point _impure_ptr at a zeroed block big enough to cover the
// _stdin/_stdout/_stderr slots near the struct head.
static void *g_impure_storage[64];
void *_impure_ptr = g_impure_storage;

int   fprintf(void *, const char *, ...)     { return 0; }
int   fputc(int c, void *)                   { return c; }
size_t fwrite(const void *, size_t sz, size_t n, void *) { return n; }
char *getenv(const char *)                   { return nullptr; }
int   atoi(const char *)                     { return 0; }

} // extern "C"

// ===========================================================================
// C++ ABI / libstdc++ stubs.
// ===========================================================================
extern "C" {
int  __cxa_atexit(void (*)(void *), void *, void *)  { return 0; }
// Non-reentrant single-thread guards for function-local statics.
int  __cxa_guard_acquire(uint64_t *g) { return !*reinterpret_cast<char *>(g); }
void __cxa_guard_release(uint64_t *g) { *reinterpret_cast<char *>(g) = 1; }
} // extern "C"

namespace std {
// Throw helpers: in a freestanding -fno-exceptions build these are reached only
// on a real error (OOB, bad_alloc); stop loudly rather than UB. Only the ones
// the current builds instantiate are stubbed — a new STL use surfaces as an
// undefined __throw_* at link time; add it here.
void __throw_length_error(const char *) { halt(); }
void __throw_bad_alloc()                { halt(); }
void __throw_bad_array_new_length()     { halt(); }
void terminate() noexcept               { halt(); }
// std::nothrow object referenced by nothrow new.
const nothrow_t nothrow{};
} // namespace std

// __dso_handle: address used by __cxa_atexit registrations. Never dereferenced.
extern "C" { void *__dso_handle = nullptr; }

// operator new/delete wired to the bump allocator. Kept as the complete
// replaceable family (several variants are referenced; the rest are one-line
// companions that keep the ABI surface coherent).
void *operator new(size_t n)                      { return malloc(n); }
void *operator new[](size_t n)                    { return malloc(n); }
void *operator new(size_t n, std::align_val_t a)  { return aligned_alloc(static_cast<size_t>(a), n); }
void *operator new[](size_t n, std::align_val_t a){ return aligned_alloc(static_cast<size_t>(a), n); }
void *operator new(size_t n, const std::nothrow_t&) noexcept   { return malloc(n); }
void *operator new[](size_t n, const std::nothrow_t&) noexcept { return malloc(n); }
void  operator delete(void *) noexcept            {}
void  operator delete[](void *) noexcept          {}
void  operator delete(void *, size_t) noexcept    {}
void  operator delete[](void *, size_t) noexcept  {}
void  operator delete(void *, std::align_val_t) noexcept   {}
void  operator delete[](void *, std::align_val_t) noexcept {}
void  operator delete(void *, size_t, std::align_val_t) noexcept   {}
void  operator delete[](void *, size_t, std::align_val_t) noexcept {}

// ===========================================================================
// std::unordered_map prime rehash policy, integer-only (the libstdc++ default
// uses float load-factor math). Bucket counts only affect hash distribution
// (correctness is independent), so a simple next-prime stepping over a fixed
// table + odd-number primality fallback is sufficient.
// ===========================================================================
namespace {
bool is_prime(std::size_t n) {
    if (n < 2) return false;
    if (n % 2 == 0) return n == 2;
    for (std::size_t i = 3; i * i <= n; i += 2) if (n % i == 0) return false;
    return true;
}
std::size_t next_prime(std::size_t n) {
    static const std::size_t kSmall[] = {
        2, 5, 11, 23, 47, 97, 197, 397, 797, 1597, 3203, 6421, 12853,
        25717, 51437, 102877, 205759, 411527, 823117, 1646237, 3292489,
        6584983, 13169977, 26339969, 52679969, 105359939, 210719881};
    for (std::size_t p : kSmall) if (p >= n) return p;
    std::size_t c = n | 1;
    while (!is_prime(c)) c += 2;
    return c;
}
} // namespace

namespace std::__detail {

std::size_t _Prime_rehash_policy::_M_next_bkt(std::size_t __n) const noexcept {
    const std::size_t __b = next_prime(__n < 2 ? 2 : __n);
    _M_next_resize = __b;                          // grow when element count reaches bucket count (lf<=1)
    return __b;
}

std::pair<bool, std::size_t>
_Prime_rehash_policy::_M_need_rehash(std::size_t __n_bkt, std::size_t __n_elt,
                                     std::size_t __n_ins) const noexcept {
    if (__n_elt + __n_ins > _M_next_resize) {
        std::size_t __min = __n_elt + __n_ins;     // / max_load_factor (>=1 here)
        if (__min >= __n_bkt) {
            std::size_t __want = __min + 1;
            if (__n_bkt * 2 > __want) __want = __n_bkt * 2;
            return {true, _M_next_bkt(__want)};     // updates _M_next_resize
        }
        _M_next_resize = __n_bkt;
        return {false, 0};
    }
    return {false, 0};
}

} // namespace std::__detail
