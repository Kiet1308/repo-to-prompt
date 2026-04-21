#ifndef _WIN32
#error "This file targets Windows x64 only."
#endif

#if defined(__GNUC__) || defined(__clang__)
#pragma GCC optimize("O3,unroll-loops")
#pragma GCC target("avx2,bmi,bmi2,lzcnt,popcnt")
#endif

#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#include <immintrin.h>

#include <algorithm>
#include <atomic>
#include <charconv>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <cwchar>
#include <memory>
#include <string>
#include <thread>
#include <type_traits>
#include <vector>

// r2p_ultra_v10.cpp
//
// v10 practical-max hybrid:
//  - Per-thread metadata arenas
//  - Batch directory stealing for lower scheduler contention
//  - Lock-free handoff for ordered writer using atomic::wait/notify
//  - Per-worker LFH heaps for payloads
//  - Direct-small-file path, buffered-medium path, streamed-large-file path
//  - Header auto-omits giant file list for large repos
//  - Collision-safe ext/lang tables
//  - Correctness first where earlier "zenith" style versions regressed

// ================================================================
// Constants
// ================================================================

static constexpr size_t PROBE_BYTES                = 8192;
static constexpr size_t WORK_CHUNK                 = 8;
static constexpr size_t DIR_POP_BATCH              = 16;
static constexpr size_t DIR_PUSH_BATCH             = 128;
static constexpr size_t WRITE_BUFFER_LIMIT         = 8 * 1024 * 1024;
static constexpr size_t SMALL_WRITE_COALESCE_LIMIT = 64 * 1024;
static constexpr size_t STREAM_IO_CHUNK            = 4 * 1024 * 1024;
static constexpr size_t DEFAULT_STREAM_LARGE_MB    = 8;
static constexpr size_t VM_ALLOC_THRESHOLD         = 1 * 1024 * 1024;
static constexpr int    HOT_SPIN_LIMIT             = 64;
static constexpr char   FENCE[]                    = "~~~~~~~~~~~~~~~~";
static constexpr size_t FENCE_LEN                  = sizeof(FENCE) - 1;

// ================================================================
// Helpers
// ================================================================

static size_t align_up_size(size_t v, size_t a) {
    return (v + (a - 1)) & ~(a - 1);
}

static void trim_trailing_separators_preserve_root(std::wstring& p) {
    while (p.size() > 1) {
        wchar_t c = p.back();
        if (c != L'\\' && c != L'/') break;

        if (p.size() == 3 && p[1] == L':' && (p[2] == L'\\' || p[2] == L'/'))
            break;

        if (p.size() >= 2 && p[0] == L'\\' && p[1] == L'\\') {
            size_t slash_count = 0;
            for (wchar_t ch : p) {
                if (ch == L'\\' || ch == L'/') ++slash_count;
            }
            if (slash_count <= 3) break;
        }

        p.pop_back();
    }
}

static void normalize_slashes(std::string& s) {
    for (char& c : s) if (c == '\\') c = '/';
}

static std::string wstring_to_utf8(const wchar_t* ws, size_t wlen) {
    if (wlen == 0) return {};
    int need = WideCharToMultiByte(CP_UTF8, 0, ws, static_cast<int>(wlen), nullptr, 0, nullptr, nullptr);
    if (need <= 0) return {};
    std::string out(static_cast<size_t>(need), '\0');
    WideCharToMultiByte(CP_UTF8, 0, ws, static_cast<int>(wlen), out.data(), need, nullptr, nullptr);
    return out;
}

static bool wstr_to_utf8_fast(const wchar_t* ws, size_t wlen, char* out, size_t out_cap, size_t& out_len) {
    out_len = 0;

    bool ascii = true;
    size_t i = 0;
#ifdef __AVX2__
    const __m256i high = _mm256_set1_epi16(static_cast<short>(0xFF80));
    size_t fast_end = (wlen >= 16) ? (wlen - 15) : 0;
    for (; i < fast_end; i += 16) {
        __m256i v = _mm256_loadu_si256(reinterpret_cast<const __m256i*>(ws + i));
        if (!_mm256_testz_si256(v, high)) {
            ascii = false;
            break;
        }
        __m128i lo = _mm256_castsi256_si128(v);
        __m128i hi = _mm256_extracti128_si256(v, 1);
        __m128i packed = _mm_packus_epi16(lo, hi);
        _mm_storeu_si128(reinterpret_cast<__m128i*>(out + i), packed);
    }
#endif
    if (ascii) {
        for (; i < wlen; ++i) {
            if (ws[i] > 127) {
                ascii = false;
                break;
            }
            out[i] = static_cast<char>(ws[i]);
        }
        if (ascii) {
            if (wlen > out_cap) return false;
            out_len = wlen;
            return true;
        }
    }

    int n = WideCharToMultiByte(CP_UTF8, 0, ws, static_cast<int>(wlen), out, static_cast<int>(out_cap), nullptr, nullptr);
    if (n <= 0) return false;
    out_len = static_cast<size_t>(n);
    return true;
}

static bool equals_ignore_case_ascii(const wchar_t* a, const char* b_lower) {
    while (*a && *b_lower) {
        wchar_t c = *a;
        if (c >= L'A' && c <= L'Z') c |= 0x20;
        if (c != static_cast<wchar_t>(*b_lower)) return false;
        ++a;
        ++b_lower;
    }
    return *a == L'\0' && *b_lower == '\0';
}

static void ascii_lower_inplace(char* s, size_t len) {
    for (size_t i = 0; i < len; ++i) {
        unsigned char c = static_cast<unsigned char>(s[i]);
        if (c >= 'A' && c <= 'Z') s[i] = static_cast<char>(c | 0x20);
    }
}

// ================================================================
// Native sync
// ================================================================

struct FastMutex {
    SRWLOCK lock = SRWLOCK_INIT;
    void acquire() { AcquireSRWLockExclusive(&lock); }
    void release() { ReleaseSRWLockExclusive(&lock); }
};

struct FastCondVar {
    CONDITION_VARIABLE cv = CONDITION_VARIABLE_INIT;
    void wait(FastMutex& mtx) { SleepConditionVariableSRW(&cv, &mtx.lock, INFINITE, 0); }
    void notify_one() { WakeConditionVariable(&cv); }
    void notify_all() { WakeAllConditionVariable(&cv); }
};

struct MutexGuard {
    FastMutex& m;
    explicit MutexGuard(FastMutex& m_) : m(m_) { m.acquire(); }
    ~MutexGuard() { m.release(); }
};

// ================================================================
// Private heaps / payload allocation
// ================================================================

static HANDLE create_private_lfh_heap() {
    HANDLE h = HeapCreate(0, 0, 0);
    if (!h) return nullptr;
    ULONG mode = 2;
    HeapSetInformation(h, HeapCompatibilityInformation, &mode, sizeof(mode));
    return h;
}

static char* heap_alloc_or_abort(HANDLE heap, size_t n) {
    if (n == 0) n = 1;
    void* p = HeapAlloc(heap, 0, n);
    if (!p) std::abort();
    return static_cast<char*>(p);
}

static void heap_free(HANDLE heap, void* p) {
    if (p) HeapFree(heap, 0, p);
}

enum AllocKind : uint8_t {
    ALLOC_NONE = 0,
    ALLOC_HEAP = 1,
    ALLOC_VM   = 2
};

static char* payload_alloc_or_abort(HANDLE heap, size_t n, AllocKind& kind) {
    if (n >= VM_ALLOC_THRESHOLD) {
        void* p = VirtualAlloc(nullptr, align_up_size(n, 64 * 1024), MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        if (!p) std::abort();
        kind = ALLOC_VM;
        return static_cast<char*>(p);
    }
    kind = ALLOC_HEAP;
    return heap_alloc_or_abort(heap, n);
}

static void payload_free(HANDLE heap, void* p, AllocKind kind) {
    if (!p) return;
    if (kind == ALLOC_VM) VirtualFree(p, 0, MEM_RELEASE);
    else if (kind == ALLOC_HEAP) heap_free(heap, p);
}

// ================================================================
// Enumeration arenas
// ================================================================

struct ArenaBlock {
    void* ptr = nullptr;
    size_t cap = 0;
};

struct Arena {
    std::vector<ArenaBlock> blocks;
    size_t default_block_size = 4ull * 1024ull * 1024ull;
    size_t current_cap = 0;
    size_t offset = 0;

    Arena() { add_block(default_block_size); }
    ~Arena() {
        for (const auto& b : blocks)
            if (b.ptr) VirtualFree(b.ptr, 0, MEM_RELEASE);
    }

    Arena(const Arena&) = delete;
    Arena& operator=(const Arena&) = delete;

    void add_block(size_t min_size) {
        size_t cap = std::max(default_block_size, align_up_size(min_size, 64 * 1024));
        void* p = VirtualAlloc(nullptr, cap, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        if (!p) std::abort();
        blocks.push_back({ p, cap });
        current_cap = cap;
        offset = 0;
    }

    void* alloc_bytes(size_t bytes, size_t align) {
        size_t off = align_up_size(offset, align);
        if (off + bytes > current_cap) {
            add_block(bytes + align);
            off = align_up_size(0, align);
        }
        char* dst = static_cast<char*>(blocks.back().ptr) + off;
        offset = off + bytes;
        return dst;
    }

    char* alloc_char(size_t len) {
        return static_cast<char*>(alloc_bytes(len, 1));
    }

    wchar_t* alloc_wchar(size_t len) {
        return static_cast<wchar_t*>(alloc_bytes(len * sizeof(wchar_t), alignof(wchar_t)));
    }
};

static FastMutex g_arena_mtx;
static std::vector<std::unique_ptr<Arena>> g_arenas;

// ================================================================
// Collision-safe FNV tables
// ================================================================

static constexpr uint32_t FNV_OFFSET = 2166136261u;
static constexpr uint32_t FNV_PRIME  = 16777619u;

static constexpr uint32_t fnv1a_ct(const char* s) {
    uint32_t h = FNV_OFFSET;
    while (*s) {
        h ^= static_cast<uint8_t>(*s++);
        h *= FNV_PRIME;
    }
    return h;
}

static uint32_t fnv1a_rt(const char* s, size_t len) {
    uint32_t h = FNV_OFFSET;
    for (size_t i = 0; i < len; ++i) {
        h ^= static_cast<uint8_t>(s[i]);
        h *= FNV_PRIME;
    }
    return h;
}

struct LangEntry {
    uint32_t hash = 0;
    const char* ext = nullptr;
    const char* lang = nullptr;
};

struct BinEntry {
    uint32_t hash = 0;
    const char* ext = nullptr;
};

static constexpr size_t LANG_BUCKETS = 128;
static constexpr size_t BIN_BUCKETS  = 128;

static LangEntry g_lang_table[LANG_BUCKETS];
static BinEntry  g_bin_table[BIN_BUCKETS];
static bool g_lang_init = false;
static bool g_bin_init  = false;

static void lang_insert(const char* ext, const char* lang) {
    uint32_t h = fnv1a_ct(ext);
    size_t idx = h & (LANG_BUCKETS - 1);
    while (g_lang_table[idx].ext != nullptr)
        idx = (idx + 1) & (LANG_BUCKETS - 1);
    g_lang_table[idx] = { h, ext, lang };
}

static void bin_insert(const char* ext) {
    uint32_t h = fnv1a_ct(ext);
    size_t idx = h & (BIN_BUCKETS - 1);
    while (g_bin_table[idx].ext != nullptr)
        idx = (idx + 1) & (BIN_BUCKETS - 1);
    g_bin_table[idx] = { h, ext };
}

static void init_tables() {
    if (g_lang_init) return;
    g_lang_init = true;
    g_bin_init = true;
    std::memset(g_lang_table, 0, sizeof(g_lang_table));
    std::memset(g_bin_table, 0, sizeof(g_bin_table));

    lang_insert(".c","c");
    lang_insert(".cpp","cpp"); lang_insert(".cc","cpp"); lang_insert(".cxx","cpp");
    lang_insert(".h","cpp"); lang_insert(".hpp","cpp"); lang_insert(".hh","cpp");
    lang_insert(".cs","csharp"); lang_insert(".java","java");
    lang_insert(".js","javascript"); lang_insert(".jsx","javascript"); lang_insert(".mjs","javascript");
    lang_insert(".ts","typescript"); lang_insert(".tsx","typescript");
    lang_insert(".json","json");
    lang_insert(".yml","yaml"); lang_insert(".yaml","yaml");
    lang_insert(".xml","xml");
    lang_insert(".html","html"); lang_insert(".htm","html");
    lang_insert(".css","css"); lang_insert(".scss","scss"); lang_insert(".less","less");
    lang_insert(".md","markdown"); lang_insert(".markdown","markdown");
    lang_insert(".py","python"); lang_insert(".pyw","python");
    lang_insert(".rb","ruby"); lang_insert(".php","php");
    lang_insert(".go","go"); lang_insert(".rs","rust");
    lang_insert(".sh","bash"); lang_insert(".bash","bash"); lang_insert(".zsh","bash");
    lang_insert(".ps1","powershell");
    lang_insert(".bat","bat"); lang_insert(".cmd","bat");
    lang_insert(".ini","ini"); lang_insert(".cfg","ini");
    lang_insert(".toml","toml"); lang_insert(".sql","sql");
    lang_insert(".txt","text"); lang_insert(".log","text");
    lang_insert(".lua","lua"); lang_insert(".r","r");
    lang_insert(".swift","swift");
    lang_insert(".kt","kotlin"); lang_insert(".kts","kotlin");
    lang_insert(".dart","dart"); lang_insert(".scala","scala");
    lang_insert(".zig","zig"); lang_insert(".v","v");
    lang_insert(".nim","nim");
    lang_insert(".ex","elixir"); lang_insert(".exs","elixir");
    lang_insert(".erl","erlang"); lang_insert(".hs","haskell");
    lang_insert(".ml","ocaml");
    lang_insert(".fs","fsharp"); lang_insert(".fsx","fsharp");
    lang_insert(".dockerfile","dockerfile");
    lang_insert(".proto","protobuf"); lang_insert(".cmake","cmake");
    lang_insert(".gradle","gradle"); lang_insert(".tf","hcl");
    lang_insert(".vue","vue"); lang_insert(".svelte","svelte");

    const char* bin_exts[] = {
        ".exe",".dll",".obj",".o",".a",".lib",".so",".dylib",
        ".png",".jpg",".jpeg",".gif",".bmp",".ico",".webp",".tiff",".tif",
        ".mp3",".mp4",".wav",".avi",".mkv",".flac",".ogg",".mov",".wmv",".aac",".m4a",
        ".zip",".tar",".gz",".bz2",".7z",".rar",".xz",".zst",".lz4",".lzma",
        ".pdf",".doc",".docx",".xls",".xlsx",".ppt",".pptx",
        ".woff",".woff2",".ttf",".otf",".eot",
        ".pyc",".pyd",".pyo",".class",".jar",
        ".node",".wasm",
        ".db",".sqlite",".sqlite3",".mdb",".ldb",
        ".bin",".dat",".pak",".bundle",".cache",
        ".rbxl",".rbxm",".rbxlx",".rbxmx",
        ".dds",".ktx",".ktx2",".pvr",".astc",
        ".psd",".ai",".sketch",".fig",
        ".iso",".img",".dmg",".vhd",".vmdk"
    };
    for (const char* e : bin_exts) bin_insert(e);
}

static const char* lookup_lang(const char* ext_lower, size_t len) {
    uint32_t h = fnv1a_rt(ext_lower, len);
    size_t idx = h & (LANG_BUCKETS - 1);
    for (size_t probe = 0; probe < LANG_BUCKETS; ++probe) {
        if (g_lang_table[idx].ext == nullptr) return "text";
        if (g_lang_table[idx].hash == h && std::strcmp(g_lang_table[idx].ext, ext_lower) == 0)
            return g_lang_table[idx].lang;
        idx = (idx + 1) & (LANG_BUCKETS - 1);
    }
    return "text";
}

static bool is_known_binary_ext(const char* ext_lower, size_t len) {
    uint32_t h = fnv1a_rt(ext_lower, len);
    size_t idx = h & (BIN_BUCKETS - 1);
    for (size_t probe = 0; probe < BIN_BUCKETS; ++probe) {
        if (g_bin_table[idx].ext == nullptr) return false;
        if (g_bin_table[idx].hash == h && std::strcmp(g_bin_table[idx].ext, ext_lower) == 0)
            return true;
        idx = (idx + 1) & (BIN_BUCKETS - 1);
    }
    return false;
}

// ================================================================
// Lang / binary detect
// ================================================================

static bool get_ext_lower_from_wfilename(const wchar_t* filename, char* out, size_t cap, size_t& out_len) {
    out_len = 0;
    const wchar_t* dot = nullptr;
    for (const wchar_t* p = filename; *p; ++p)
        if (*p == L'.') dot = p;
    if (!dot) return false;

    size_t len = std::wcslen(dot);
    if (len == 0 || len >= cap) return false;

    for (size_t i = 0; i < len; ++i) {
        wchar_t c = dot[i];
        if (c > 127) return false;
        if (c >= L'A' && c <= L'Z') c |= 0x20;
        out[i] = static_cast<char>(c);
    }
    out[len] = '\0';
    out_len = len;
    return true;
}

static bool is_known_binary(const wchar_t* filename) {
    char ext_lower[32];
    size_t ext_len = 0;
    if (!get_ext_lower_from_wfilename(filename, ext_lower, sizeof(ext_lower), ext_len))
        return false;
    return is_known_binary_ext(ext_lower, ext_len);
}

static const char* detect_lang_from_path(const char* rel_path, size_t rel_len) {
    const char* fname = rel_path;
    for (size_t i = rel_len; i > 0; --i) {
        if (rel_path[i - 1] == '/') {
            fname = rel_path + i;
            break;
        }
    }

    size_t fname_len = rel_len - static_cast<size_t>(fname - rel_path);
    if (fname_len < 128) {
        char lower_name[128];
        for (size_t i = 0; i < fname_len; ++i) {
            unsigned char c = static_cast<unsigned char>(fname[i]);
            if (c >= 'A' && c <= 'Z') c |= 0x20;
            lower_name[i] = static_cast<char>(c);
        }
        lower_name[fname_len] = '\0';

        if      (std::strcmp(lower_name, "dockerfile") == 0)     return "dockerfile";
        else if (std::strcmp(lower_name, "makefile") == 0)       return "makefile";
        else if (std::strcmp(lower_name, "cmakelists.txt") == 0) return "cmake";
        else if (std::strcmp(lower_name, "jenkinsfile") == 0)    return "groovy";
        else if (std::strcmp(lower_name, "vagrantfile") == 0)    return "ruby";
        else if (std::strcmp(lower_name, ".gitignore") == 0)     return "gitignore";
        else if (std::strcmp(lower_name, ".env") == 0)           return "bash";
        else if (std::strcmp(lower_name, ".editorconfig") == 0)  return "ini";
        else if (std::strcmp(lower_name, ".prettierrc") == 0)    return "json";
        else if (std::strcmp(lower_name, ".eslintrc") == 0)      return "json";
        else if (std::strcmp(lower_name, "package.json") == 0)   return "json";
        else if (std::strcmp(lower_name, "tsconfig.json") == 0)  return "json";
    }

    const char* dot = nullptr;
    for (const char* p = fname; *p; ++p)
        if (*p == '.') dot = p;
    if (!dot) return "text";

    size_t ext_len = static_cast<size_t>((fname + fname_len) - dot);
    char ext_lower[32];
    if (ext_len == 0 || ext_len >= sizeof(ext_lower)) return "text";
    std::memcpy(ext_lower, dot, ext_len);
    ext_lower[ext_len] = '\0';
    ascii_lower_inplace(ext_lower, ext_len);
    return lookup_lang(ext_lower, ext_len);
}

// ================================================================
// SIMD null-byte scanner (safe)
// ================================================================

static bool has_null_byte(const char* buf, size_t len) {
    size_t i = 0;

#ifdef __AVX2__
    const __m256i zero = _mm256_setzero_si256();

    size_t fast_end = len & ~255ULL;
    for (; i < fast_end; i += 256) {
        _mm_prefetch(buf + i + 512, _MM_HINT_T0);
        _mm_prefetch(buf + i + 576, _MM_HINT_T0);
        _mm_prefetch(buf + i + 640, _MM_HINT_T0);
        _mm_prefetch(buf + i + 704, _MM_HINT_T0);

        __m256i a = _mm256_loadu_si256(reinterpret_cast<const __m256i*>(buf + i));
        __m256i b = _mm256_loadu_si256(reinterpret_cast<const __m256i*>(buf + i + 32));
        __m256i c = _mm256_loadu_si256(reinterpret_cast<const __m256i*>(buf + i + 64));
        __m256i d = _mm256_loadu_si256(reinterpret_cast<const __m256i*>(buf + i + 96));
        __m256i e = _mm256_loadu_si256(reinterpret_cast<const __m256i*>(buf + i + 128));
        __m256i f = _mm256_loadu_si256(reinterpret_cast<const __m256i*>(buf + i + 160));
        __m256i g = _mm256_loadu_si256(reinterpret_cast<const __m256i*>(buf + i + 192));
        __m256i h = _mm256_loadu_si256(reinterpret_cast<const __m256i*>(buf + i + 224));

        __m256i m0 = _mm256_min_epu8(a, b);
        __m256i m1 = _mm256_min_epu8(c, d);
        __m256i m2 = _mm256_min_epu8(e, f);
        __m256i m3 = _mm256_min_epu8(g, h);
        __m256i m4 = _mm256_min_epu8(m0, m1);
        __m256i m5 = _mm256_min_epu8(m2, m3);
        __m256i m6 = _mm256_min_epu8(m4, m5);

        if (_mm256_movemask_epi8(_mm256_cmpeq_epi8(m6, zero)) != 0) return true;
    }

    size_t mid_end = len & ~127ULL;
    for (; i < mid_end; i += 128) {
        __m256i a = _mm256_loadu_si256(reinterpret_cast<const __m256i*>(buf + i));
        __m256i b = _mm256_loadu_si256(reinterpret_cast<const __m256i*>(buf + i + 32));
        __m256i c = _mm256_loadu_si256(reinterpret_cast<const __m256i*>(buf + i + 64));
        __m256i d = _mm256_loadu_si256(reinterpret_cast<const __m256i*>(buf + i + 96));
        __m256i m = _mm256_min_epu8(_mm256_min_epu8(a, b), _mm256_min_epu8(c, d));
        if (_mm256_movemask_epi8(_mm256_cmpeq_epi8(m, zero)) != 0) return true;
    }
#endif

    const __m128i z128 = _mm_setzero_si128();
    size_t sse_end = len & ~63ULL;
    for (; i < sse_end; i += 64) {
        __m128i a = _mm_loadu_si128(reinterpret_cast<const __m128i*>(buf + i));
        __m128i b = _mm_loadu_si128(reinterpret_cast<const __m128i*>(buf + i + 16));
        __m128i c = _mm_loadu_si128(reinterpret_cast<const __m128i*>(buf + i + 32));
        __m128i d = _mm_loadu_si128(reinterpret_cast<const __m128i*>(buf + i + 48));
        __m128i m = _mm_min_epu8(_mm_min_epu8(a, b), _mm_min_epu8(c, d));
        if (_mm_movemask_epi8(_mm_cmpeq_epi8(m, z128)) != 0) return true;
    }

    for (; i < len; ++i)
        if (buf[i] == '\0') return true;

    return false;
}

// ================================================================
// Metadata structures
// ================================================================

struct FileEntry {
    const char*    rel_path = nullptr;
    const wchar_t* abs_path = nullptr;
    uint64_t       size = 0;
    uint32_t       rel_len = 0;
    bool           known_binary = false;
};

struct DirTask {
    const wchar_t* abs = nullptr;
    const char*    rel = nullptr;
    size_t         abs_len = 0;
    size_t         rel_len = 0;
};

static_assert(std::is_trivially_copyable<FileEntry>::value, "FileEntry must be trivially copyable");
static_assert(std::is_trivially_copyable<DirTask>::value, "DirTask must be trivially copyable");

// ================================================================
// Skip filters
// ================================================================

static bool should_skip_dir_name(const wchar_t* name) {
    if (name[0] == L'.' && name[1] == L'\0') return true;
    if (name[0] == L'.' && name[1] == L'.' && name[2] == L'\0') return true;

    if (equals_ignore_case_ascii(name, ".git"))          return true;
    if (equals_ignore_case_ascii(name, "node_modules"))  return true;
    if (equals_ignore_case_ascii(name, "dist"))          return true;
    if (equals_ignore_case_ascii(name, "build"))         return true;
    if (equals_ignore_case_ascii(name, "out"))           return true;
    if (equals_ignore_case_ascii(name, "target"))        return true;
    if (equals_ignore_case_ascii(name, ".next"))         return true;
    if (equals_ignore_case_ascii(name, ".cache"))        return true;
    if (equals_ignore_case_ascii(name, ".turbo"))        return true;
    if (equals_ignore_case_ascii(name, ".parcel-cache")) return true;
    if (equals_ignore_case_ascii(name, ".svelte-kit"))   return true;
    if (equals_ignore_case_ascii(name, "coverage"))      return true;
    if (equals_ignore_case_ascii(name, ".idea"))         return true;
    if (equals_ignore_case_ascii(name, ".vs"))           return true;
    if (equals_ignore_case_ascii(name, "__pycache__"))   return true;
    if (equals_ignore_case_ascii(name, ".venv"))         return true;
    if (equals_ignore_case_ascii(name, "venv"))          return true;
    if (equals_ignore_case_ascii(name, ".nuxt"))         return true;
    if (equals_ignore_case_ascii(name, ".output"))       return true;
    if (equals_ignore_case_ascii(name, ".terraform"))    return true;
    if (equals_ignore_case_ascii(name, ".mypy_cache"))   return true;
    if (equals_ignore_case_ascii(name, ".pytest_cache")) return true;
    if (equals_ignore_case_ascii(name, ".tox"))          return true;

    return false;
}

// ================================================================
// Enumeration queue
// ================================================================

struct DirQueue {
    FastMutex mtx;
    FastCondVar cv;
    std::vector<DirTask> dirs;
    size_t outstanding = 0;
    bool done = false;

    void push_root(const wchar_t* abs_p, const char* rel_p, size_t abs_l, size_t rel_l) {
        dirs.push_back({ abs_p, rel_p, abs_l, rel_l });
        outstanding = 1;
    }

    bool pop_batch(std::vector<DirTask>& out, size_t max_take) {
        MutexGuard lk(mtx);
        while (!done && dirs.empty()) cv.wait(mtx);
        if (dirs.empty()) return false;

        size_t take = std::min(max_take, dirs.size());
        size_t base = dirs.size() - take;
        out.resize(take);
        std::memcpy(out.data(), dirs.data() + base, take * sizeof(DirTask));
        dirs.resize(base);
        return true;
    }

    void push_batch(std::vector<DirTask>& batch) {
        if (batch.empty()) return;
        size_t n = batch.size();
        {
            MutexGuard lk(mtx);
            size_t base = dirs.size();
            dirs.resize(base + n);
            std::memcpy(dirs.data() + base, batch.data(), n * sizeof(DirTask));
            outstanding += n;
        }
        batch.clear();
        if (n > 1) cv.notify_all();
        else       cv.notify_one();
    }

    void task_done(size_t count) {
        bool signal_done = false;
        {
            MutexGuard lk(mtx);
            if (outstanding >= count) outstanding -= count;
            else outstanding = 0;
            if (outstanding == 0 && dirs.empty()) {
                done = true;
                signal_done = true;
            }
        }
        if (signal_done) cv.notify_all();
    }
};

// ================================================================
// File list modes
// ================================================================

enum FileListMode : int {
    FILE_LIST_AUTO = 0,
    FILE_LIST_FULL = 1,
    FILE_LIST_NONE = 2
};

// ================================================================
// Memory budget / slots / scratch
// ================================================================

class alignas(64) MemoryBudget {
    std::atomic<size_t> used_{0};
    size_t limit_ = 0;

public:
    explicit MemoryBudget(size_t bytes) : limit_(bytes) {}

    void acquire(size_t n) {
        size_t cur = used_.load(std::memory_order_relaxed);
        for (;;) {
            if (cur + n <= limit_ || (cur == 0 && n > limit_)) {
                if (used_.compare_exchange_weak(cur, cur + n, std::memory_order_acq_rel, std::memory_order_relaxed))
                    return;
                continue;
            }
            used_.wait(cur, std::memory_order_relaxed);
            cur = used_.load(std::memory_order_relaxed);
        }
    }

    void release(size_t n) {
        used_.fetch_sub(n, std::memory_order_acq_rel);
        used_.notify_all();
    }
};

enum SlotKind : uint8_t {
    SLOT_EMPTY  = 0,
    SLOT_BUFFER = 1,
    SLOT_STREAM = 2
};

struct alignas(64) ResultSlot {
    std::atomic<uint8_t> ready{0};
    uint8_t kind = SLOT_EMPTY;
    uint8_t alloc_kind = ALLOC_NONE;
    uint8_t _pad[6] = {0};
    char* data = nullptr;
    size_t size = 0;
    size_t budget = 0;
    HANDLE heap = nullptr;
};
static_assert(sizeof(ResultSlot) == 64, "ResultSlot must fit one cache line");

struct Scratch {
    HANDLE heap;
    char* ptr = nullptr;
    size_t cap = 0;

    explicit Scratch(HANDLE h) : heap(h) {}
    ~Scratch() { if (ptr) heap_free(heap, ptr); }

    char* ensure(size_t n) {
        if (cap < n) {
            if (ptr) heap_free(heap, ptr);
            ptr = heap_alloc_or_abort(heap, n);
            cap = n;
        }
        return ptr;
    }
};

// ================================================================
// I/O helpers
// ================================================================

static bool read_exact(HANDLE h, char* dst, size_t bytes) {
    size_t done = 0;
    while (done < bytes) {
        DWORD want = static_cast<DWORD>(std::min<size_t>(bytes - done, 64ull * 1024ull * 1024ull));
        DWORD got = 0;
        if (!ReadFile(h, dst + done, want, &got, nullptr)) return false;
        if (got == 0) return false;
        done += got;
    }
    return true;
}

static bool write_all(HANDLE h, const char* data, size_t len) {
    while (len > 0) {
        DWORD want = static_cast<DWORD>(std::min<size_t>(len, 128ull * 1024ull * 1024ull));
        DWORD written = 0;
        if (!WriteFile(h, data, want, &written, nullptr) || written == 0)
            return false;
        data += written;
        len  -= written;
    }
    return true;
}

// ================================================================
// Header builder
// ================================================================

static std::string build_repo_header(const std::wstring& root_abs,
                                     const std::vector<FileEntry>& files,
                                     FileListMode mode) {
    std::string root_utf8 = wstring_to_utf8(root_abs.c_str(), root_abs.size());
    normalize_slashes(root_utf8);

    size_t file_list_bytes = 0;
    for (const auto& f : files)
        file_list_bytes += 2 + f.rel_len + 1;

    bool include_file_list = false;
    if (mode == FILE_LIST_FULL) include_file_list = true;
    else if (mode == FILE_LIST_NONE) include_file_list = false;
    else include_file_list = (files.size() <= 20000 && file_list_bytes <= 8 * 1024 * 1024);

    SYSTEMTIME st;
    GetLocalTime(&st);

    char line[256];
    int n = std::snprintf(
        line, sizeof(line),
        "# Repository Snapshot\n\n"
        "Root: %s\n"
        "Generated: %04u-%02u-%02u %02u:%02u:%02u\n\n"
        "Total files: %zu\n\n",
        root_utf8.c_str(),
        static_cast<unsigned>(st.wYear),
        static_cast<unsigned>(st.wMonth),
        static_cast<unsigned>(st.wDay),
        static_cast<unsigned>(st.wHour),
        static_cast<unsigned>(st.wMinute),
        static_cast<unsigned>(st.wSecond),
        files.size());

    std::string out;
    out.reserve(static_cast<size_t>(n) + (include_file_list ? (16 + file_list_bytes) : 128));
    out.append(line, static_cast<size_t>(n));
    out += "## File List\n\n";

    if (include_file_list) {
        for (const auto& f : files) {
            out += "- ";
            out.append(f.rel_path, f.rel_len);
            out += '\n';
        }
        out += '\n';
    } else {
        char msg[192];
        int m = std::snprintf(
            msg, sizeof(msg),
            "_Omitted for performance (%zu files). Use --full-file-list to force._\n\n",
            files.size());
        out.append(msg, static_cast<size_t>(m));
    }

    return out;
}

// ================================================================
// Message builders
// ================================================================

static size_t append_file_prefix(char* out, const FileEntry& fe, const char* lang) {
    size_t pos = 0;
    size_t lang_len = std::strlen(lang);

    std::memcpy(out + pos, "## File: ", 9); pos += 9;
    std::memcpy(out + pos, fe.rel_path, fe.rel_len); pos += fe.rel_len;
    std::memcpy(out + pos, "\n\n", 2); pos += 2;
    std::memcpy(out + pos, FENCE, FENCE_LEN); pos += FENCE_LEN;
    std::memcpy(out + pos, lang, lang_len); pos += lang_len;
    out[pos++] = '\n';

    return pos;
}

static void publish_buffer(ResultSlot& slot,
                           HANDLE heap,
                           char* data,
                           size_t size,
                           size_t budget,
                           AllocKind alloc_kind) {
    slot.data = data;
    slot.size = size;
    slot.budget = budget;
    slot.heap = heap;
    slot.alloc_kind = static_cast<uint8_t>(alloc_kind);
    slot.kind = SLOT_BUFFER;
    slot.ready.store(1, std::memory_order_release);
    slot.ready.notify_one();
}

static void publish_stream(ResultSlot& slot) {
    slot.data = nullptr;
    slot.size = 0;
    slot.budget = 0;
    slot.heap = nullptr;
    slot.alloc_kind = ALLOC_NONE;
    slot.kind = SLOT_STREAM;
    slot.ready.store(1, std::memory_order_release);
    slot.ready.notify_one();
}

static void build_small_message(ResultSlot& slot,
                                HANDLE heap,
                                const char* rel_path,
                                size_t rel_len,
                                const char* msg) {
    size_t msg_len = std::strlen(msg);
    size_t total = 9 + rel_len + 2 + msg_len;
    AllocKind ak = ALLOC_HEAP;
    char* out = payload_alloc_or_abort(heap, total, ak);

    size_t pos = 0;
    std::memcpy(out + pos, "## File: ", 9); pos += 9;
    std::memcpy(out + pos, rel_path, rel_len); pos += rel_len;
    std::memcpy(out + pos, "\n\n", 2); pos += 2;
    std::memcpy(out + pos, msg, msg_len); pos += msg_len;

    publish_buffer(slot, heap, out, pos, 0, ak);
}

static void build_binary_skip(ResultSlot& slot,
                              HANDLE heap,
                              const FileEntry& fe) {
    char msg[128];
    std::memcpy(msg, "_Binary file skipped (", 22);
    auto r = std::to_chars(msg + 22, msg + 96, fe.size);
    size_t digits = (r.ec == std::errc()) ? static_cast<size_t>(r.ptr - (msg + 22)) : 1;
    if (r.ec != std::errc()) msg[22] = '0';
    std::memcpy(msg + 22 + digits, " bytes)._\n\n", 11);
    size_t msg_len = 22 + digits + 11;

    size_t total = 9 + fe.rel_len + 2 + msg_len;
    AllocKind ak = ALLOC_HEAP;
    char* out = payload_alloc_or_abort(heap, total, ak);

    size_t pos = 0;
    std::memcpy(out + pos, "## File: ", 9); pos += 9;
    std::memcpy(out + pos, fe.rel_path, fe.rel_len); pos += fe.rel_len;
    std::memcpy(out + pos, "\n\n", 2); pos += 2;
    std::memcpy(out + pos, msg, msg_len); pos += msg_len;

    publish_buffer(slot, heap, out, pos, 0, ak);
}

// ================================================================
// Processing
// ================================================================

static void process_file(const FileEntry& fe,
                         Scratch& scratch,
                         ResultSlot& slot,
                         MemoryBudget& budget,
                         HANDLE heap,
                         size_t stream_large_threshold_bytes) {
    if (fe.known_binary) {
        build_binary_skip(slot, heap, fe);
        return;
    }

    const char* lang = detect_lang_from_path(fe.rel_path, fe.rel_len);
    size_t lang_len = std::strlen(lang);

    if (fe.size == 0) {
        size_t total = 9 + fe.rel_len + 2 + FENCE_LEN + lang_len + 1 + FENCE_LEN + 2;
        budget.acquire(total);
        AllocKind ak = ALLOC_HEAP;
        char* out = payload_alloc_or_abort(heap, total, ak);

        size_t pos = append_file_prefix(out, fe, lang);
        std::memcpy(out + pos, FENCE, FENCE_LEN); pos += FENCE_LEN;
        std::memcpy(out + pos, "\n\n", 2); pos += 2;

        publish_buffer(slot, heap, out, pos, total, ak);
        return;
    }

    HANDLE h = CreateFileW(
        fe.abs_path,
        GENERIC_READ,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        nullptr,
        OPEN_EXISTING,
        FILE_ATTRIBUTE_NORMAL | FILE_FLAG_SEQUENTIAL_SCAN,
        nullptr);

    if (h == INVALID_HANDLE_VALUE) {
        build_small_message(slot, heap, fe.rel_path, fe.rel_len, "_Unable to read file._\n\n");
        return;
    }

    size_t header_len = 9 + fe.rel_len + 2;
    size_t open_len   = FENCE_LEN + lang_len + 1;
    size_t close_len  = 1 + FENCE_LEN + 2;
    size_t total      = header_len + open_len + static_cast<size_t>(fe.size) + close_len;

    if (fe.size <= PROBE_BYTES) {
        budget.acquire(total);
        AllocKind ak = ALLOC_HEAP;
        char* out = payload_alloc_or_abort(heap, total, ak);

        size_t pos = append_file_prefix(out, fe, lang);
        if (!read_exact(h, out + pos, static_cast<size_t>(fe.size))) {
            payload_free(heap, out, ak);
            budget.release(total);
            CloseHandle(h);
            build_small_message(slot, heap, fe.rel_path, fe.rel_len, "_Unable to read file._\n\n");
            return;
        }

        if (has_null_byte(out + pos, static_cast<size_t>(fe.size))) {
            payload_free(heap, out, ak);
            budget.release(total);
            CloseHandle(h);
            build_binary_skip(slot, heap, fe);
            return;
        }

        pos += static_cast<size_t>(fe.size);
        CloseHandle(h);

        if (out[pos - 1] != '\n') out[pos++] = '\n';
        std::memcpy(out + pos, FENCE, FENCE_LEN); pos += FENCE_LEN;
        std::memcpy(out + pos, "\n\n", 2); pos += 2;

        publish_buffer(slot, heap, out, pos, total, ak);
        return;
    }

    char* probe_buf = scratch.ensure(PROBE_BYTES);
    if (!read_exact(h, probe_buf, PROBE_BYTES)) {
        CloseHandle(h);
        build_small_message(slot, heap, fe.rel_path, fe.rel_len, "_Unable to read file._\n\n");
        return;
    }

    if (has_null_byte(probe_buf, PROBE_BYTES)) {
        CloseHandle(h);
        build_binary_skip(slot, heap, fe);
        return;
    }

    if (fe.size >= stream_large_threshold_bytes) {
        CloseHandle(h);
        publish_stream(slot);
        return;
    }

    budget.acquire(total);
    AllocKind ak = ALLOC_HEAP;
    char* out = payload_alloc_or_abort(heap, total, ak);

    size_t pos = append_file_prefix(out, fe, lang);
    std::memcpy(out + pos, probe_buf, PROBE_BYTES); pos += PROBE_BYTES;

    size_t remaining = static_cast<size_t>(fe.size) - PROBE_BYTES;
    if (remaining > 0) {
        if (!read_exact(h, out + pos, remaining)) {
            payload_free(heap, out, ak);
            budget.release(total);
            CloseHandle(h);
            build_small_message(slot, heap, fe.rel_path, fe.rel_len, "_Unable to read file._\n\n");
            return;
        }
        pos += remaining;
    }

    CloseHandle(h);

    if (out[pos - 1] != '\n') out[pos++] = '\n';
    std::memcpy(out + pos, FENCE, FENCE_LEN); pos += FENCE_LEN;
    std::memcpy(out + pos, "\n\n", 2); pos += 2;

    publish_buffer(slot, heap, out, pos, total, ak);
}

// ================================================================
// Writer helper for streaming large files
// ================================================================

static bool write_streamed_file(HANDLE hOut, const FileEntry& fe, char* io_buf, size_t io_cap) {
    const char* lang = detect_lang_from_path(fe.rel_path, fe.rel_len);

    if (!write_all(hOut, "## File: ", 9)) return false;
    if (!write_all(hOut, fe.rel_path, fe.rel_len)) return false;
    if (!write_all(hOut, "\n\n", 2)) return false;
    if (!write_all(hOut, FENCE, FENCE_LEN)) return false;
    if (!write_all(hOut, lang, std::strlen(lang))) return false;
    if (!write_all(hOut, "\n", 1)) return false;

    HANDLE h = CreateFileW(
        fe.abs_path,
        GENERIC_READ,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        nullptr,
        OPEN_EXISTING,
        FILE_ATTRIBUTE_NORMAL | FILE_FLAG_SEQUENTIAL_SCAN,
        nullptr);

    if (h == INVALID_HANDLE_VALUE) {
        static constexpr char unreadable[] = "_Unable to read file._\n";
        if (!write_all(hOut, unreadable, sizeof(unreadable) - 1)) return false;
        if (!write_all(hOut, FENCE, FENCE_LEN)) return false;
        if (!write_all(hOut, "\n\n", 2)) return false;
        return true;
    }

    uint64_t remaining = fe.size;
    bool wrote_any = false;
    char last = '\n';
    bool failed = false;

    while (remaining > 0) {
        DWORD want = static_cast<DWORD>(std::min<uint64_t>(remaining, io_cap));
        DWORD got = 0;
        if (!ReadFile(h, io_buf, want, &got, nullptr) || got == 0) {
            failed = true;
            break;
        }
        if (!write_all(hOut, io_buf, got)) {
            CloseHandle(h);
            return false;
        }
        wrote_any = true;
        last = io_buf[got - 1];
        remaining -= got;
    }

    CloseHandle(h);

    if (!wrote_any || last != '\n') {
        if (!write_all(hOut, "\n", 1)) return false;
    }

    if (failed) {
        static constexpr char partial[] = "_Unable to read file completely._\n";
        if (!write_all(hOut, partial, sizeof(partial) - 1)) return false;
    }

    if (!write_all(hOut, FENCE, FENCE_LEN)) return false;
    if (!write_all(hOut, "\n\n", 2)) return false;
    return true;
}

// ================================================================
// Default memory budget
// ================================================================

static size_t compute_default_inflight_mb() {
    MEMORYSTATUSEX ms{};
    ms.dwLength = sizeof(ms);
    if (!GlobalMemoryStatusEx(&ms))
        return 256;

    uint64_t mb = ms.ullTotalPhys / (1024ull * 1024ull);
    mb /= 4;
    if (mb < 256) mb = 256;
    if (mb > 2048) mb = 2048;
    return static_cast<size_t>(mb);
}

// ================================================================
// Main
// ================================================================

int wmain(int argc, wchar_t* argv[]) {
    init_tables();

    std::wstring root_w = L".";
    std::wstring output_w;
    size_t inflight_limit_mb = compute_default_inflight_mb();
    size_t stream_large_mb = DEFAULT_STREAM_LARGE_MB;
    FileListMode file_list_mode = FILE_LIST_AUTO;

    for (int i = 1; i < argc; ++i) {
        std::wstring arg = argv[i];
        if (arg == L"-h" || arg == L"--help") {
            std::printf(
                "r2p v10\n"
                "Usage: r2p [-r <root>] [-o <output.md>] [--inflight-mb <N>] [--stream-large-mb <N>]\n"
                "           [--full-file-list | --no-file-list]\n"
                "Defaults: inflight=%zuMB, stream-large=%zuMB, file-list=auto\n",
                inflight_limit_mb, stream_large_mb);
            return 0;
        } else if ((arg == L"-r" || arg == L"--root") && i + 1 < argc) {
            root_w = argv[++i];
        } else if ((arg == L"-o" || arg == L"--output") && i + 1 < argc) {
            output_w = argv[++i];
        } else if (arg == L"--inflight-mb" && i + 1 < argc) {
            inflight_limit_mb = std::wcstoull(argv[++i], nullptr, 10);
            if (inflight_limit_mb == 0) inflight_limit_mb = 256;
        } else if (arg == L"--stream-large-mb" && i + 1 < argc) {
            stream_large_mb = std::wcstoull(argv[++i], nullptr, 10);
            if (stream_large_mb == 0) stream_large_mb = DEFAULT_STREAM_LARGE_MB;
        } else if (arg == L"--full-file-list") {
            file_list_mode = FILE_LIST_FULL;
        } else if (arg == L"--no-file-list") {
            file_list_mode = FILE_LIST_NONE;
        }
    }

    wchar_t abs_buf[32768];
    DWORD len = GetFullPathNameW(root_w.c_str(), 32768, abs_buf, nullptr);
    if (len == 0 || len >= 32768) {
        std::fputs("Error: cannot resolve root path.\n", stderr);
        return 1;
    }
    std::wstring root_abs(abs_buf, len);
    trim_trailing_separators_preserve_root(root_abs);

    std::wstring output_abs;
    if (output_w.empty()) {
        output_abs = root_abs + L"\\repo.md";
    } else {
        len = GetFullPathNameW(output_w.c_str(), 32768, abs_buf, nullptr);
        if (len == 0 || len >= 32768) {
            std::fputs("Error: cannot resolve output path.\n", stderr);
            return 1;
        }
        output_abs.assign(abs_buf, len);
    }

    const unsigned hw_threads   = std::max(1u, std::thread::hardware_concurrency());
    const unsigned enum_threads = std::max(2u, std::min(hw_threads, 8u));
    const unsigned proc_threads = std::max(1u, std::min(hw_threads * 2u, 24u));

    // Phase 1: enumerate with per-thread file vectors
    DirQueue dir_queue;
    std::vector<std::vector<FileEntry>> thread_files(enum_threads);
    for (auto& v : thread_files) v.reserve(16384);

    auto root_arena = std::make_unique<Arena>();
    wchar_t* root_abs_p = root_arena->alloc_wchar(root_abs.size() + 1);
    std::memcpy(root_abs_p, root_abs.c_str(), root_abs.size() * sizeof(wchar_t));
    root_abs_p[root_abs.size()] = L'\0';

    char* root_rel_p = root_arena->alloc_char(1);
    root_rel_p[0] = '\0';
    dir_queue.push_root(root_abs_p, root_rel_p, root_abs.size(), 0);
    g_arenas.push_back(std::move(root_arena));

    {
        std::vector<std::thread> workers;
        workers.reserve(enum_threads);

        for (unsigned tid = 0; tid < enum_threads; ++tid) {
            workers.emplace_back([&, tid]() {
                auto arena = std::make_unique<Arena>();
                std::vector<FileEntry>& local_files = thread_files[tid];
                std::vector<DirTask> work_batch;
                std::vector<DirTask> local_dirs;
                work_batch.reserve(DIR_POP_BATCH);
                local_dirs.reserve(DIR_PUSH_BATCH);

                for (;;) {
                    work_batch.clear();
                    if (!dir_queue.pop_batch(work_batch, DIR_POP_BATCH))
                        break;

                    for (const DirTask& task : work_batch) {
                        size_t pattern_len = task.abs_len + 2;
                        wchar_t* pattern = arena->alloc_wchar(pattern_len + 1);
                        std::memcpy(pattern, task.abs, task.abs_len * sizeof(wchar_t));
                        pattern[task.abs_len] = L'\\';
                        pattern[task.abs_len + 1] = L'*';
                        pattern[pattern_len] = L'\0';

                        WIN32_FIND_DATAW fd;
                        HANDLE hFind = FindFirstFileExW(
                            pattern,
                            FindExInfoBasic,
                            &fd,
                            FindExSearchNameMatch,
                            nullptr,
                            FIND_FIRST_EX_LARGE_FETCH);

                        if (hFind != INVALID_HANDLE_VALUE) {
                            do {
                                if (fd.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT)
                                    continue;

                                size_t name_w_len = std::wcslen(fd.cFileName);

                                if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
                                    if (should_skip_dir_name(fd.cFileName))
                                        continue;

                                    size_t sub_abs_len = task.abs_len + 1 + name_w_len;
                                    wchar_t* sub_abs = arena->alloc_wchar(sub_abs_len + 1);
                                    std::memcpy(sub_abs, task.abs, task.abs_len * sizeof(wchar_t));
                                    sub_abs[task.abs_len] = L'\\';
                                    std::memcpy(sub_abs + task.abs_len + 1, fd.cFileName, name_w_len * sizeof(wchar_t));
                                    sub_abs[sub_abs_len] = L'\0';

                                    char name_u8[2048];
                                    size_t name_u8_len = 0;
                                    if (!wstr_to_utf8_fast(fd.cFileName, name_w_len, name_u8, sizeof(name_u8) - 1, name_u8_len))
                                        continue;
                                    name_u8[name_u8_len] = '\0';

                                    size_t sub_rel_len = task.rel_len ? (task.rel_len + 1 + name_u8_len) : name_u8_len;
                                    char* sub_rel = arena->alloc_char(sub_rel_len + 1);
                                    if (task.rel_len) {
                                        std::memcpy(sub_rel, task.rel, task.rel_len);
                                        sub_rel[task.rel_len] = '/';
                                        std::memcpy(sub_rel + task.rel_len + 1, name_u8, name_u8_len);
                                    } else {
                                        std::memcpy(sub_rel, name_u8, name_u8_len);
                                    }
                                    sub_rel[sub_rel_len] = '\0';

                                    local_dirs.push_back({ sub_abs, sub_rel, sub_abs_len, sub_rel_len });
                                    if (local_dirs.size() >= DIR_PUSH_BATCH)
                                        dir_queue.push_batch(local_dirs);

                                } else {
                                    size_t sub_abs_len = task.abs_len + 1 + name_w_len;
                                    wchar_t* sub_abs = arena->alloc_wchar(sub_abs_len + 1);
                                    std::memcpy(sub_abs, task.abs, task.abs_len * sizeof(wchar_t));
                                    sub_abs[task.abs_len] = L'\\';
                                    std::memcpy(sub_abs + task.abs_len + 1, fd.cFileName, name_w_len * sizeof(wchar_t));
                                    sub_abs[sub_abs_len] = L'\0';

                                    if (sub_abs_len == output_abs.size() &&
                                        _wcsicmp(sub_abs, output_abs.c_str()) == 0) {
                                        continue;
                                    }

                                    char name_u8[2048];
                                    size_t name_u8_len = 0;
                                    if (!wstr_to_utf8_fast(fd.cFileName, name_w_len, name_u8, sizeof(name_u8) - 1, name_u8_len))
                                        continue;
                                    name_u8[name_u8_len] = '\0';

                                    size_t sub_rel_len = task.rel_len ? (task.rel_len + 1 + name_u8_len) : name_u8_len;
                                    char* sub_rel = arena->alloc_char(sub_rel_len + 1);
                                    if (task.rel_len) {
                                        std::memcpy(sub_rel, task.rel, task.rel_len);
                                        sub_rel[task.rel_len] = '/';
                                        std::memcpy(sub_rel + task.rel_len + 1, name_u8, name_u8_len);
                                    } else {
                                        std::memcpy(sub_rel, name_u8, name_u8_len);
                                    }
                                    sub_rel[sub_rel_len] = '\0';

                                    local_files.push_back({
                                        sub_rel,
                                        sub_abs,
                                        (static_cast<uint64_t>(fd.nFileSizeHigh) << 32) | fd.nFileSizeLow,
                                        static_cast<uint32_t>(sub_rel_len),
                                        is_known_binary(fd.cFileName)
                                    });
                                }
                            } while (FindNextFileW(hFind, &fd));

                            FindClose(hFind);
                        }
                    }

                    dir_queue.push_batch(local_dirs);
                    dir_queue.task_done(work_batch.size());
                }

                dir_queue.push_batch(local_dirs);
                MutexGuard lk(g_arena_mtx);
                g_arenas.push_back(std::move(arena));
            });
        }

        for (auto& w : workers) w.join();
    }

    size_t total_files = 0;
    for (const auto& v : thread_files) total_files += v.size();

    std::vector<FileEntry> files;
    files.reserve(total_files);
    for (const auto& v : thread_files)
        files.insert(files.end(), v.begin(), v.end());

    // Index sort to reduce bandwidth during compare-heavy sort
    std::vector<uint32_t> order(files.size());
    for (uint32_t i = 0; i < static_cast<uint32_t>(order.size()); ++i) order[i] = i;
    std::sort(order.begin(), order.end(), [&](uint32_t a, uint32_t b) {
        const FileEntry& fa = files[a];
        const FileEntry& fb = files[b];
        size_t min_len = (fa.rel_len < fb.rel_len) ? fa.rel_len : fb.rel_len;
        int cmp = std::memcmp(fa.rel_path, fb.rel_path, min_len);
        return (cmp != 0) ? (cmp < 0) : (fa.rel_len < fb.rel_len);
    });

    std::vector<FileEntry> sorted_files;
    sorted_files.reserve(files.size());
    for (uint32_t idx : order) sorted_files.push_back(files[idx]);
    files.swap(sorted_files);

    HANDLE hOut = CreateFileW(
        output_abs.c_str(),
        GENERIC_WRITE,
        0,
        nullptr,
        CREATE_ALWAYS,
        FILE_ATTRIBUTE_NORMAL,
        nullptr);

    if (hOut == INVALID_HANDLE_VALUE) {
        std::fputs("Error: cannot create output file.\n", stderr);
        return 1;
    }

    std::string header = build_repo_header(root_abs, files, file_list_mode);
    if (!write_all(hOut, header.data(), header.size())) {
        std::fputs("Error: failed to write header.\n", stderr);
        CloseHandle(hOut);
        return 1;
    }

    const size_t nfiles = files.size();
    std::vector<ResultSlot> slots(nfiles);

    alignas(64) std::atomic<size_t> next_index{0};
    alignas(64) std::atomic<size_t> write_index{0};

    const size_t max_ahead = std::max<size_t>(proc_threads * WORK_CHUNK * 8, 64);
    MemoryBudget budget(inflight_limit_mb * 1024ull * 1024ull);

    std::vector<HANDLE> proc_heaps(proc_threads);
    for (unsigned i = 0; i < proc_threads; ++i) {
        proc_heaps[i] = create_private_lfh_heap();
        if (!proc_heaps[i]) {
            std::fputs("Error: HeapCreate failed.\n", stderr);
            CloseHandle(hOut);
            return 1;
        }
    }

    std::thread writer([&] {
        HANDLE writer_heap = create_private_lfh_heap();
        if (!writer_heap) std::abort();

        char* write_buf = heap_alloc_or_abort(writer_heap, WRITE_BUFFER_LIMIT);
        char* stream_buf = static_cast<char*>(VirtualAlloc(nullptr, STREAM_IO_CHUNK, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE));
        if (!stream_buf) std::abort();

        size_t write_pos = 0;

        auto flush = [&]() {
            if (write_pos > 0) {
                if (!write_all(hOut, write_buf, write_pos)) {
                    std::fputs("Error: failed to write output.\n", stderr);
                    std::abort();
                }
                write_pos = 0;
            }
        };

        size_t i = 0;
        while (i < nfiles) {
            int spin = 0;
            while (slots[i].ready.load(std::memory_order_acquire) == 0) {
                if (spin < HOT_SPIN_LIMIT) {
                    _mm_pause();
                    ++spin;
                } else {
                    slots[i].ready.wait(0, std::memory_order_acquire);
                    spin = 0;
                }
            }

            size_t run_begin = i;
            do {
                ResultSlot& s = slots[i];

                if (s.kind == SLOT_BUFFER) {
                    if (s.data && s.size > 0) {
                        if (s.size <= SMALL_WRITE_COALESCE_LIMIT) {
                            if (write_pos + s.size > WRITE_BUFFER_LIMIT)
                                flush();

                            if (s.size <= WRITE_BUFFER_LIMIT) {
                                std::memcpy(write_buf + write_pos, s.data, s.size);
                                write_pos += s.size;
                            } else {
                                flush();
                                if (!write_all(hOut, s.data, s.size)) {
                                    std::fputs("Error: failed to write file content.\n", stderr);
                                    std::abort();
                                }
                            }
                        } else {
                            flush();
                            if (!write_all(hOut, s.data, s.size)) {
                                std::fputs("Error: failed to write file content.\n", stderr);
                                std::abort();
                            }
                        }

                        payload_free(s.heap, s.data, static_cast<AllocKind>(s.alloc_kind));
                        if (s.budget) budget.release(s.budget);
                    }
                } else if (s.kind == SLOT_STREAM) {
                    flush();
                    if (!write_streamed_file(hOut, files[i], stream_buf, STREAM_IO_CHUNK)) {
                        std::fputs("Error: failed to stream large file.\n", stderr);
                        std::abort();
                    }
                }

                s.data = nullptr;
                s.size = 0;
                s.budget = 0;
                s.heap = nullptr;
                s.alloc_kind = ALLOC_NONE;
                s.kind = SLOT_EMPTY;

                ++i;
                write_index.store(i, std::memory_order_release);

            } while (i < nfiles && slots[i].ready.load(std::memory_order_acquire) != 0);

            flush();

            size_t advanced = i - run_begin;
            if (advanced >= WORK_CHUNK * 2) write_index.notify_all();
            else if (advanced)             write_index.notify_one();
        }

        flush();
        VirtualFree(stream_buf, 0, MEM_RELEASE);
        heap_free(writer_heap, write_buf);
        HeapDestroy(writer_heap);
    });

    auto claim_chunk = [&]() -> std::pair<size_t, size_t> {
        int spin = 0;
        for (;;) {
            size_t ni = next_index.load(std::memory_order_relaxed);
            if (ni >= nfiles) return { nfiles, nfiles };

            size_t wi = write_index.load(std::memory_order_acquire);
            size_t allowed = std::min(nfiles, wi + max_ahead);

            if (ni < allowed) {
                size_t end = std::min(nfiles, std::min(ni + WORK_CHUNK, allowed));
                if (next_index.compare_exchange_weak(
                        ni, end,
                        std::memory_order_acq_rel,
                        std::memory_order_relaxed)) {
                    return { ni, end };
                }
                spin = 0;
                continue;
            }

            if (spin < HOT_SPIN_LIMIT) {
                _mm_pause();
                ++spin;
            } else {
                write_index.wait(wi, std::memory_order_relaxed);
                spin = 0;
            }
        }
    };

    const size_t stream_large_threshold_bytes = stream_large_mb * 1024ull * 1024ull;

    {
        std::vector<std::thread> workers;
        workers.reserve(proc_threads);
        for (unsigned tid = 0; tid < proc_threads; ++tid) {
            workers.emplace_back([&, tid]() {
                HANDLE local_heap = proc_heaps[tid];
                Scratch scratch(local_heap);

                for (;;) {
                    auto [base, end] = claim_chunk();
                    if (base >= end) break;
                    for (size_t i = base; i < end; ++i)
                        process_file(files[i], scratch, slots[i], budget, local_heap, stream_large_threshold_bytes);
                }
            });
        }
        for (auto& t : workers) t.join();
    }

    writer.join();
    CloseHandle(hOut);

    for (HANDLE h : proc_heaps)
        if (h) HeapDestroy(h);

    g_arenas.clear();

    std::string out_utf8 = wstring_to_utf8(output_abs.c_str(), output_abs.size());
    normalize_slashes(out_utf8);
    std::printf("Wrote: %s\n", out_utf8.c_str());
    return 0;
}

#if !defined(_MSC_VER)
#include <shellapi.h>
int main() {
    int argc = 0;
    wchar_t** argv = CommandLineToArgvW(GetCommandLineW(), &argc);
    int ret = wmain(argc, argv);
    LocalFree(argv);
    return ret;
}
#endif
