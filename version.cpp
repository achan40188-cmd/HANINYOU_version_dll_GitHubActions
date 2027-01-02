#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <string.h>

// CP949 encoded constants (avoids compiler encoding issues)
static const char*    kKoreanFont  = "\xb1\xbc\xb8\xb2"; // "굴림"
static const char*    kWindowTitle = "\xbe\xd6\xbf\xe5\xc0\xc7\x20\xb9\xdd\xc0\xba\x2c\x20\xc0\xbd\xb0\xfa\x20\xbe\xe7\xc0\xc7\x20\xc5\xeb\xb0\xee\x7e\xc0\xbd\xbf\xe5\xc0\xba\x20\xc1\xa6\xba\xb9\x20\xbe\xc6\xb7\xa1\xbf\xa1\x7e"; // "애욕의 반은, 음과 양의 통곡~음욕은 제복 아래에~"
static const char*    kSaveFolderA = "HANINYOU";
static const wchar_t* kSaveFolderW = L"HANINYOU";

static char ToLowerA(char c) { return (c >= 'A' && c <= 'Z') ? (char)(c + 32) : c; }
static wchar_t ToLowerW(wchar_t c) { return (c >= L'A' && c <= L'Z') ? (wchar_t)(c + 32) : c; }

// ---- 1. 원본 version.dll 프록시 ----
static HMODULE g_realVer = nullptr;
static FARPROC GetRealProc(const char* name) {
    if (!g_realVer) {
        g_realVer = LoadLibraryA("verorig.dll");
        if (!g_realVer) {
            char path[MAX_PATH];
            GetSystemDirectoryA(path, MAX_PATH);
            lstrcatA(path, "\\version.dll");
            g_realVer = LoadLibraryA(path);
        }
    }
    return g_realVer ? GetProcAddress(g_realVer, name) : nullptr;
}

#define FWD_DEF(ret, name, params, args) \
    extern "C" ret WINAPI name params { \
        using Fn = ret(WINAPI*) params; \
        static Fn real_fn = (Fn)GetRealProc(#name); \
        return real_fn ? real_fn args : (ret)0; \
    }

FWD_DEF(BOOL,  GetFileVersionInfoA,       (LPCSTR f, DWORD h, DWORD l, LPVOID d), (f, h, l, d))
FWD_DEF(DWORD, GetFileVersionInfoSizeA,   (LPCSTR f, LPDWORD h), (f, h))
FWD_DEF(BOOL,  GetFileVersionInfoW,       (LPCWSTR f, DWORD h, DWORD l, LPVOID d), (f, h, l, d))
FWD_DEF(DWORD, GetFileVersionInfoSizeW,   (LPCWSTR f, LPDWORD h), (f, h))
FWD_DEF(BOOL,  VerQueryValueA,            (LPCVOID b, LPCSTR s, LPVOID* p, PUINT l), (b, s, p, l))
FWD_DEF(BOOL,  VerQueryValueW,            (LPCVOID b, LPCWSTR s, LPVOID* p, PUINT l), (b, s, p, l))
FWD_DEF(BOOL,  GetFileVersionInfoExA,     (DWORD fl, LPCSTR f, DWORD h, DWORD l, LPVOID d), (fl, f, h, l, d))
FWD_DEF(BOOL,  GetFileVersionInfoExW,     (DWORD fl, LPCWSTR f, DWORD h, DWORD l, LPVOID d), (fl, f, h, l, d))
FWD_DEF(DWORD, GetFileVersionInfoSizeExA, (DWORD fl, LPCSTR f, LPDWORD h), (fl, f, h))
FWD_DEF(DWORD, GetFileVersionInfoSizeExW, (DWORD fl, LPCWSTR f, LPDWORD h), (fl, f, h))
FWD_DEF(DWORD, VerFindFileA,              (DWORD fl, LPCSTR fn, LPCSTR wd, LPCSTR ad, LPSTR cd, PUINT cl, LPSTR dd, PUINT dl), (fl, fn, wd, ad, cd, cl, dd, dl))
FWD_DEF(DWORD, VerFindFileW,              (DWORD fl, LPCWSTR fn, LPCWSTR wd, LPCWSTR ad, LPWSTR cd, PUINT cl, LPWSTR dd, PUINT dl), (fl, fn, wd, ad, cd, cl, dd, dl))
FWD_DEF(DWORD, VerInstallFileA,           (DWORD fl, LPCSTR sf, LPCSTR df, LPCSTR sd, LPCSTR dd, LPCSTR cd, LPSTR tf, PUINT tl), (fl, sf, df, sd, dd, cd, tf, tl))
FWD_DEF(DWORD, VerInstallFileW,           (DWORD fl, LPCWSTR sf, LPCWSTR df, LPCWSTR sd, LPCWSTR dd, LPCWSTR cd, LPWSTR tf, PUINT tl), (fl, sf, df, sd, dd, cd, tf, tl))
FWD_DEF(DWORD, VerLanguageNameA,          (DWORD l, LPSTR b, DWORD s), (l, b, s))
FWD_DEF(DWORD, VerLanguageNameW,          (DWORD l, LPWSTR b, DWORD s), (l, b, s))

// ---- 2. 스레드 안전 트램폴린/핫패치 인라인 후킹 (런타임 Patch 없음) ----
static BYTE* g_trampPool = nullptr;
static size_t g_trampUsed = 0;
static const size_t kTrampPoolSize = 4096;

static BYTE* AllocTrampoline(size_t need) {
    if (!g_trampPool) {
        g_trampPool = (BYTE*)VirtualAlloc(nullptr, kTrampPoolSize, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
        if (!g_trampPool) return nullptr;
    }
    if (g_trampUsed + need > kTrampPoolSize) return nullptr;
    BYTE* p = g_trampPool + g_trampUsed;
    g_trampUsed += (need + 15) & ~((size_t)15);
    return p;
}

static bool IsPadByte(BYTE b) {
    return (b == 0x90 || b == 0xCC);
}

static BYTE* ResolveForwardStub(BYTE* fn) {
    for (int depth = 0; depth < 3 && fn; ++depth) {
        // jmp dword ptr [abs32] (FF 25 xx xx xx xx)
        if (fn[0] == 0xFF && fn[1] == 0x25) {
            BYTE** pp = *(BYTE***)(fn + 2);
            if (!pp || !*pp) break;
            fn = *pp;
            continue;
        }
        // jmp rel32 (E9 xx xx xx xx)
        if (fn[0] == 0xE9) {
            INT32 rel = *(INT32*)(fn + 1);
            fn = fn + 5 + rel;
            continue;
        }
        break;
    }
    return fn;
}

// 안전한 x86 프롤로그 길이 계산 (일반 Win32 시스템 함수용, 최소 5바이트 이상)
static size_t CalcSafeCopyLen(const BYTE* p) {
    size_t len = 0;
    while (len < 5) {
        BYTE b = p[len];
        if (b == 0x8B && p[len + 1] == 0xFF) { len += 2; }          // mov edi, edi
        else if (b == 0x55 || b == 0x53 || b == 0x56 || b == 0x57) { len += 1; } // push reg
        else if (b == 0x8B && (p[len + 1] == 0xEC || p[len + 1] == 0xF4)) { len += 2; } // mov ebp,esp / esi,esp
        else if (b == 0x89 && p[len + 1] == 0xE5) { len += 2; }     // mov ebp, esp
        else if (b == 0x6A) { len += 2; }                           // push imm8
        else if (b == 0x68) { len += 5; }                           // push imm32
        else if (b == 0x83 && (p[len + 1] == 0xEC || p[len + 1] == 0xE4)) { len += 3; } // sub esp,imm8 / and esp,imm8
        else if (b == 0x81 && p[len + 1] == 0xEC) { len += 6; }     // sub esp, imm32
        else if (b >= 0xB8 && b <= 0xBF) { len += 5; }              // mov reg, imm32
        else if (b == 0x64 && p[len + 1] == 0xA1) { len += 6; }     // mov eax, fs:[imm32]
        else if (b == 0xA1) { len += 5; }                           // mov eax, [imm32]
        else if (b == 0x90) { len += 1; }                           // nop
        else { return 0; }
    }
    return len;
}

struct TrampHook {
    void* orig = nullptr;

    void Install(void* rawFn, void* detour) {
        if (!rawFn || !detour) return;
        BYTE* fn = ResolveForwardStub((BYTE*)rawFn);
        if (!fn) return;

        // 방법 1: Windows 표준 핫패치 프롤로그 (fn-5에 NOP/INT3 5바이트 + fn에 mov edi,edi)
        // 런타임 패치 해제 없이 완전 락프리·스레드 안전
        if (fn[0] == 0x8B && fn[1] == 0xFF &&
            IsPadByte(fn[-5]) && IsPadByte(fn[-4]) && IsPadByte(fn[-3]) &&
            IsPadByte(fn[-2]) && IsPadByte(fn[-1])) {
            DWORD oldProt = 0;
            if (VirtualProtect(fn - 5, 7, PAGE_EXECUTE_READWRITE, &oldProt)) {
                fn[-5] = 0xE9;
                INT32 rel = (INT32)((BYTE*)detour - fn);
                memcpy(fn - 4, &rel, 4);
                // short jmp -7 (EB F9)
                fn[0] = 0xEB;
                fn[1] = 0xF9;
                FlushInstructionCache(GetCurrentProcess(), fn - 5, 7);
                VirtualProtect(fn - 5, 7, oldProt, &oldProt);
                orig = (void*)(fn + 2);
                return;
            }
        }

        // 방법 2: FF 25 [iat] 스텁이 이미 Resolve되지 않았을 때를 대비한 일반 트램폴린
        size_t copyLen = CalcSafeCopyLen(fn);
        if (copyLen < 5 || copyLen > 16) {
            return; // 안전하지 않은 프롤로그는 건드리지 않음
        }

        BYTE* tramp = AllocTrampoline(copyLen + 5);
        if (!tramp) return;

        memcpy(tramp, fn, copyLen);
        tramp[copyLen] = 0xE9;
        INT32 backRel = (INT32)((fn + copyLen) - (tramp + copyLen + 5));
        memcpy(tramp + copyLen + 1, &backRel, 4);
        FlushInstructionCache(GetCurrentProcess(), tramp, copyLen + 5);

        DWORD oldProt = 0;
        if (VirtualProtect(fn, 5, PAGE_EXECUTE_READWRITE, &oldProt)) {
            fn[0] = 0xE9;
            INT32 rel = (INT32)((BYTE*)detour - (fn + 5));
            memcpy(fn + 1, &rel, 4);
            FlushInstructionCache(GetCurrentProcess(), fn, 5);
            VirtualProtect(fn, 5, oldProt, &oldProt);
            orig = (void*)tramp;
        }
    }
};

static TrampHook g_hCreateFontA, g_hCreateFontIndirectA, g_hGetGlyphOutlineA;
static TrampHook g_hCreateWindowExA;
static TrampHook g_hMB2WC, g_hIsDBCS;
static TrampHook g_hCreateFileA, g_hCreateFileW;
static TrampHook g_hCreateDirA, g_hCreateDirW;
static TrampHook g_hGetFileAttrA, g_hGetFileAttrW;
static TrampHook g_hSetFileAttrA, g_hSetFileAttrW;
static TrampHook g_hDeleteFileA, g_hDeleteFileW;
static TrampHook g_hMoveFileA, g_hMoveFileW;
static TrampHook g_hCopyFileA, g_hCopyFileW;
static TrampHook g_hFindFirstA;
static TrampHook g_hGetPrivIntA, g_hGetPrivStrA, g_hWritePrivStrA;

static WNDPROC g_origWndProc = nullptr;

// ---- 3. 세이브 경로 우회 (\AIL\<깨진폴더> -> \AIL\HANINYOU) ----
using CreateDirA_t = BOOL(WINAPI*)(LPCSTR, LPSECURITY_ATTRIBUTES);
using CreateDirW_t = BOOL(WINAPI*)(LPCWSTR, LPSECURITY_ATTRIBUTES);

static bool RedirectSavePathA(const char* src, char* dst, size_t dstSize, bool ensureDir) {
    if (!src || !src[0]) return false;
    const char* p = src;
    const char* found = nullptr;
    while (*p) {
        if ((p[0] == '\\' || p[0] == '/') &&
            ToLowerA(p[1]) == 'a' && ToLowerA(p[2]) == 'i' && ToLowerA(p[3]) == 'l' &&
            (p[4] == '\\' || p[4] == '/')) {
            found = p + 5;
            break;
        }
        ++p;
    }
    if (!found) return false;
    const char* segEnd = found;
    while (*segEnd && *segEnd != '\\' && *segEnd != '/') ++segEnd;
    bool needsRedirect = false;
    for (const char* q = found; q < segEnd; ++q) {
        unsigned char ch = (unsigned char)*q;
        if (ch >= 0x80 || ch == '?') { needsRedirect = true; break; }
    }
    if (!needsRedirect) return false;
    size_t prefixLen = (size_t)(found - src);
    size_t folderLen = (size_t)lstrlenA(kSaveFolderA);
    size_t tailLen   = (size_t)lstrlenA(segEnd);
    if (prefixLen + folderLen + tailLen + 1 > dstSize) return false;
    memcpy(dst, src, prefixLen);
    memcpy(dst + prefixLen, kSaveFolderA, folderLen);
    memcpy(dst + prefixLen + folderLen, segEnd, tailLen + 1);
    if (ensureDir) {
        char dirBuf[MAX_PATH];
        memcpy(dirBuf, src, prefixLen);
        memcpy(dirBuf + prefixLen, kSaveFolderA, folderLen);
        dirBuf[prefixLen + folderLen] = '\0';
        if (g_hCreateDirA.orig) {
            ((CreateDirA_t)g_hCreateDirA.orig)(dirBuf, nullptr);
        } else {
            CreateDirectoryA(dirBuf, nullptr);
        }
    }
    return true;
}

static bool RedirectSavePathW(const wchar_t* src, wchar_t* dst, size_t dstChars, bool ensureDir) {
    if (!src || !src[0]) return false;
    const wchar_t* p = src;
    const wchar_t* found = nullptr;
    while (*p) {
        if ((p[0] == L'\\' || p[0] == L'/') &&
            ToLowerW(p[1]) == L'a' && ToLowerW(p[2]) == L'i' && ToLowerW(p[3]) == L'l' &&
            (p[4] == L'\\' || p[4] == L'/')) {
            found = p + 5;
            break;
        }
        ++p;
    }
    if (!found) return false;
    const wchar_t* segEnd = found;
    while (*segEnd && *segEnd != L'\\' && *segEnd != L'/') ++segEnd;
    bool needsRedirect = false;
    for (const wchar_t* q = found; q < segEnd; ++q) {
        if (*q >= 0x80 || *q == L'?') { needsRedirect = true; break; }
    }
    if (!needsRedirect) return false;
    size_t prefixLen = (size_t)(found - src);
    size_t folderLen = (size_t)lstrlenW(kSaveFolderW);
    size_t tailLen   = (size_t)lstrlenW(segEnd);
    if (prefixLen + folderLen + tailLen + 1 > dstChars) return false;
    memcpy(dst, src, prefixLen * sizeof(wchar_t));
    memcpy(dst + prefixLen, kSaveFolderW, folderLen * sizeof(wchar_t));
    memcpy(dst + prefixLen + folderLen, segEnd, (tailLen + 1) * sizeof(wchar_t));
    if (ensureDir) {
        wchar_t dirBuf[MAX_PATH];
        memcpy(dirBuf, src, prefixLen * sizeof(wchar_t));
        memcpy(dirBuf + prefixLen, kSaveFolderW, folderLen * sizeof(wchar_t));
        dirBuf[prefixLen + folderLen] = L'\0';
        if (g_hCreateDirW.orig) {
            ((CreateDirW_t)g_hCreateDirW.orig)(dirBuf, nullptr);
        } else {
            CreateDirectoryW(dirBuf, nullptr);
        }
    }
    return true;
}

// ---- 4. 화자명 / 기호 1:1 매핑 ----
static UINT MapSpeakerChar(UINT uChar) {
    switch (uChar) {
        case 0x8DB9: return 0xBBE7; // 沙 -> 사
        case 0x9785: return 0xB6F3; // 羅 -> 라
        case 0xE49D: return 0xB8B6; // 茉 -> 마
        case 0x9798: return 0xB8AE; // 利 -> 리
        case 0xE4BB: return 0xB8AE; // 莉 -> 리
        case 0x8D81: return 0xC4AB; // 香 -> 카
        case 0x9044: return 0xBFC0; // 織 -> 오
        case 0x979D: return 0xB8AE; // 理 -> 리
        case 0x9553: return 0xC0AF; // 百 -> 유
        case 0x8D87: return 0xB8AE; // 合 -> 리
        case 0x88A8: return 0xBEC6; // 葵 (닲) -> 아 (1:1 한계상 첫 글자)
        case 0x91E5: return 0xBFC0; // 大 (묈) -> 오 (大塚 -> 오츠)
        case 0x92CB: return 0xC3F7; // 塚 (믆) -> 츠 (大塚 -> 오츠)
        case 0x9363: return 0xB4D9; // 田 (밹) -> 다 (織田 -> 오다)
        case 0x82B3: return 0xBBE7; // さ -> 사
        case 0x82AD: return 0xC4ED; // く -> 쿠
        case 0x82E7: return 0xB6F3; // ら -> 라
        case 0x81A5: return 0xA1E5; // ▼ (겈) -> ▼
        case 0x81A4: return 0xA1E4; // ▽ -> ▽
        case 0x819F: return 0xA1DF; // ◆ -> ◆
        case 0x819E: return 0xA1DE; // ◇ -> ◇
        case 0x819C: return 0xA1DC; // ● -> ●
        case 0x819B: return 0xA1DB; // ○ -> ○
        case 0x8179: return 0xA1BC; // 【 (걓) -> 【
        case 0x817A: return 0xA1BD; // 】 (걕) -> 】
        case 0x8175: return 0xA1B8; // 「 (걏) -> 「
        case 0x8176: return 0xA1B9; // 」 (걐) -> 」
        case 0x8177: return 0xA1BA; // 『 (걑) -> 『
        case 0x8178: return 0xA1BB; // 』 (걒) -> 』
        case 0x8169: return 0xA3A8; // （ -> （
        case 0x816A: return 0xA3A9; // ） -> ）
        case 0x816D: return 0xA3DB; // ［ -> ［
        case 0x816E: return 0xA3DD; // ］ -> ］
        case 0x8173: return 0xA1B6; // 《 -> 《
        case 0x8174: return 0xA1B7; // 》 -> 》
        case 0x8171: return 0xA1B4; // 〈 -> 〈
        case 0x8172: return 0xA1B5; // 〉 -> 〉
        case 0x9052: return 0xBDC9; // 審 -> 심
        case 0x94BB: return 0xC6C7; // 判 -> 판
        case 0x8EE5: return 0xC1D6; // 主 -> 주
        case 0x8F97: return 0xBFA9; // 女 -> 여
        case 0x8E71: return 0xC0DA; // 子 -> 자
        case 0x926A: return 0xB3B2; // 男 -> 남
        case 0x90B6: return 0xC7D0; // 生 -> 학
        case 0x936B: return 0xBBFD; // 徒 -> 생
        case 0x9594: return 0xBACE; // 部 -> 부
        case 0x88F5: return 0xBFF8; // 員 -> 원
        case 0x90AB: return 0xBCBA; // 性 -> 성
        case 0x8BB3: return 0xB1B3; // 教 -> 교
        case 0x8E74: return 0xBBE7; // 師 -> 사
        case 0x9358: return 0xC1A1; // 店 -> 점
        case 0x92B7: return 0xC0E5; // 長 -> 장
        case 0x8FE6: return 0xBDC2; // 乗 -> 승
        case 0x8B71: return 0xB0B4; // 客 -> 객
        case 0x8ACF: return 0xB0FC; // 観 -> 관
        case 0x8EE7: return 0xBCF6; // 守 -> 수
        case 0x8C78: return 0xB0E6; // 警 -> 경
        case 0x8AAF: return 0xB0FC; // 官 -> 관
        case 0x9153: return 0xC0FC; // 全 -> 전
        case 0x88E3: return 0xC0C7; // 医 -> 의
        case 0x8CA2: return 0xB0B3; // 犬 -> 개
        case 0x95EA: return 0xB8F0; // 母 -> 모
        case 0x92ED: return 0xC1A6; // 弟 -> 제
        case 0x82CC: return 0xC0C7; // の -> 의
        case 0x8365: return 0xC5D7; // テ -> 테
        case 0x836A: return 0xB4CF; // ニ -> 니
        case 0x8358: return 0xBDBA; // ス -> 스
        case 0x8148: return 0xA3BF; // ？ -> ？
        case 0x8195: return 0xA3A6; // ＆ -> ＆
        case 0x8250: return 0xA3B1; // １ -> １
        case 0x8251: return 0xA3B2; // ２ -> ２
        case 0x8252: return 0xA3B3; // ３ -> ３
        case 0x8253: return 0xA3B4; // ４ -> ４
        case 0x8254: return 0xA3B5; // ５ -> ５
        case 0x8255: return 0xA3B6; // ６ -> ６
        case 0x8256: return 0xA3B7; // ７ -> ７
        case 0x815B: return 0xA1AA; // ー -> －
        case 0x826B: return 0xA3CC; // Ｌ -> Ｌ
        case 0x826E: return 0xA3CF; // Ｏ -> Ｏ
        case 0x8341: return 0xBEC6; // ア -> 아
        case 0x8343: return 0xC0CC; // イ -> 이
        case 0x8345: return 0xBFEE; // ウ -> 운
        case 0x834C: return 0xC5B0; // キ -> 키
        case 0x834E: return 0xC5A9; // ク -> 크
        case 0x8354: return 0xBBE7; // サ -> 사
        case 0x8356: return 0xBDC3; // シ -> 시
        case 0x835E: return 0xC5B8; // タ -> 타
        case 0x8367: return 0xC5E4; // ト -> 토
        case 0x8368: return 0xB5B5; // ド -> 도
        case 0x8369: return 0xB3AA; // ナ -> 나
        case 0x8376: return 0xC7C1; // プ -> 프
        case 0x837D: return 0xB8B6; // マ -> 마
        case 0x8381: return 0xB8DE; // メ -> 메
        case 0x8383: return 0xBEDF; // ャ -> 야
        case 0x8385: return 0xC0AF; // ュ -> 유
        case 0x8389: return 0xB6F3; // ラ -> 라
        case 0x838A: return 0xB8AE; // リ -> 리
        case 0x838D: return 0xB7CE; // ロ -> 로
        case 0x8393: return 0xA4A4; // ン -> ㄴ
        case 0x88E7: return 0xC0B0; // 育 -> 육
        case 0x895E: return 0xBFEE; // 運 -> 운
        case 0x89B9: return 0xC0BD; // 音 -> 음
        case 0x8A5F: return 0xC5B0; // 垣 -> 키
        case 0x8A77: return 0xC7D0; // 学 -> 학
        case 0x8AA5: return 0xC4AD; // 冠 -> 칸
        case 0x8AC7: return 0xB0FC; // 管 -> 관
        case 0x8B53: return 0xB1E2; // 鬼 -> 기
        case 0x8C9A: return 0xB0D5; // 建 -> 겐
        case 0x8D72: return 0xBEC6; // 荒 -> 아
        case 0x8E9B: return 0xC1F6; // 寺 -> 지
        case 0x8ED4: return 0xC2F7; // 車 -> 차
        case 0x8EE8: return 0xBCF6; // 手 -> 수
        case 0x8FB6: return 0xC0E5; // 掌 -> 장
        case 0x906C: return 0xC0CE; // 人 -> 인
        case 0x90BA: return 0xBCBA; // 声 -> 성
        case 0x91CC: return 0xC3BC; // 体 -> 체
        case 0x9242: return 0xB5E9; // 達 -> 들
        case 0x9271: return 0xC4A1; // 智 -> 치
        case 0x935D: return 0xC0FC; // 転 -> 전
        case 0x93AA: return 0xC5E4; // 頭 -> 토
        case 0x959B: return 0xBACE; // 副 -> 부
        case 0x96B3: return 0xBDC3; // 無 -> 시
        case 0x96BE: return 0xBEC6; // 明 -> 아
        case 0x96E7: return 0xBEDF; // 也 -> 야
        case 0x96F2: return 0xBEDF; // 薬 -> 야
        case 0x8145: return 0xA1A4; // ・ -> ·
        case 0x8265: return 0xA3C6; // Ｆ -> Ｆ
        case 0x8268: return 0xA3C9; // Ｉ -> Ｉ
        case 0x8272: return 0xA3D3; // Ｓ -> Ｓ
        case 0x8360: return 0xC4A1; // チ -> 치
        case 0x8380: return 0xB9AB; // ム -> 무
        case 0x838C: return 0xB7B9; // レ -> 레
        case 0x8394: return 0xBAEA; // ヴ -> 브
        default:     return uChar;
    }
}

// ---- 5. 강제 종료 우회 (X / Alt+F4 / 終了(E) 시에만 즉시 종료) ----
static LRESULT CALLBACK Hook_WndProc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp) {
    if (msg == WM_CLOSE || msg == WM_DESTROY || (msg == WM_SYSCOMMAND && (wp & 0xFFF0) == SC_CLOSE)) {
        ExitProcess(0);
    }
    return g_origWndProc ? CallWindowProcA(g_origWndProc, hwnd, msg, wp, lp) : DefWindowProcA(hwnd, msg, wp, lp);
}

// ---- 6. 락프리 후킹 함수들 (Patch(false/true) 없음) ----
using CreateFontA_t = HFONT(WINAPI*)(int,int,int,int,int,DWORD,DWORD,DWORD,DWORD,DWORD,DWORD,DWORD,DWORD,LPCSTR);
static HFONT WINAPI Hook_CreateFontA(int h,int w,int esc,int ori,int wt,DWORD it,DWORD ul,DWORD so,DWORD cs,DWORD op,DWORD cp,DWORD q,DWORD pf,LPCSTR face) {
    if (cs == SHIFTJIS_CHARSET || cs == DEFAULT_CHARSET) cs = HANGEUL_CHARSET;
    if (!face || !face[0] || (unsigned char)face[0] >= 0x80) face = kKoreanFont;
    return ((CreateFontA_t)g_hCreateFontA.orig)(h,w,esc,ori,wt,it,ul,so,cs,op,cp,q,pf,face);
}

using CreateFontIndirectA_t = HFONT(WINAPI*)(const LOGFONTA*);
static HFONT WINAPI Hook_CreateFontIndirectA(const LOGFONTA* lplf) {
    LOGFONTA lf{};
    if (lplf) {
        lf = *lplf;
        if (lf.lfCharSet == SHIFTJIS_CHARSET || lf.lfCharSet == DEFAULT_CHARSET) lf.lfCharSet = HANGEUL_CHARSET;
        if (!lf.lfFaceName[0] || (unsigned char)lf.lfFaceName[0] >= 0x80) lstrcpynA(lf.lfFaceName, kKoreanFont, LF_FACESIZE);
    }
    return ((CreateFontIndirectA_t)g_hCreateFontIndirectA.orig)(lplf ? &lf : nullptr);
}

using GetGlyphOutlineA_t = DWORD(WINAPI*)(HDC,UINT,UINT,LPGLYPHMETRICS,DWORD,LPVOID,const MAT2*);
static UINT g_prev2RawGlyph = 0;
static UINT g_prevRawGlyph  = 0;
static UINT g_curRawGlyph   = 0;
static DWORD WINAPI Hook_GetGlyphOutlineA(HDC hdc,UINT uChar,UINT fuFormat,LPGLYPHMETRICS lpgm,DWORD cjBuffer,LPVOID pvBuffer,const MAT2* lpmat2) {
    UINT rawChar = uChar;
    if (rawChar != g_curRawGlyph) {
        g_prev2RawGlyph = g_prevRawGlyph;
        g_prevRawGlyph  = g_curRawGlyph;
        g_curRawGlyph   = rawChar;
    }
    // 【アナウンス】 -> 【아나운서】 (다른 단어의 ン/ス에는 영향 없음)
    if (rawChar == 0x8345) {
        uChar = 0xBFEE; // ウ -> 운
    } else if (rawChar == 0x8393 && g_prevRawGlyph == 0x8345) {
        uChar = 0xBCAD; // ン (ウ 뒤) -> 서
    } else if (rawChar == 0x8358 && g_prevRawGlyph == 0x8393 && g_prev2RawGlyph == 0x8345) {
        uChar = 0x20;   // ス (ウ+ン 뒤) -> 공백
    } else {
        uChar = MapSpeakerChar(uChar);
    }
    return ((GetGlyphOutlineA_t)g_hGetGlyphOutlineA.orig)(hdc,uChar,fuFormat,lpgm,cjBuffer,pvBuffer,lpmat2);
}

using CreateWindowExA_t = HWND(WINAPI*)(DWORD,LPCSTR,LPCSTR,DWORD,int,int,int,int,HWND,HMENU,HINSTANCE,LPVOID);
static HWND WINAPI Hook_CreateWindowExA(DWORD ex,LPCSTR cls,LPCSTR name,DWORD style,int x,int y,int w,int h,HWND parent,HMENU menu,HINSTANCE inst,LPVOID param) {
    bool isMain = false;
    if (name && (unsigned char)name[0] == 0x88 && (unsigned char)name[1] == 0xA4 &&
        (unsigned char)name[2] == 0x97 && (unsigned char)name[3] == 0x7E) {
        name = kWindowTitle;
        isMain = true;
    }
    HWND r = ((CreateWindowExA_t)g_hCreateWindowExA.orig)(ex,cls,name,style,x,y,w,h,parent,menu,inst,param);
    if (isMain && r && !g_origWndProc) {
        g_origWndProc = (WNDPROC)SetWindowLongPtrA(r, GWLP_WNDPROC, (LONG_PTR)Hook_WndProc);
    }
    return r;
}

using MB2WC_t = int(WINAPI*)(UINT,DWORD,LPCCH,int,LPWSTR,int);
static int WINAPI Hook_MB2WC(UINT cp,DWORD fl,LPCCH src,int sl,LPWSTR dst,int dl) {
    if (cp == 932) cp = 949;
    return ((MB2WC_t)g_hMB2WC.orig)(cp,fl,src,sl,dst,dl);
}

static BOOL WINAPI Hook_IsDBCS(BYTE c) {
    return (c >= 0x81 && c <= 0xFE) ? TRUE : FALSE;
}

using CreateFileA_t = HANDLE(WINAPI*)(LPCSTR,DWORD,DWORD,LPSECURITY_ATTRIBUTES,DWORD,DWORD,HANDLE);
static HANDLE WINAPI Hook_CreateFileA(LPCSTR fn,DWORD acc,DWORD share,LPSECURITY_ATTRIBUTES sa,DWORD disp,DWORD flags,HANDLE tmpl) {
    char buf[MAX_PATH];
    bool redir = RedirectSavePathA(fn, buf, MAX_PATH, true);
    return ((CreateFileA_t)g_hCreateFileA.orig)(redir ? buf : fn,acc,share,sa,disp,flags,tmpl);
}

using CreateFileW_t = HANDLE(WINAPI*)(LPCWSTR,DWORD,DWORD,LPSECURITY_ATTRIBUTES,DWORD,DWORD,HANDLE);
static HANDLE WINAPI Hook_CreateFileW(LPCWSTR fn,DWORD acc,DWORD share,LPSECURITY_ATTRIBUTES sa,DWORD disp,DWORD flags,HANDLE tmpl) {
    wchar_t buf[MAX_PATH];
    bool redir = RedirectSavePathW(fn, buf, MAX_PATH, true);
    return ((CreateFileW_t)g_hCreateFileW.orig)(redir ? buf : fn,acc,share,sa,disp,flags,tmpl);
}

static BOOL WINAPI Hook_CreateDirA(LPCSTR path,LPSECURITY_ATTRIBUTES sa) {
    char buf[MAX_PATH];
    bool redir = RedirectSavePathA(path, buf, MAX_PATH, false);
    return ((CreateDirA_t)g_hCreateDirA.orig)(redir ? buf : path, sa);
}

static BOOL WINAPI Hook_CreateDirW(LPCWSTR path,LPSECURITY_ATTRIBUTES sa) {
    wchar_t buf[MAX_PATH];
    bool redir = RedirectSavePathW(path, buf, MAX_PATH, false);
    return ((CreateDirW_t)g_hCreateDirW.orig)(redir ? buf : path, sa);
}

using GetFileAttrA_t = DWORD(WINAPI*)(LPCSTR);
static DWORD WINAPI Hook_GetFileAttrA(LPCSTR fn) {
    char buf[MAX_PATH];
    bool redir = RedirectSavePathA(fn, buf, MAX_PATH, false);
    return ((GetFileAttrA_t)g_hGetFileAttrA.orig)(redir ? buf : fn);
}

using GetFileAttrW_t = DWORD(WINAPI*)(LPCWSTR);
static DWORD WINAPI Hook_GetFileAttrW(LPCWSTR fn) {
    wchar_t buf[MAX_PATH];
    bool redir = RedirectSavePathW(fn, buf, MAX_PATH, false);
    return ((GetFileAttrW_t)g_hGetFileAttrW.orig)(redir ? buf : fn);
}

using SetFileAttrA_t = BOOL(WINAPI*)(LPCSTR,DWORD);
static BOOL WINAPI Hook_SetFileAttrA(LPCSTR fn,DWORD attr) {
    char buf[MAX_PATH];
    bool redir = RedirectSavePathA(fn, buf, MAX_PATH, false);
    return ((SetFileAttrA_t)g_hSetFileAttrA.orig)(redir ? buf : fn, attr);
}

using SetFileAttrW_t = BOOL(WINAPI*)(LPCWSTR,DWORD);
static BOOL WINAPI Hook_SetFileAttrW(LPCWSTR fn,DWORD attr) {
    wchar_t buf[MAX_PATH];
    bool redir = RedirectSavePathW(fn, buf, MAX_PATH, false);
    return ((SetFileAttrW_t)g_hSetFileAttrW.orig)(redir ? buf : fn, attr);
}

using DeleteFileA_t = BOOL(WINAPI*)(LPCSTR);
static BOOL WINAPI Hook_DeleteFileA(LPCSTR fn) {
    char buf[MAX_PATH];
    bool redir = RedirectSavePathA(fn, buf, MAX_PATH, false);
    return ((DeleteFileA_t)g_hDeleteFileA.orig)(redir ? buf : fn);
}

using DeleteFileW_t = BOOL(WINAPI*)(LPCWSTR);
static BOOL WINAPI Hook_DeleteFileW(LPCWSTR fn) {
    wchar_t buf[MAX_PATH];
    bool redir = RedirectSavePathW(fn, buf, MAX_PATH, false);
    return ((DeleteFileW_t)g_hDeleteFileW.orig)(redir ? buf : fn);
}

using MoveFileA_t = BOOL(WINAPI*)(LPCSTR,LPCSTR);
static BOOL WINAPI Hook_MoveFileA(LPCSTR src,LPCSTR dst) {
    char b1[MAX_PATH], b2[MAX_PATH];
    bool r1 = RedirectSavePathA(src, b1, MAX_PATH, true);
    bool r2 = RedirectSavePathA(dst, b2, MAX_PATH, true);
    return ((MoveFileA_t)g_hMoveFileA.orig)(r1 ? b1 : src, r2 ? b2 : dst);
}

using MoveFileW_t = BOOL(WINAPI*)(LPCWSTR,LPCWSTR);
static BOOL WINAPI Hook_MoveFileW(LPCWSTR src,LPCWSTR dst) {
    wchar_t b1[MAX_PATH], b2[MAX_PATH];
    bool r1 = RedirectSavePathW(src, b1, MAX_PATH, true);
    bool r2 = RedirectSavePathW(dst, b2, MAX_PATH, true);
    return ((MoveFileW_t)g_hMoveFileW.orig)(r1 ? b1 : src, r2 ? b2 : dst);
}

using CopyFileA_t = BOOL(WINAPI*)(LPCSTR,LPCSTR,BOOL);
static BOOL WINAPI Hook_CopyFileA(LPCSTR src,LPCSTR dst,BOOL failIfExists) {
    char b1[MAX_PATH], b2[MAX_PATH];
    bool r1 = RedirectSavePathA(src, b1, MAX_PATH, false);
    bool r2 = RedirectSavePathA(dst, b2, MAX_PATH, true);
    return ((CopyFileA_t)g_hCopyFileA.orig)(r1 ? b1 : src, r2 ? b2 : dst, failIfExists);
}

using CopyFileW_t = BOOL(WINAPI*)(LPCWSTR,LPCWSTR,BOOL);
static BOOL WINAPI Hook_CopyFileW(LPCWSTR src,LPCWSTR dst,BOOL failIfExists) {
    wchar_t b1[MAX_PATH], b2[MAX_PATH];
    bool r1 = RedirectSavePathW(src, b1, MAX_PATH, false);
    bool r2 = RedirectSavePathW(dst, b2, MAX_PATH, true);
    return ((CopyFileW_t)g_hCopyFileW.orig)(r1 ? b1 : src, r2 ? b2 : dst, failIfExists);
}

using FindFirstFileA_t = HANDLE(WINAPI*)(LPCSTR,LPWIN32_FIND_DATAA);
static HANDLE WINAPI Hook_FindFirstFileA(LPCSTR fn,LPWIN32_FIND_DATAA data) {
    char buf[MAX_PATH];
    bool redir = RedirectSavePathA(fn, buf, MAX_PATH, false);
    return ((FindFirstFileA_t)g_hFindFirstA.orig)(redir ? buf : fn, data);
}

using GetPrivIntA_t = UINT(WINAPI*)(LPCSTR,LPCSTR,INT,LPCSTR);
static UINT WINAPI Hook_GetPrivIntA(LPCSTR app,LPCSTR key,INT defVal,LPCSTR fn) {
    char buf[MAX_PATH];
    bool redir = RedirectSavePathA(fn, buf, MAX_PATH, false);
    return ((GetPrivIntA_t)g_hGetPrivIntA.orig)(app,key,defVal,redir ? buf : fn);
}

using GetPrivStrA_t = DWORD(WINAPI*)(LPCSTR,LPCSTR,LPCSTR,LPSTR,DWORD,LPCSTR);
static DWORD WINAPI Hook_GetPrivStrA(LPCSTR app,LPCSTR key,LPCSTR defVal,LPSTR ret,DWORD sz,LPCSTR fn) {
    char buf[MAX_PATH];
    bool redir = RedirectSavePathA(fn, buf, MAX_PATH, false);
    return ((GetPrivStrA_t)g_hGetPrivStrA.orig)(app,key,defVal,ret,sz,redir ? buf : fn);
}

using WritePrivStrA_t = BOOL(WINAPI*)(LPCSTR,LPCSTR,LPCSTR,LPCSTR);
static BOOL WINAPI Hook_WritePrivStrA(LPCSTR app,LPCSTR key,LPCSTR val,LPCSTR fn) {
    char buf[MAX_PATH];
    bool redir = RedirectSavePathA(fn, buf, MAX_PATH, true);
    return ((WritePrivStrA_t)g_hWritePrivStrA.orig)(app,key,val,redir ? buf : fn);
}

// ---- 7. 0으로 나누기 예외(0xC0000094, Haninyou.exe+0x15e64) 안전 우회 ----
static BYTE* g_exeBase = nullptr;
static size_t CalcDivInsnLen(const BYTE* ip, bool* outIsByte, bool* outIsWord) {
    size_t i = 0;
    bool isWord = false;
    if (ip[i] == 0x66) { isWord = true; ++i; }
    BYTE op = ip[i];
    if (op != 0xF6 && op != 0xF7) return 0;
    ++i;
    BYTE modrm = ip[i++];
    BYTE reg = (modrm >> 3) & 7;
    if (reg != 6 && reg != 7) return 0; // DIV / IDIV only
    BYTE mod = (modrm >> 6) & 3;
    BYTE rm  = modrm & 7;
    if (mod != 3 && rm == 4) {
        BYTE sib = ip[i++];
        if (mod == 0 && (sib & 7) == 5) i += 4;
    }
    if (mod == 0 && rm == 5) i += 4;
    else if (mod == 1) i += 1;
    else if (mod == 2) i += 4;
    if (outIsByte) *outIsByte = (op == 0xF6);
    if (outIsWord) *outIsWord = isWord;
    return i;
}

static LONG CALLBACK VehDivZeroHandler(PEXCEPTION_POINTERS info) {
    if (!info || !info->ExceptionRecord || !info->ContextRecord) return EXCEPTION_CONTINUE_SEARCH;
    if (info->ExceptionRecord->ExceptionCode != EXCEPTION_INT_DIVIDE_BY_ZERO) return EXCEPTION_CONTINUE_SEARCH;
    if (!g_exeBase) g_exeBase = (BYTE*)GetModuleHandleA(nullptr);
    BYTE* ip = (BYTE*)info->ContextRecord->Eip;
    if (ip != g_exeBase + 0x15e64) return EXCEPTION_CONTINUE_SEARCH;
    bool isByte = false, isWord = false;
    size_t len = CalcDivInsnLen(ip, &isByte, &isWord);
    if (len == 0) return EXCEPTION_CONTINUE_SEARCH;
    if (isByte) {
        info->ContextRecord->Eax &= 0xFFFF0000;
    } else if (isWord) {
        info->ContextRecord->Eax &= 0xFFFF0000;
        info->ContextRecord->Edx &= 0xFFFF0000;
    } else {
        info->ContextRecord->Eax = 0;
        info->ContextRecord->Edx = 0;
    }
    info->ContextRecord->Eip += (DWORD)len;
    return EXCEPTION_CONTINUE_EXECUTION;
}

BOOL APIENTRY DllMain(HMODULE hModule, DWORD reason, LPVOID) {
    if (reason == DLL_PROCESS_ATTACH) {
        DisableThreadLibraryCalls(hModule);
        g_exeBase = (BYTE*)GetModuleHandleA(nullptr);
        AddVectoredExceptionHandler(1, VehDivZeroHandler);
        HMODULE gdi = GetModuleHandleA("gdi32.dll");
        if (!gdi) gdi = LoadLibraryA("gdi32.dll");
        if (gdi) {
            g_hCreateFontA.Install((void*)GetProcAddress(gdi, "CreateFontA"), (void*)Hook_CreateFontA);
            g_hCreateFontIndirectA.Install((void*)GetProcAddress(gdi, "CreateFontIndirectA"), (void*)Hook_CreateFontIndirectA);
            g_hGetGlyphOutlineA.Install((void*)GetProcAddress(gdi, "GetGlyphOutlineA"), (void*)Hook_GetGlyphOutlineA);
        }
        HMODULE u32 = GetModuleHandleA("user32.dll");
        if (!u32) u32 = LoadLibraryA("user32.dll");
        if (u32) {
            g_hCreateWindowExA.Install((void*)GetProcAddress(u32, "CreateWindowExA"), (void*)Hook_CreateWindowExA);
        }
        HMODULE k32 = GetModuleHandleA("kernel32.dll");
        if (k32) {
            g_hMB2WC.Install((void*)GetProcAddress(k32, "MultiByteToWideChar"), (void*)Hook_MB2WC);
            g_hIsDBCS.Install((void*)GetProcAddress(k32, "IsDBCSLeadByte"), (void*)Hook_IsDBCS);
            g_hCreateFileA.Install((void*)GetProcAddress(k32, "CreateFileA"), (void*)Hook_CreateFileA);
            g_hCreateFileW.Install((void*)GetProcAddress(k32, "CreateFileW"), (void*)Hook_CreateFileW);
            g_hCreateDirA.Install((void*)GetProcAddress(k32, "CreateDirectoryA"), (void*)Hook_CreateDirA);
            g_hCreateDirW.Install((void*)GetProcAddress(k32, "CreateDirectoryW"), (void*)Hook_CreateDirW);
            g_hGetFileAttrA.Install((void*)GetProcAddress(k32, "GetFileAttributesA"), (void*)Hook_GetFileAttrA);
            g_hGetFileAttrW.Install((void*)GetProcAddress(k32, "GetFileAttributesW"), (void*)Hook_GetFileAttrW);
            g_hSetFileAttrA.Install((void*)GetProcAddress(k32, "SetFileAttributesA"), (void*)Hook_SetFileAttrA);
            g_hSetFileAttrW.Install((void*)GetProcAddress(k32, "SetFileAttributesW"), (void*)Hook_SetFileAttrW);
            g_hDeleteFileA.Install((void*)GetProcAddress(k32, "DeleteFileA"), (void*)Hook_DeleteFileA);
            g_hDeleteFileW.Install((void*)GetProcAddress(k32, "DeleteFileW"), (void*)Hook_DeleteFileW);
            g_hMoveFileA.Install((void*)GetProcAddress(k32, "MoveFileA"), (void*)Hook_MoveFileA);
            g_hMoveFileW.Install((void*)GetProcAddress(k32, "MoveFileW"), (void*)Hook_MoveFileW);
            g_hCopyFileA.Install((void*)GetProcAddress(k32, "CopyFileA"), (void*)Hook_CopyFileA);
            g_hCopyFileW.Install((void*)GetProcAddress(k32, "CopyFileW"), (void*)Hook_CopyFileW);
            g_hFindFirstA.Install((void*)GetProcAddress(k32, "FindFirstFileA"), (void*)Hook_FindFirstFileA);
            g_hGetPrivIntA.Install((void*)GetProcAddress(k32, "GetPrivateProfileIntA"), (void*)Hook_GetPrivIntA);
            g_hGetPrivStrA.Install((void*)GetProcAddress(k32, "GetPrivateProfileStringA"), (void*)Hook_GetPrivStrA);
            g_hWritePrivStrA.Install((void*)GetProcAddress(k32, "WritePrivateProfileStringA"), (void*)Hook_WritePrivStrA);
        }
    }
    return TRUE;
}
