#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <string.h>

// CP949 encoded constants (avoids compiler encoding issues)
static const char*    kKoreanFont  = "\xb1\xbc\xb8\xb2"; // "굴림"
static const char*    kWindowTitle = "\xbe\xd6\xbf\xe5\xc0\xc7\x20\xc7\xd1\xb0\xa1\xbf\xee\xb5\xa5\x2c\x20\xc0\xbd\xb0\xfa\x20\xbe\xe7\xc0\xc7\x20\xc5\xeb\xb0\xee\x20\x5b\xc7\xd1\xb1\xdb\xc6\xd0\xc4\xa1\x5d";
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

// ---- 2. 공용 인라인 후킹 ----
struct InlineHook {
    BYTE* target = nullptr;
    BYTE  orig[5] = {};
    BYTE  jmp[5] = {};
    CRITICAL_SECTION cs;

    void Install(void* fn, void* detour) {
        if (!fn) return;
        InitializeCriticalSection(&cs);
        target = (BYTE*)fn;
        DWORD oldProt;
        VirtualProtect(target, 5, PAGE_EXECUTE_READWRITE, &oldProt);
        memcpy(orig, target, 5);
        jmp[0] = 0xE9;
        DWORD rel = (DWORD)((BYTE*)detour - (target + 5));
        memcpy(jmp + 1, &rel, 4);
        memcpy(target, jmp, 5);
        FlushInstructionCache(GetCurrentProcess(), target, 5);
        VirtualProtect(target, 5, oldProt, &oldProt);
    }

    void Patch(bool enable) {
        DWORD oldProt;
        VirtualProtect(target, 5, PAGE_EXECUTE_READWRITE, &oldProt);
        memcpy(target, enable ? jmp : orig, 5);
        FlushInstructionCache(GetCurrentProcess(), target, 5);
        VirtualProtect(target, 5, oldProt, &oldProt);
    }
};

static InlineHook g_hCreateFontA, g_hCreateFontIndirectA, g_hGetGlyphOutlineA;
static InlineHook g_hTextOutA, g_hExtTextOutA, g_hDrawTextA;
static InlineHook g_hCreateWindowExA, g_hMessageBoxA;
static InlineHook g_hMB2WC, g_hIsDBCS;
static InlineHook g_hCreateFileA, g_hCreateFileW;
static InlineHook g_hCreateDirA, g_hCreateDirW;
static InlineHook g_hGetFileAttrA, g_hGetFileAttrW;
static InlineHook g_hSetFileAttrA, g_hSetFileAttrW;
static InlineHook g_hDeleteFileA, g_hDeleteFileW;
static InlineHook g_hMoveFileA, g_hMoveFileW;
static InlineHook g_hCopyFileA, g_hCopyFileW;
static InlineHook g_hFindFirstA;
static InlineHook g_hGetPrivIntA, g_hGetPrivStrA, g_hWritePrivStrA;

static WNDPROC g_origWndProc = nullptr;

// ---- 3. 세이브 경로 우회 (\AIL\<깨진폴더> -> \AIL\HANINYOU) ----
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
        CreateDirectoryA(dirBuf, nullptr);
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
        CreateDirectoryW(dirBuf, nullptr);
    }
    return true;
}

// ---- 4. 화자명 1:1 매핑 ----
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

using MessageBoxA_t = int(WINAPI*)(HWND,LPCSTR,LPCSTR,UINT);
static int WINAPI Hook_MessageBoxA(HWND hWnd, LPCSTR lpText, LPCSTR lpCaption, UINT uType) {
    EnterCriticalSection(&g_hMessageBoxA.cs);
    g_hMessageBoxA.Patch(false);
    int r = ((MessageBoxA_t)g_hMessageBoxA.target)(hWnd, lpText, lpCaption, uType);
    g_hMessageBoxA.Patch(true);
    LeaveCriticalSection(&g_hMessageBoxA.cs);
    return r;
}

// ---- 6. 후킹 함수들 ----
using CreateFontA_t = HFONT(WINAPI*)(int,int,int,int,int,DWORD,DWORD,DWORD,DWORD,DWORD,DWORD,DWORD,DWORD,LPCSTR);
static HFONT WINAPI Hook_CreateFontA(int h,int w,int esc,int ori,int wt,DWORD it,DWORD ul,DWORD so,DWORD cs,DWORD op,DWORD cp,DWORD q,DWORD pf,LPCSTR face) {
    if (cs == SHIFTJIS_CHARSET || cs == DEFAULT_CHARSET) cs = HANGEUL_CHARSET;
    if (!face || !face[0] || (unsigned char)face[0] >= 0x80) face = kKoreanFont;
    EnterCriticalSection(&g_hCreateFontA.cs);
    g_hCreateFontA.Patch(false);
    HFONT r = ((CreateFontA_t)g_hCreateFontA.target)(h,w,esc,ori,wt,it,ul,so,cs,op,cp,q,pf,face);
    g_hCreateFontA.Patch(true);
    LeaveCriticalSection(&g_hCreateFontA.cs);
    return r;
}

using CreateFontIndirectA_t = HFONT(WINAPI*)(const LOGFONTA*);
static HFONT WINAPI Hook_CreateFontIndirectA(const LOGFONTA* lplf) {
    LOGFONTA lf{};
    if (lplf) {
        lf = *lplf;
        if (lf.lfCharSet == SHIFTJIS_CHARSET || lf.lfCharSet == DEFAULT_CHARSET) lf.lfCharSet = HANGEUL_CHARSET;
        if (!lf.lfFaceName[0] || (unsigned char)lf.lfFaceName[0] >= 0x80) lstrcpynA(lf.lfFaceName, kKoreanFont, LF_FACESIZE);
    }
    EnterCriticalSection(&g_hCreateFontIndirectA.cs);
    g_hCreateFontIndirectA.Patch(false);
    HFONT r = ((CreateFontIndirectA_t)g_hCreateFontIndirectA.target)(lplf ? &lf : nullptr);
    g_hCreateFontIndirectA.Patch(true);
    LeaveCriticalSection(&g_hCreateFontIndirectA.cs);
    return r;
}

// 세이브/로드 빈 슬롯 감지용 11글자 링 버퍼 ("--/-- --:--" 직후 깨진 문구 -> "빈슬롯")
static char g_glyphHist[12] = {};
static int  g_emptyIdx = -1;
static bool g_emptyStarted = false;

static UINT PeekEmptySlotReplacement(UINT uChar, int idx, bool started) {
    if (idx < 0) return uChar;
    if (uChar == ' ' || uChar == 0x8140 || uChar == 0xA1A1) return 0x0020;
    if (!started && (uChar >= '0' && uChar <= '9')) return uChar;
    static const UINT kRep[3] = { 0xBAF3, 0xBDBD, 0xB7D4 }; // 빈, 슬, 롯
    if (idx < 3) return kRep[idx];
    return 0x0020;
}

static UINT FilterGlyphChar(UINT uChar, bool advance) {
    // 1. 빈 슬롯 문구 상태 처리
    if (g_emptyIdx >= 0) {
        if ((uChar >= '0' && uChar <= '9') || uChar == '/' || uChar == ':') {
            if (advance) { g_emptyIdx = -1; g_emptyStarted = false; }
        } else {
            UINT mapped = PeekEmptySlotReplacement(uChar, g_emptyIdx, g_emptyStarted);
            if (advance) {
                if (uChar != ' ' && uChar != 0x8140 && uChar != 0xA1A1) {
                    g_emptyStarted = true;
                    g_emptyIdx++;
                    if (g_emptyIdx >= 10) { g_emptyIdx = -1; g_emptyStarted = false; }
                }
            }
            return mapped;
        }
    }
    // 2. "--/-- --:--" 히스토리 갱신 (반각 + 전각 Shift-JIS/CP949 기호 모두 지원)
    if (advance) {
        char ch = '?';
        if (uChar >= 0x20 && uChar <= 0x7E) {
            ch = (char)uChar;
        } else if (uChar == 0x817C || uChar == 0x815C || uChar == 0x815D || uChar == 0x815B ||
                   uChar == 0x849F || uChar == 0x84AA || uChar == 0xA3AD || uChar == 0xA1AA || uChar == 0xA6A1) {
            ch = '-';
        } else if (uChar == 0x815E || uChar == 0xA3AF) {
            ch = '/';
        } else if (uChar == 0x8146 || uChar == 0xA3BA) {
            ch = ':';
        } else if (uChar == 0x8140 || uChar == 0xA1A1) {
            ch = ' ';
        }
        memmove(g_glyphHist, g_glyphHist + 1, 10);
        g_glyphHist[10] = ch;
        g_glyphHist[11] = '\0';
        if (strcmp(g_glyphHist, "--/-- --:--") == 0) {
            g_emptyIdx = 0;
            g_emptyStarted = false;
        }
    }
    return MapSpeakerChar(uChar);
}

using GetGlyphOutlineA_t = DWORD(WINAPI*)(HDC,UINT,UINT,LPGLYPHMETRICS,DWORD,LPVOID,const MAT2*);
static DWORD WINAPI Hook_GetGlyphOutlineA(HDC hdc,UINT uChar,UINT fuFormat,LPGLYPHMETRICS lpgm,DWORD cjBuffer,LPVOID pvBuffer,const MAT2* lpmat2) {
    bool isDraw = (cjBuffer > 0 && pvBuffer != nullptr);
    uChar = FilterGlyphChar(uChar, isDraw);
    EnterCriticalSection(&g_hGetGlyphOutlineA.cs);
    g_hGetGlyphOutlineA.Patch(false);
    DWORD r = ((GetGlyphOutlineA_t)g_hGetGlyphOutlineA.target)(hdc,uChar,fuFormat,lpgm,cjBuffer,pvBuffer,lpmat2);
    g_hGetGlyphOutlineA.Patch(true);
    LeaveCriticalSection(&g_hGetGlyphOutlineA.cs);
    return r;
}


// 세이브/로드 빈 슬롯 문구 교체 ("--/-- --:-- ..." -> "--/-- --:--  데이터 없음")
static const char* kEmptySlotReplace = "--/-- --:--  \xb5\xa5\xc0\xcc\xc5\xcd\x20\xbe\xf8\xc0\xbd";
static bool MaybeReplaceEmptySlot(LPCSTR src, int len, char* dst, int dstSize, int* outLen) {
    if (!src || len <= 0) return false;
    int copyLen = (len < 250) ? len : 250;
    char tmp[256];
    memcpy(tmp, src, (size_t)copyLen);
    tmp[copyLen] = '\0';
    if (strstr(tmp, "--/-- --:--") != nullptr) {
        int rlen = lstrlenA(kEmptySlotReplace);
        if (rlen < dstSize) {
            memcpy(dst, kEmptySlotReplace, (size_t)rlen + 1);
            if (outLen) *outLen = rlen;
            return true;
        }
    }
    return false;
}

using TextOutA_t = BOOL(WINAPI*)(HDC,int,int,LPCSTR,int);
static BOOL WINAPI Hook_TextOutA(HDC hdc, int x, int y, LPCSTR str, int len) {
    char buf[256];
    int newLen = len;
    LPCSTR use = MaybeReplaceEmptySlot(str, len, buf, sizeof(buf), &newLen) ? buf : str;
    EnterCriticalSection(&g_hTextOutA.cs);
    g_hTextOutA.Patch(false);
    BOOL r = ((TextOutA_t)g_hTextOutA.target)(hdc, x, y, use, newLen);
    g_hTextOutA.Patch(true);
    LeaveCriticalSection(&g_hTextOutA.cs);
    return r;
}

using ExtTextOutA_t = BOOL(WINAPI*)(HDC,int,int,UINT,const RECT*,LPCSTR,UINT,const INT*);
static BOOL WINAPI Hook_ExtTextOutA(HDC hdc, int x, int y, UINT opts, const RECT* lprect, LPCSTR str, UINT len, const INT* lpDx) {
    char buf[256];
    int newLen = (int)len;
    bool replaced = MaybeReplaceEmptySlot(str, (int)len, buf, sizeof(buf), &newLen);
    EnterCriticalSection(&g_hExtTextOutA.cs);
    g_hExtTextOutA.Patch(false);
    BOOL r = ((ExtTextOutA_t)g_hExtTextOutA.target)(hdc, x, y, opts, lprect, replaced ? buf : str, replaced ? (UINT)newLen : len, replaced ? nullptr : lpDx);
    g_hExtTextOutA.Patch(true);
    LeaveCriticalSection(&g_hExtTextOutA.cs);
    return r;
}

using DrawTextA_t = int(WINAPI*)(HDC,LPCSTR,int,LPRECT,UINT);
static int WINAPI Hook_DrawTextA(HDC hdc, LPCSTR str, int len, LPRECT lprc, UINT fmt) {
    char buf[256];
    int actualLen = (len < 0 && str) ? lstrlenA(str) : len;
    int newLen = len;
    bool replaced = MaybeReplaceEmptySlot(str, actualLen, buf, sizeof(buf), &newLen);
    EnterCriticalSection(&g_hDrawTextA.cs);
    g_hDrawTextA.Patch(false);
    int r = ((DrawTextA_t)g_hDrawTextA.target)(hdc, replaced ? buf : str, replaced ? newLen : len, lprc, fmt);
    g_hDrawTextA.Patch(true);
    LeaveCriticalSection(&g_hDrawTextA.cs);
    return r;
}

using CreateWindowExA_t = HWND(WINAPI*)(DWORD,LPCSTR,LPCSTR,DWORD,int,int,int,int,HWND,HMENU,HINSTANCE,LPVOID);
static HWND WINAPI Hook_CreateWindowExA(DWORD ex,LPCSTR cls,LPCSTR name,DWORD style,int x,int y,int w,int h,HWND parent,HMENU menu,HINSTANCE inst,LPVOID param) {
    bool isMain = false;
    if (name && (unsigned char)name[0] == 0x88 && (unsigned char)name[1] == 0xA4 &&
        (unsigned char)name[2] == 0x97 && (unsigned char)name[3] == 0x7E) {
        name = kWindowTitle;
        isMain = true;
    }
    EnterCriticalSection(&g_hCreateWindowExA.cs);
    g_hCreateWindowExA.Patch(false);
    HWND r = ((CreateWindowExA_t)g_hCreateWindowExA.target)(ex,cls,name,style,x,y,w,h,parent,menu,inst,param);
    g_hCreateWindowExA.Patch(true);
    LeaveCriticalSection(&g_hCreateWindowExA.cs);
    if (isMain && r && !g_origWndProc) {
        g_origWndProc = (WNDPROC)SetWindowLongPtrA(r, GWLP_WNDPROC, (LONG_PTR)Hook_WndProc);
    }
    return r;
}

using MB2WC_t = int(WINAPI*)(UINT,DWORD,LPCCH,int,LPWSTR,int);
static int WINAPI Hook_MB2WC(UINT cp,DWORD fl,LPCCH src,int sl,LPWSTR dst,int dl) {
    if (cp == 932) cp = 949;
    EnterCriticalSection(&g_hMB2WC.cs);
    g_hMB2WC.Patch(false);
    int r = ((MB2WC_t)g_hMB2WC.target)(cp,fl,src,sl,dst,dl);
    g_hMB2WC.Patch(true);
    LeaveCriticalSection(&g_hMB2WC.cs);
    return r;
}

static BOOL WINAPI Hook_IsDBCS(BYTE c) { return (c >= 0x81 && c <= 0xFE) ? TRUE : FALSE; }

using CreateFileA_t = HANDLE(WINAPI*)(LPCSTR,DWORD,DWORD,LPSECURITY_ATTRIBUTES,DWORD,DWORD,HANDLE);
static HANDLE WINAPI Hook_CreateFileA(LPCSTR fn,DWORD acc,DWORD share,LPSECURITY_ATTRIBUTES sa,DWORD disp,DWORD flags,HANDLE tmpl) {
    char buf[MAX_PATH];
    bool redir = RedirectSavePathA(fn, buf, MAX_PATH, true);
    EnterCriticalSection(&g_hCreateFileA.cs);
    g_hCreateFileA.Patch(false);
    HANDLE r = ((CreateFileA_t)g_hCreateFileA.target)(redir ? buf : fn,acc,share,sa,disp,flags,tmpl);
    g_hCreateFileA.Patch(true);
    LeaveCriticalSection(&g_hCreateFileA.cs);
    return r;
}

using CreateFileW_t = HANDLE(WINAPI*)(LPCWSTR,DWORD,DWORD,LPSECURITY_ATTRIBUTES,DWORD,DWORD,HANDLE);
static HANDLE WINAPI Hook_CreateFileW(LPCWSTR fn,DWORD acc,DWORD share,LPSECURITY_ATTRIBUTES sa,DWORD disp,DWORD flags,HANDLE tmpl) {
    wchar_t buf[MAX_PATH];
    bool redir = RedirectSavePathW(fn, buf, MAX_PATH, true);
    EnterCriticalSection(&g_hCreateFileW.cs);
    g_hCreateFileW.Patch(false);
    HANDLE r = ((CreateFileW_t)g_hCreateFileW.target)(redir ? buf : fn,acc,share,sa,disp,flags,tmpl);
    g_hCreateFileW.Patch(true);
    LeaveCriticalSection(&g_hCreateFileW.cs);
    return r;
}

using CreateDirA_t = BOOL(WINAPI*)(LPCSTR,LPSECURITY_ATTRIBUTES);
static BOOL WINAPI Hook_CreateDirA(LPCSTR path,LPSECURITY_ATTRIBUTES sa) {
    char buf[MAX_PATH];
    bool redir = RedirectSavePathA(path, buf, MAX_PATH, false);
    EnterCriticalSection(&g_hCreateDirA.cs);
    g_hCreateDirA.Patch(false);
    BOOL r = ((CreateDirA_t)g_hCreateDirA.target)(redir ? buf : path, sa);
    g_hCreateDirA.Patch(true);
    LeaveCriticalSection(&g_hCreateDirA.cs);
    return r;
}

using CreateDirW_t = BOOL(WINAPI*)(LPCWSTR,LPSECURITY_ATTRIBUTES);
static BOOL WINAPI Hook_CreateDirW(LPCWSTR path,LPSECURITY_ATTRIBUTES sa) {
    wchar_t buf[MAX_PATH];
    bool redir = RedirectSavePathW(path, buf, MAX_PATH, false);
    EnterCriticalSection(&g_hCreateDirW.cs);
    g_hCreateDirW.Patch(false);
    BOOL r = ((CreateDirW_t)g_hCreateDirW.target)(redir ? buf : path, sa);
    g_hCreateDirW.Patch(true);
    LeaveCriticalSection(&g_hCreateDirW.cs);
    return r;
}

using GetFileAttrA_t = DWORD(WINAPI*)(LPCSTR);
static DWORD WINAPI Hook_GetFileAttrA(LPCSTR fn) {
    char buf[MAX_PATH];
    bool redir = RedirectSavePathA(fn, buf, MAX_PATH, false);
    EnterCriticalSection(&g_hGetFileAttrA.cs);
    g_hGetFileAttrA.Patch(false);
    DWORD r = ((GetFileAttrA_t)g_hGetFileAttrA.target)(redir ? buf : fn);
    g_hGetFileAttrA.Patch(true);
    LeaveCriticalSection(&g_hGetFileAttrA.cs);
    return r;
}

using GetFileAttrW_t = DWORD(WINAPI*)(LPCWSTR);
static DWORD WINAPI Hook_GetFileAttrW(LPCWSTR fn) {
    wchar_t buf[MAX_PATH];
    bool redir = RedirectSavePathW(fn, buf, MAX_PATH, false);
    EnterCriticalSection(&g_hGetFileAttrW.cs);
    g_hGetFileAttrW.Patch(false);
    DWORD r = ((GetFileAttrW_t)g_hGetFileAttrW.target)(redir ? buf : fn);
    g_hGetFileAttrW.Patch(true);
    LeaveCriticalSection(&g_hGetFileAttrW.cs);
    return r;
}

using SetFileAttrA_t = BOOL(WINAPI*)(LPCSTR,DWORD);
static BOOL WINAPI Hook_SetFileAttrA(LPCSTR fn,DWORD attr) {
    char buf[MAX_PATH];
    bool redir = RedirectSavePathA(fn, buf, MAX_PATH, false);
    EnterCriticalSection(&g_hSetFileAttrA.cs);
    g_hSetFileAttrA.Patch(false);
    BOOL r = ((SetFileAttrA_t)g_hSetFileAttrA.target)(redir ? buf : fn, attr);
    g_hSetFileAttrA.Patch(true);
    LeaveCriticalSection(&g_hSetFileAttrA.cs);
    return r;
}

using SetFileAttrW_t = BOOL(WINAPI*)(LPCWSTR,DWORD);
static BOOL WINAPI Hook_SetFileAttrW(LPCWSTR fn,DWORD attr) {
    wchar_t buf[MAX_PATH];
    bool redir = RedirectSavePathW(fn, buf, MAX_PATH, false);
    EnterCriticalSection(&g_hSetFileAttrW.cs);
    g_hSetFileAttrW.Patch(false);
    BOOL r = ((SetFileAttrW_t)g_hSetFileAttrW.target)(redir ? buf : fn, attr);
    g_hSetFileAttrW.Patch(true);
    LeaveCriticalSection(&g_hSetFileAttrW.cs);
    return r;
}

using DeleteFileA_t = BOOL(WINAPI*)(LPCSTR);
static BOOL WINAPI Hook_DeleteFileA(LPCSTR fn) {
    char buf[MAX_PATH];
    bool redir = RedirectSavePathA(fn, buf, MAX_PATH, false);
    EnterCriticalSection(&g_hDeleteFileA.cs);
    g_hDeleteFileA.Patch(false);
    BOOL r = ((DeleteFileA_t)g_hDeleteFileA.target)(redir ? buf : fn);
    g_hDeleteFileA.Patch(true);
    LeaveCriticalSection(&g_hDeleteFileA.cs);
    return r;
}

using DeleteFileW_t = BOOL(WINAPI*)(LPCWSTR);
static BOOL WINAPI Hook_DeleteFileW(LPCWSTR fn) {
    wchar_t buf[MAX_PATH];
    bool redir = RedirectSavePathW(fn, buf, MAX_PATH, false);
    EnterCriticalSection(&g_hDeleteFileW.cs);
    g_hDeleteFileW.Patch(false);
    BOOL r = ((DeleteFileW_t)g_hDeleteFileW.target)(redir ? buf : fn);
    g_hDeleteFileW.Patch(true);
    LeaveCriticalSection(&g_hDeleteFileW.cs);
    return r;
}

using MoveFileA_t = BOOL(WINAPI*)(LPCSTR,LPCSTR);
static BOOL WINAPI Hook_MoveFileA(LPCSTR src,LPCSTR dst) {
    char b1[MAX_PATH], b2[MAX_PATH];
    bool r1 = RedirectSavePathA(src, b1, MAX_PATH, true);
    bool r2 = RedirectSavePathA(dst, b2, MAX_PATH, true);
    EnterCriticalSection(&g_hMoveFileA.cs);
    g_hMoveFileA.Patch(false);
    BOOL r = ((MoveFileA_t)g_hMoveFileA.target)(r1 ? b1 : src, r2 ? b2 : dst);
    g_hMoveFileA.Patch(true);
    LeaveCriticalSection(&g_hMoveFileA.cs);
    return r;
}

using MoveFileW_t = BOOL(WINAPI*)(LPCWSTR,LPCWSTR);
static BOOL WINAPI Hook_MoveFileW(LPCWSTR src,LPCWSTR dst) {
    wchar_t b1[MAX_PATH], b2[MAX_PATH];
    bool r1 = RedirectSavePathW(src, b1, MAX_PATH, true);
    bool r2 = RedirectSavePathW(dst, b2, MAX_PATH, true);
    EnterCriticalSection(&g_hMoveFileW.cs);
    g_hMoveFileW.Patch(false);
    BOOL r = ((MoveFileW_t)g_hMoveFileW.target)(r1 ? b1 : src, r2 ? b2 : dst);
    g_hMoveFileW.Patch(true);
    LeaveCriticalSection(&g_hMoveFileW.cs);
    return r;
}

using CopyFileA_t = BOOL(WINAPI*)(LPCSTR,LPCSTR,BOOL);
static BOOL WINAPI Hook_CopyFileA(LPCSTR src,LPCSTR dst,BOOL failIfExists) {
    char b1[MAX_PATH], b2[MAX_PATH];
    bool r1 = RedirectSavePathA(src, b1, MAX_PATH, false);
    bool r2 = RedirectSavePathA(dst, b2, MAX_PATH, true);
    EnterCriticalSection(&g_hCopyFileA.cs);
    g_hCopyFileA.Patch(false);
    BOOL r = ((CopyFileA_t)g_hCopyFileA.target)(r1 ? b1 : src, r2 ? b2 : dst, failIfExists);
    g_hCopyFileA.Patch(true);
    LeaveCriticalSection(&g_hCopyFileA.cs);
    return r;
}

using CopyFileW_t = BOOL(WINAPI*)(LPCWSTR,LPCWSTR,BOOL);
static BOOL WINAPI Hook_CopyFileW(LPCWSTR src,LPCWSTR dst,BOOL failIfExists) {
    wchar_t b1[MAX_PATH], b2[MAX_PATH];
    bool r1 = RedirectSavePathW(src, b1, MAX_PATH, false);
    bool r2 = RedirectSavePathW(dst, b2, MAX_PATH, true);
    EnterCriticalSection(&g_hCopyFileW.cs);
    g_hCopyFileW.Patch(false);
    BOOL r = ((CopyFileW_t)g_hCopyFileW.target)(r1 ? b1 : src, r2 ? b2 : dst, failIfExists);
    g_hCopyFileW.Patch(true);
    LeaveCriticalSection(&g_hCopyFileW.cs);
    return r;
}

using FindFirstFileA_t = HANDLE(WINAPI*)(LPCSTR,LPWIN32_FIND_DATAA);
static HANDLE WINAPI Hook_FindFirstFileA(LPCSTR fn,LPWIN32_FIND_DATAA data) {
    char buf[MAX_PATH];
    bool redir = RedirectSavePathA(fn, buf, MAX_PATH, false);
    EnterCriticalSection(&g_hFindFirstA.cs);
    g_hFindFirstA.Patch(false);
    HANDLE r = ((FindFirstFileA_t)g_hFindFirstA.target)(redir ? buf : fn, data);
    g_hFindFirstA.Patch(true);
    LeaveCriticalSection(&g_hFindFirstA.cs);
    return r;
}

using GetPrivIntA_t = UINT(WINAPI*)(LPCSTR,LPCSTR,INT,LPCSTR);
static UINT WINAPI Hook_GetPrivIntA(LPCSTR app,LPCSTR key,INT defVal,LPCSTR fn) {
    char buf[MAX_PATH];
    bool redir = RedirectSavePathA(fn, buf, MAX_PATH, false);
    EnterCriticalSection(&g_hGetPrivIntA.cs);
    g_hGetPrivIntA.Patch(false);
    UINT r = ((GetPrivIntA_t)g_hGetPrivIntA.target)(app,key,defVal,redir ? buf : fn);
    g_hGetPrivIntA.Patch(true);
    LeaveCriticalSection(&g_hGetPrivIntA.cs);
    return r;
}

using GetPrivStrA_t = DWORD(WINAPI*)(LPCSTR,LPCSTR,LPCSTR,LPSTR,DWORD,LPCSTR);
static DWORD WINAPI Hook_GetPrivStrA(LPCSTR app,LPCSTR key,LPCSTR defVal,LPSTR ret,DWORD sz,LPCSTR fn) {
    char buf[MAX_PATH];
    bool redir = RedirectSavePathA(fn, buf, MAX_PATH, false);
    EnterCriticalSection(&g_hGetPrivStrA.cs);
    g_hGetPrivStrA.Patch(false);
    DWORD r = ((GetPrivStrA_t)g_hGetPrivStrA.target)(app,key,defVal,ret,sz,redir ? buf : fn);
    g_hGetPrivStrA.Patch(true);
    LeaveCriticalSection(&g_hGetPrivStrA.cs);
    return r;
}

using WritePrivStrA_t = BOOL(WINAPI*)(LPCSTR,LPCSTR,LPCSTR,LPCSTR);
static BOOL WINAPI Hook_WritePrivStrA(LPCSTR app,LPCSTR key,LPCSTR val,LPCSTR fn) {
    char buf[MAX_PATH];
    bool redir = RedirectSavePathA(fn, buf, MAX_PATH, true);
    EnterCriticalSection(&g_hWritePrivStrA.cs);
    g_hWritePrivStrA.Patch(false);
    BOOL r = ((WritePrivStrA_t)g_hWritePrivStrA.target)(app,key,val,redir ? buf : fn);
    g_hWritePrivStrA.Patch(true);
    LeaveCriticalSection(&g_hWritePrivStrA.cs);
    return r;
}

BOOL APIENTRY DllMain(HMODULE hModule, DWORD reason, LPVOID) {
    if (reason == DLL_PROCESS_ATTACH) {
        DisableThreadLibraryCalls(hModule);
        HMODULE gdi = GetModuleHandleA("gdi32.dll");
        if (!gdi) gdi = LoadLibraryA("gdi32.dll");
        if (gdi) {
            g_hCreateFontA.Install((void*)GetProcAddress(gdi, "CreateFontA"), (void*)Hook_CreateFontA);
            g_hCreateFontIndirectA.Install((void*)GetProcAddress(gdi, "CreateFontIndirectA"), (void*)Hook_CreateFontIndirectA);
            g_hGetGlyphOutlineA.Install((void*)GetProcAddress(gdi, "GetGlyphOutlineA"), (void*)Hook_GetGlyphOutlineA);
            g_hTextOutA.Install((void*)GetProcAddress(gdi, "TextOutA"), (void*)Hook_TextOutA);
            g_hExtTextOutA.Install((void*)GetProcAddress(gdi, "ExtTextOutA"), (void*)Hook_ExtTextOutA);
        }
        HMODULE u32 = GetModuleHandleA("user32.dll");
        if (!u32) u32 = LoadLibraryA("user32.dll");
        if (u32) {
            g_hCreateWindowExA.Install((void*)GetProcAddress(u32, "CreateWindowExA"), (void*)Hook_CreateWindowExA);
            g_hMessageBoxA.Install((void*)GetProcAddress(u32, "MessageBoxA"), (void*)Hook_MessageBoxA);
            g_hDrawTextA.Install((void*)GetProcAddress(u32, "DrawTextA"), (void*)Hook_DrawTextA);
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
