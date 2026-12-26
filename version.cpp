#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <cstring>
#include <cctype>
#include <cwchar>
#include <cwctype>

// CP949 encoded constants (avoids compiler encoding issues)
static const char*    kKoreanFont   = "\xb1\xbc\xb8\xb2"; // "굴림"
static const char*    kWindowTitle  = "\xbe\xd6\xbf\xe5\xc0\xc7 \xc7\xd1\xb0\xa1\xbf\xee\xb5\xa5\x2c \xc0\xbd\xb0\xfa \xbe\xe7\xc0\xc7 \xc5\xeb\xb0\xee \x5b\xc7\xd1\xb1\xdb\xc6\xd0\xc4\xa1\x5d";
static const char*    kSaveFolderA  = "HANINYOU";
static const wchar_t* kSaveFolderW  = L"HANINYOU";

// ---- 0. 화자명 출력 치환 테이블 (Shift-JIS -> CP949) ----
struct NamePair {
    const char* jp;
    int         jpLen;
    const char* ko;
    int         koLen;
};

static const NamePair kSpeakerNames[] = {
    { "\x81\x79\x8d\xb9\x97\x85\x81\x7a", 8, "\xa1\xbc\xbb\xe7\xb6\xf3\xa1\xbd", 8 },         // 【沙羅】 -> 【사라】
    { "\x81\x79\xe4\x9d\x97\x98\x81\x7a", 8, "\xa1\xbc\xb8\xb6\xb8\xae\xa1\xbd", 8 },         // 【茉利】 -> 【마리】
    { "\x81\x79\xe4\x9d\xe4\xbb\x81\x7a", 8, "\xa1\xbc\xb8\xb6\xb8\xae\xa1\xbd", 8 },         // 【茉莉】 -> 【마리】
    { "\x81\x79\x88\xa8\x81\x7a", 6, "\xa1\xbc\xbe\xc6\xbf\xc0\xc0\xcc\xa1\xbd", 10 },        // 【葵】 -> 【아오이】
    { "\x81\x79\x82\xb3\x82\xad\x82\xe7\x81\x7a", 10, "\xa1\xbc\xbb\xe7\xc4\xed\xb6\xf3\xa1\xbd", 10 }, // 【さくら】 -> 【사쿠라】
    { "\x81\x79\x8d\x81\x90\x44\x97\x9d\x81\x7a", 10, "\xa1\xbc\xc4\xab\xbf\xc0\xb8\xae\xa1\xbd", 10 }, // 【香織理】 -> 【카오리】
    { "\x81\x79\x95\x53\x8d\x87\x81\x7a", 8, "\xa1\xbc\xc0\xaf\xb8\xae\xa1\xbd", 8 },         // 【百合】 -> 【유리】
    { "\x81\x79\x8e\xe7\x81\x7a", 6, "\xa1\xbc\xb8\xb6\xb8\xf0\xb7\xe7\xa1\xbd", 10 },        // 【守】 -> 【마모루】
    { "\x8d\xb9\x97\x85", 4, "\xbb\xe7\xb6\xf3", 4 },                                         // 沙羅 -> 사라
    { "\xe4\x9d\x97\x98", 4, "\xb8\xb6\xb8\xae", 4 },                                         // 茉利 -> 마리
    { "\xe4\x9d\xe4\xbb", 4, "\xb8\xb6\xb8\xae", 4 },                                         // 茉莉 -> 마리
    { "\x88\xa8", 2, "\xbe\xc6\xbf\xc0\xc0\xcc", 6 },                                         // 葵 -> 아오이
    { "\x82\xb3\x82\xad\x82\xe7", 6, "\xbb\xe7\xc4\xed\xb6\xf3", 6 },                         // さくら -> 사쿠라
    { "\x8d\x81\x90\x44\x97\x9d", 6, "\xc4\xab\xbf\xc0\xb8\xae", 6 },                         // 香織理 -> 카오리
    { "\x95\x53\x8d\x87", 4, "\xc0\xaf\xb8\xae", 4 },                                         // 百合 -> 유리
    { "\x8e\xe7", 2, "\xb8\xb6\xb8\xf0\xb7\xe7", 6 },                                         // 守 -> 마모루
};

static int ReplaceSpeakerNameA(const char* src, int len, char* dst, int dstCap) {
    if (!src || len <= 0 || len > 512) return -1;
    for (const auto& pair : kSpeakerNames) {
        if (len == pair.jpLen && std::memcmp(src, pair.jp, pair.jpLen) == 0) {
            if (pair.koLen >= dstCap) return -1;
            std::memcpy(dst, pair.ko, pair.koLen);
            dst[pair.koLen] = '\0';
            return pair.koLen;
        }
    }
    return -1;
}

static UINT MapSpeakerChar(UINT ch) {
    switch (ch) {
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
        case 0x82B3: return 0xBBE7; // さ -> 사
        case 0x82AD: return 0xC4ED; // く -> 쿠
        case 0x82E7: return 0xB6F3; // ら -> 라
        default:     return ch;
    }
}

// ---- 1. 원본 version.dll 프록시 (verorig.dll 우선, 없으면 SysWOW64\version.dll) ----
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

// ---- 2. 공용 5바이트 JMP 인라인 후킹 ----
struct InlineHook {
    BYTE* target = nullptr;
    BYTE  orig[5] = {};
    BYTE  jmp[5] = {};
    CRITICAL_SECTION cs;

    void Install(void* fn, void* detour) {
        InitializeCriticalSection(&cs);
        target = (BYTE*)fn;
        DWORD oldProt;
        VirtualProtect(target, 5, PAGE_EXECUTE_READWRITE, &oldProt);
        std::memcpy(orig, target, 5);
        jmp[0] = 0xE9;
        DWORD rel = (DWORD)((BYTE*)detour - (target + 5));
        std::memcpy(jmp + 1, &rel, 4);
        std::memcpy(target, jmp, 5);
        FlushInstructionCache(GetCurrentProcess(), target, 5);
        VirtualProtect(target, 5, oldProt, &oldProt);
    }

    void Patch(bool enable) {
        DWORD oldProt;
        VirtualProtect(target, 5, PAGE_EXECUTE_READWRITE, &oldProt);
        std::memcpy(target, enable ? jmp : orig, 5);
        FlushInstructionCache(GetCurrentProcess(), target, 5);
        VirtualProtect(target, 5, oldProt, &oldProt);
    }
};

static InlineHook g_hCreateFontA;
static InlineHook g_hCreateFontIndirectA;
static InlineHook g_hTextOutA;
static InlineHook g_hExtTextOutA;
static InlineHook g_hGetGlyphOutlineA;
static InlineHook g_hCreateWindowExA;
static InlineHook g_hMB2WC;
static InlineHook g_hIsDBCS;
static InlineHook g_hCreateFileA;
static InlineHook g_hCreateDirA;
static InlineHook g_hGetFileAttrA;
static InlineHook g_hCreateFileW;
static InlineHook g_hCreateDirW;
static InlineHook g_hGetFileAttrW;

// ---- 3. 세이브 경로 우회 도우미 (ANSI / Unicode) ----
static bool RedirectSavePathA(const char* src, char* dst, size_t dstSize, bool ensureDir) {
    if (!src || !src[0]) return false;
    const char* p = src;
    const char* found = nullptr;
    while (*p) {
        if ((p[0] == '\\' || p[0] == '/') &&
            std::tolower((unsigned char)p[1]) == 'a' &&
            std::tolower((unsigned char)p[2]) == 'i' &&
            std::tolower((unsigned char)p[3]) == 'l' &&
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
    size_t folderLen = std::strlen(kSaveFolderA);
    size_t tailLen   = std::strlen(segEnd);
    if (prefixLen + folderLen + tailLen + 1 > dstSize) return false;

    std::memcpy(dst, src, prefixLen);
    std::memcpy(dst + prefixLen, kSaveFolderA, folderLen);
    std::memcpy(dst + prefixLen + folderLen, segEnd, tailLen + 1);

    if (ensureDir) {
        char dirBuf[MAX_PATH];
        std::memcpy(dirBuf, src, prefixLen);
        std::memcpy(dirBuf + prefixLen, kSaveFolderA, folderLen);
        dirBuf[prefixLen + folderLen] = '\0';
        CreateDirectoryA(dirBuf, nullptr);
    }
    return true;
}

static bool RedirectSavePathW(const wchar_t* src, wchar_t* dst, size_t dstLen, bool ensureDir) {
    if (!src || !src[0]) return false;
    const wchar_t* p = src;
    const wchar_t* found = nullptr;
    while (*p) {
        if ((p[0] == L'\\' || p[0] == L'/') &&
            std::towlower(p[1]) == L'a' &&
            std::towlower(p[2]) == L'i' &&
            std::towlower(p[3]) == L'l' &&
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
    size_t folderLen = std::wcslen(kSaveFolderW);
    size_t tailLen   = std::wcslen(segEnd);
    if (prefixLen + folderLen + tailLen + 1 > dstLen) return false;

    std::memcpy(dst, src, prefixLen * sizeof(wchar_t));
    std::memcpy(dst + prefixLen, kSaveFolderW, folderLen * sizeof(wchar_t));
    std::memcpy(dst + prefixLen + folderLen, segEnd, (tailLen + 1) * sizeof(wchar_t));

    if (ensureDir) {
        wchar_t dirBuf[MAX_PATH];
        std::memcpy(dirBuf, src, prefixLen * sizeof(wchar_t));
        std::memcpy(dirBuf + prefixLen, kSaveFolderW, folderLen * sizeof(wchar_t));
        dirBuf[prefixLen + folderLen] = L'\0';
        CreateDirectoryW(dirBuf, nullptr);
    }
    return true;
}

// ---- 4. 후킹 함수들 ----
using CreateFontA_t = HFONT(WINAPI*)(int,int,int,int,int,DWORD,DWORD,DWORD,DWORD,DWORD,DWORD,DWORD,DWORD,LPCSTR);
static HFONT WINAPI Hook_CreateFontA(
    int h, int w, int esc, int ori, int wt, DWORD it, DWORD ul, DWORD so,
    DWORD cs, DWORD op, DWORD cp, DWORD q, DWORD pf, LPCSTR face)
{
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

using TextOutA_t = BOOL(WINAPI*)(HDC, int, int, LPCSTR, int);
static BOOL WINAPI Hook_TextOutA(HDC hdc, int x, int y, LPCSTR str, int len) {
    char buf[64];
    int newLen = ReplaceSpeakerNameA(str, len, buf, sizeof(buf));
    EnterCriticalSection(&g_hTextOutA.cs);
    g_hTextOutA.Patch(false);
    BOOL r = ((TextOutA_t)g_hTextOutA.target)(hdc, x, y, newLen >= 0 ? buf : str, newLen >= 0 ? newLen : len);
    g_hTextOutA.Patch(true);
    LeaveCriticalSection(&g_hTextOutA.cs);
    return r;
}

using ExtTextOutA_t = BOOL(WINAPI*)(HDC, int, int, UINT, const RECT*, LPCSTR, UINT, const INT*);
static BOOL WINAPI Hook_ExtTextOutA(HDC hdc, int x, int y, UINT opts, const RECT* lprect, LPCSTR str, UINT len, const INT* dx) {
    char buf[64];
    int newLen = (opts & ETO_GLYPH_INDEX) ? -1 : ReplaceSpeakerNameA(str, (int)len, buf, sizeof(buf));
    EnterCriticalSection(&g_hExtTextOutA.cs);
    g_hExtTextOutA.Patch(false);
    BOOL r = ((ExtTextOutA_t)g_hExtTextOutA.target)(hdc, x, y, opts, lprect, newLen >= 0 ? buf : str, newLen >= 0 ? (UINT)newLen : len, newLen >= 0 ? nullptr : dx);
    g_hExtTextOutA.Patch(true);
    LeaveCriticalSection(&g_hExtTextOutA.cs);
    return r;
}

using GetGlyphOutlineA_t = DWORD(WINAPI*)(HDC, UINT, UINT, LPGLYPHMETRICS, DWORD, LPVOID, const MAT2*);
static DWORD WINAPI Hook_GetGlyphOutlineA(
    HDC hdc, UINT uChar, UINT fuFormat, LPGLYPHMETRICS lpgm, DWORD cjBuffer, LPVOID pvBuffer, const MAT2* lpmat2)
{
    uChar = MapSpeakerChar(uChar);
    EnterCriticalSection(&g_hGetGlyphOutlineA.cs);
    g_hGetGlyphOutlineA.Patch(false);
    DWORD r = ((GetGlyphOutlineA_t)g_hGetGlyphOutlineA.target)(hdc, uChar, fuFormat, lpgm, cjBuffer, pvBuffer, lpmat2);
    g_hGetGlyphOutlineA.Patch(true);
    LeaveCriticalSection(&g_hGetGlyphOutlineA.cs);
    return r;
}

using CreateWindowExA_t = HWND(WINAPI*)(DWORD,LPCSTR,LPCSTR,DWORD,int,int,int,int,HWND,HMENU,HINSTANCE,LPVOID);
static HWND WINAPI Hook_CreateWindowExA(
    DWORD ex, LPCSTR cls, LPCSTR name, DWORD style,
    int x, int y, int w, int h, HWND parent, HMENU menu, HINSTANCE inst, LPVOID param)
{
    if (name && (unsigned char)name[0] == 0x88 && (unsigned char)name[1] == 0xA4 &&
        (unsigned char)name[2] == 0x97 && (unsigned char)name[3] == 0x7E) {
        name = kWindowTitle;
    }
    EnterCriticalSection(&g_hCreateWindowExA.cs);
    g_hCreateWindowExA.Patch(false);
    HWND r = ((CreateWindowExA_t)g_hCreateWindowExA.target)(ex,cls,name,style,x,y,w,h,parent,menu,inst,param);
    g_hCreateWindowExA.Patch(true);
    LeaveCriticalSection(&g_hCreateWindowExA.cs);
    return r;
}

using MB2WC_t = int(WINAPI*)(UINT,DWORD,LPCCH,int,LPWSTR,int);
static int WINAPI Hook_MB2WC(UINT cp, DWORD fl, LPCCH src, int sl, LPWSTR dst, int dl) {
    if (cp == 932) cp = 949;
    EnterCriticalSection(&g_hMB2WC.cs);
    g_hMB2WC.Patch(false);
    int r = ((MB2WC_t)g_hMB2WC.target)(cp, fl, src, sl, dst, dl);
    g_hMB2WC.Patch(true);
    LeaveCriticalSection(&g_hMB2WC.cs);
    return r;
}

static BOOL WINAPI Hook_IsDBCS(BYTE c) {
    return (c >= 0x81 && c <= 0xFE) ? TRUE : FALSE;
}

using CreateFileA_t = HANDLE(WINAPI*)(LPCSTR,DWORD,DWORD,LPSECURITY_ATTRIBUTES,DWORD,DWORD,HANDLE);
static HANDLE WINAPI Hook_CreateFileA(
    LPCSTR fn, DWORD acc, DWORD share, LPSECURITY_ATTRIBUTES sa, DWORD disp, DWORD flags, HANDLE tmpl)
{
    char buf[MAX_PATH];
    bool redir = RedirectSavePathA(fn, buf, sizeof(buf), true);
    EnterCriticalSection(&g_hCreateFileA.cs);
    g_hCreateFileA.Patch(false);
    HANDLE r = ((CreateFileA_t)g_hCreateFileA.target)(redir ? buf : fn, acc, share, sa, disp, flags, tmpl);
    g_hCreateFileA.Patch(true);
    LeaveCriticalSection(&g_hCreateFileA.cs);
    return r;
}

using CreateDirA_t = BOOL(WINAPI*)(LPCSTR,LPSECURITY_ATTRIBUTES);
static BOOL WINAPI Hook_CreateDirA(LPCSTR path, LPSECURITY_ATTRIBUTES sa) {
    char buf[MAX_PATH];
    bool redir = RedirectSavePathA(path, buf, sizeof(buf), false);
    EnterCriticalSection(&g_hCreateDirA.cs);
    g_hCreateDirA.Patch(false);
    BOOL r = ((CreateDirA_t)g_hCreateDirA.target)(redir ? buf : path, sa);
    g_hCreateDirA.Patch(true);
    LeaveCriticalSection(&g_hCreateDirA.cs);
    return r;
}

using GetFileAttrA_t = DWORD(WINAPI*)(LPCSTR);
static DWORD WINAPI Hook_GetFileAttrA(LPCSTR fn) {
    char buf[MAX_PATH];
    bool redir = RedirectSavePathA(fn, buf, sizeof(buf), false);
    EnterCriticalSection(&g_hGetFileAttrA.cs);
    g_hGetFileAttrA.Patch(false);
    DWORD r = ((GetFileAttrA_t)g_hGetFileAttrA.target)(redir ? buf : fn);
    g_hGetFileAttrA.Patch(true);
    LeaveCriticalSection(&g_hGetFileAttrA.cs);
    return r;
}

using CreateFileW_t = HANDLE(WINAPI*)(LPCWSTR,DWORD,DWORD,LPSECURITY_ATTRIBUTES,DWORD,DWORD,HANDLE);
static HANDLE WINAPI Hook_CreateFileW(
    LPCWSTR fn, DWORD acc, DWORD share, LPSECURITY_ATTRIBUTES sa, DWORD disp, DWORD flags, HANDLE tmpl)
{
    wchar_t buf[MAX_PATH];
    bool redir = RedirectSavePathW(fn, buf, MAX_PATH, true);
    EnterCriticalSection(&g_hCreateFileW.cs);
    g_hCreateFileW.Patch(false);
    HANDLE r = ((CreateFileW_t)g_hCreateFileW.target)(redir ? buf : fn, acc, share, sa, disp, flags, tmpl);
    g_hCreateFileW.Patch(true);
    LeaveCriticalSection(&g_hCreateFileW.cs);
    return r;
}

using CreateDirW_t = BOOL(WINAPI*)(LPCWSTR,LPSECURITY_ATTRIBUTES);
static BOOL WINAPI Hook_CreateDirW(LPCWSTR path, LPSECURITY_ATTRIBUTES sa) {
    wchar_t buf[MAX_PATH];
    bool redir = RedirectSavePathW(path, buf, MAX_PATH, false);
    EnterCriticalSection(&g_hCreateDirW.cs);
    g_hCreateDirW.Patch(false);
    BOOL r = ((CreateDirW_t)g_hCreateDirW.target)(redir ? buf : path, sa);
    g_hCreateDirW.Patch(true);
    LeaveCriticalSection(&g_hCreateDirW.cs);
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

BOOL APIENTRY DllMain(HMODULE hModule, DWORD reason, LPVOID) {
    if (reason == DLL_PROCESS_ATTACH) {
        DisableThreadLibraryCalls(hModule);
        HMODULE gdi = GetModuleHandleA("gdi32.dll");
        if (!gdi) gdi = LoadLibraryA("gdi32.dll");
        if (gdi) {
            if (auto p = GetProcAddress(gdi, "CreateFontA"))         g_hCreateFontA.Install((void*)p, (void*)Hook_CreateFontA);
            if (auto p = GetProcAddress(gdi, "CreateFontIndirectA")) g_hCreateFontIndirectA.Install((void*)p, (void*)Hook_CreateFontIndirectA);
            if (auto p = GetProcAddress(gdi, "TextOutA"))            g_hTextOutA.Install((void*)p, (void*)Hook_TextOutA);
            if (auto p = GetProcAddress(gdi, "ExtTextOutA"))         g_hExtTextOutA.Install((void*)p, (void*)Hook_ExtTextOutA);
            if (auto p = GetProcAddress(gdi, "GetGlyphOutlineA"))    g_hGetGlyphOutlineA.Install((void*)p, (void*)Hook_GetGlyphOutlineA);
        }
        HMODULE u32 = GetModuleHandleA("user32.dll");
        if (!u32) u32 = LoadLibraryA("user32.dll");
        if (u32) {
            if (auto p = GetProcAddress(u32, "CreateWindowExA"))     g_hCreateWindowExA.Install((void*)p, (void*)Hook_CreateWindowExA);
        }
        HMODULE k32 = GetModuleHandleA("kernel32.dll");
        if (k32) {
            if (auto p = GetProcAddress(k32, "MultiByteToWideChar")) g_hMB2WC.Install((void*)p, (void*)Hook_MB2WC);
            if (auto p = GetProcAddress(k32, "IsDBCSLeadByte"))      g_hIsDBCS.Install((void*)p, (void*)Hook_IsDBCS);
            if (auto p = GetProcAddress(k32, "CreateFileA"))         g_hCreateFileA.Install((void*)p, (void*)Hook_CreateFileA);
            if (auto p = GetProcAddress(k32, "CreateDirectoryA"))    g_hCreateDirA.Install((void*)p, (void*)Hook_CreateDirA);
            if (auto p = GetProcAddress(k32, "GetFileAttributesA"))  g_hGetFileAttrA.Install((void*)p, (void*)Hook_GetFileAttrA);
            if (auto p = GetProcAddress(k32, "CreateFileW"))         g_hCreateFileW.Install((void*)p, (void*)Hook_CreateFileW);
            if (auto p = GetProcAddress(k32, "CreateDirectoryW"))    g_hCreateDirW.Install((void*)p, (void*)Hook_CreateDirW);
            if (auto p = GetProcAddress(k32, "GetFileAttributesW"))  g_hGetFileAttrW.Install((void*)p, (void*)Hook_GetFileAttrW);
        }
    }
    return TRUE;
}
