/* SAGE Unlocked drop-in dll - TheeHorse 2026, GPL v3
 * d3d9.dll for ra3, dinput8.dll for tw/kw. forwards to the real dll, hooks the game's entry
 * point and runs CnCFpsUnlocker.dll (same patches as the launcher) before the game starts.
 *
 * build with 32-bit mingw gcc, see build.bat
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#ifdef RA3_TURBO_COPY
#include <string.h>
#endif
#ifdef RA3_V01_RELEASE
#include "release_pe.h"
#endif

/* forward everything, tacitus looks up the other d3d9 exports by name and crashes otherwise */
#ifdef PROXY_D3D9
#define REAL_DLL L"\\d3d9.dll"
#define EXPORTS(X) X(D3DPERF_BeginEvent) X(D3DPERF_EndEvent) X(D3DPERF_GetStatus) X(D3DPERF_QueryRepeatFrame) \
    X(D3DPERF_SetMarker) X(D3DPERF_SetOptions) X(D3DPERF_SetRegion) X(DebugSetLevel) X(DebugSetMute) \
    X(Direct3D9EnableMaximizedWindowedModeShim) X(Direct3DCreate9) X(Direct3DCreate9Ex) X(Direct3DCreate9On12) \
    X(Direct3DCreate9On12Ex) X(Direct3DShaderValidatorCreate9) X(PSGPError) X(PSGPSampleTexture)
#else
#define REAL_DLL L"\\dinput8.dll"
#define EXPORTS(X) X(DirectInput8Create) X(DllCanUnloadNow) X(DllGetClassObject) X(DllRegisterServer) \
    X(DllUnregisterServer) X(GetdfDIJoystick)
#endif

#define PTR(name) void *real_##name;
EXPORTS(PTR)
/* naked = no prologue, so the jmp leaves args and return address exactly as the caller set them */
#if defined(_MSC_VER)
#define STUB(name) __pragma(comment(linker, "/EXPORT:" #name "=_" #name)) \
    __declspec(naked) void name(void) { __asm jmp dword ptr [real_##name] }
#else
#define STUB(name) __declspec(dllexport) __attribute__((naked)) void name(void) \
    { __asm__("jmp *_real_" #name); }
#endif
EXPORTS(STUB)

#ifdef RA3_TURBO_COPY
__pragma(comment(linker, "/EXPORT:Ra3CopySnapshot=_Ra3CopySnapshot@12"))
int WINAPI Ra3CopySnapshot(void *destination, const void *source, DWORD length)
{
    if (!destination || (UINT_PTR)source < 0x10000 || !length ||
        length > 0x458 || (UINT_PTR)source > (UINT_PTR)-1 - (length - 1))
        return 0;
    __try {
        memcpy(destination, source, length);
        return 1;
    } __except (GetExceptionCode() == EXCEPTION_ACCESS_VIOLATION ||
                GetExceptionCode() == EXCEPTION_IN_PAGE_ERROR ||
                GetExceptionCode() == EXCEPTION_GUARD_PAGE ?
                EXCEPTION_EXECUTE_HANDLER : EXCEPTION_CONTINUE_SEARCH) {
        return 0;
    }
}
#endif

static HMODULE real_dll;
static WCHAR dll_dir[MAX_PATH];
static BYTE *entry, saved[5];
static void *entry_ptr;

static void load_real(void)
{
    WCHAR path[MAX_PATH];
    GetSystemDirectoryW(path, MAX_PATH);   /* redirected to syswow64 */
    lstrcatW(path, REAL_DLL);
    real_dll = LoadLibraryW(path);
    if (!real_dll) return;
#define RESOLVE(name) real_##name = (void *)GetProcAddress(real_dll, #name);
    EXPORTS(RESOLVE)
}

/* --- .net 4 hosting --- */
typedef struct { void **vt; } Com;
typedef HRESULT(__stdcall *CreateInstanceFn)(const GUID *, const GUID *, void **);
typedef HRESULT(__stdcall *GetRuntimeFn)(Com *, LPCWSTR, const GUID *, void **);
typedef HRESULT(__stdcall *GetInterfaceFn)(Com *, const GUID *, const GUID *, void **);
typedef HRESULT(__stdcall *StartFn)(Com *);
typedef HRESULT(__stdcall *ExecFn)(Com *, LPCWSTR, LPCWSTR, LPCWSTR, LPCWSTR, DWORD *);

static const GUID CLSID_CLRMetaHost = {0x9280188d, 0x0e8e, 0x4867, {0xb3, 0x0c, 0x7f, 0xa8, 0x38, 0x84, 0xe8, 0xde}};
static const GUID IID_ICLRMetaHost = {0xd332db9e, 0xb9b3, 0x4125, {0x82, 0x07, 0xa1, 0x48, 0x84, 0xf5, 0x32, 0x16}};
static const GUID IID_ICLRRuntimeInfo = {0xbd39d1d2, 0xba2f, 0x486a, {0x89, 0xb0, 0xb4, 0xb0, 0xcb, 0x46, 0x68, 0x91}};
static const GUID CLSID_CLRRuntimeHost = {0x90f1a06e, 0x7712, 0x4762, {0x86, 0xb5, 0x7a, 0x5e, 0xba, 0x6b, 0xdb, 0x02}};
static const GUID IID_ICLRRuntimeHost = {0x90f1a06c, 0x7712, 0x4762, {0x86, 0xb5, 0x7a, 0x5e, 0xba, 0x6b, 0xdb, 0x02}};

/* --- log: %TEMP%\RA3HighFps.log, and a copy next to the game (people look there first) --- */
static void log_to(const WCHAR *path, const char *text, int append)
{
    HANDLE f = CreateFileW(path, append ? FILE_APPEND_DATA : GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, 0,
                           append ? OPEN_ALWAYS : CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, 0);
    DWORD done;
    if (f == INVALID_HANDLE_VALUE) return;
    WriteFile(f, text, lstrlenA(text), &done, 0);
    CloseHandle(f);
}

static void log_line(const char *text, int append)
{
    WCHAR path[MAX_PATH];
#ifdef RA3_V01_RELEASE
    lstrcpyW(path, dll_dir);
    lstrcatW(path, L"\\RA3Optimization.log");
#else
    if (GetTempPathW(MAX_PATH - 20, path)) { lstrcatW(path, L"RA3HighFps.log"); log_to(path, text, append); }
    lstrcpyW(path, dll_dir);
    lstrcatW(path, L"\\RA3HighFps.log");
#endif
    log_to(path, text, append);
}

#ifndef RA3_V01_RELEASE
static char *put_hex(char *p, DWORD v)
{
    int i;
    *p++ = '0'; *p++ = 'x';
    for (i = 28; i >= 0; i -= 4) *p++ = "0123456789ABCDEF"[(v >> i) & 15];
    return p;
}
#endif

/* why the fixes didn't load (on windows usually .net 4 missing) */
static void load_failed(const char *step, int dotnet)
{
    char text[512];
    lstrcpyA(text, "drop-in dll: couldn't run CnCFpsUnlocker.dll (");
    lstrcatA(text, step);
    lstrcatA(text, "). The game runs without the fixes.\r\n");
    if (dotnet)
        lstrcatA(text, "It needs .NET Framework 4 (on Linux, Proton's own wine-mono is enough). "
                       "Please post this log on GitHub.\r\n");
    log_line(text, 0);
}

/* crashes: write where, so a report says which fix (or none) was involved. first-chance, so a few of
   these can be harmless if the game kept running */
#ifndef RA3_V01_RELEASE
static LONG exceptions_logged;
static DWORD game_base, game_end;

static LONG __stdcall on_exception(EXCEPTION_POINTERS *e)
{
    DWORD code = e->ExceptionRecord->ExceptionCode;
    DWORD eip = (DWORD)e->ContextRecord->Eip;
    MEMORY_BASIC_INFORMATION mbi;
    char text[256], *p;
    int ours;
    if (code != EXCEPTION_ACCESS_VIOLATION && code != EXCEPTION_INT_DIVIDE_BY_ZERO && code != EXCEPTION_ILLEGAL_INSTRUCTION
        && code != EXCEPTION_PRIV_INSTRUCTION)
        return EXCEPTION_CONTINUE_SEARCH;
    /* only the game's own code and our patch code: the games trip over a few handled ones inside windows dlls
       while starting up (memory probing), those would fill the log before a real crash */
    ours = VirtualQuery((void *)eip, &mbi, sizeof(mbi)) && mbi.Type == MEM_PRIVATE;
    if (!ours && (eip < game_base || eip >= game_end)) return EXCEPTION_CONTINUE_SEARCH;
    if (InterlockedIncrement(&exceptions_logged) > 8) return EXCEPTION_CONTINUE_SEARCH;
    p = text;
    lstrcpyA(p, "exception "); p += lstrlenA(p);
    p = put_hex(p, code);
    lstrcpyA(p, " at "); p += lstrlenA(p);
    p = put_hex(p, eip);
    if (code == EXCEPTION_ACCESS_VIOLATION && e->ExceptionRecord->NumberParameters >= 2)
    {
        lstrcpyA(p, e->ExceptionRecord->ExceptionInformation[0] ? " writing " : " reading "); p += lstrlenA(p);
        p = put_hex(p, (DWORD)e->ExceptionRecord->ExceptionInformation[1]);
    }
    /* our stubs live in VirtualAlloc'd memory, the game's code in its exe image */
    if (ours) { lstrcpyA(p, " (in the unlocker's patch code)"); p += lstrlenA(p); }
    lstrcpyA(p, "\r\n");
    log_line(text, 1);
    return EXCEPTION_CONTINUE_SEARCH;
}
#endif

static void run_patches(void)
{
    WCHAR assembly[MAX_PATH];
    HMODULE mscoree;
    CreateInstanceFn create;
    Com *meta = 0, *info = 0, *host = 0;
    DWORD ret = 0;

    /* started by RA3HighFps.exe (linux): it patched the game from outside already, nothing to do here
       (and .net fails under proton, which would overwrite its log with an error) */
#ifndef RA3_V01_RELEASE
    if (GetEnvironmentVariableW(L"CNCFPS_LAUNCHER", assembly, MAX_PATH)) return;
#endif
    lstrcpyW(assembly, dll_dir);
    lstrcatW(assembly, L"\\CnCFpsUnlocker.dll");
    if (GetFileAttributesW(assembly) == INVALID_FILE_ATTRIBUTES) { load_failed("CnCFpsUnlocker.dll isn't next to the game", 0); return; }
    mscoree = LoadLibraryW(L"mscoree.dll");
    if (!mscoree) { load_failed("no mscoree.dll", 1); return; }
    create = (CreateInstanceFn)GetProcAddress(mscoree, "CLRCreateInstance");
    if (!create || create(&CLSID_CLRMetaHost, &IID_ICLRMetaHost, (void **)&meta) < 0) { load_failed("no .NET 4 host", 1); return; }
    if (((GetRuntimeFn)meta->vt[3])(meta, L"v4.0.30319", &IID_ICLRRuntimeInfo, (void **)&info) < 0) { load_failed(".NET 4 isn't installed", 1); return; }
    if (((GetInterfaceFn)info->vt[9])(info, &CLSID_CLRRuntimeHost, &IID_ICLRRuntimeHost, (void **)&host) < 0) { load_failed("couldn't get the .NET runtime", 1); return; }
    if (((StartFn)host->vt[3])(host) < 0) { load_failed("couldn't start .NET", 1); return; }
    {
        /* the code says why: 80070002 file not found, 80131040 version mismatch, 80070057 bad type name (wine-mono
           wants Namespace.Class), 80131604 an exception inside CnCFpsUnlocker.dll */
        HRESULT hr = ((ExecFn)host->vt[11])(host, assembly, L"SAGEUnlocked.DllEntry", L"Run", dll_dir, &ret);
        if (hr < 0)
        {
            char step[64] = "couldn't call into CnCFpsUnlocker.dll, error 00000000";
            int k;
            for (k = 0; k < 8; k++) step[lstrlenA(step) - 1 - k] = "0123456789ABCDEF"[((DWORD)hr >> (k * 4)) & 15];
            load_failed(step, 1);
            return;
        }
    }
    /* ret 1 = patched (CnCFpsUnlocker.dll wrote the log). from here on, note any crash */
#ifndef RA3_V01_RELEASE
    if (ret == 1) AddVectoredExceptionHandler(0, on_exception);
#endif
}

static void __cdecl on_entry(void)
{
    DWORD old;
    int i;
#ifndef RA3_V01_RELEASE
    if (entry_ptr == entry)
#endif
    {
        /* only restore if we didn't chain (someone else might have hooked after us) */
        if (!VirtualProtect(entry, 5, PAGE_EXECUTE_READWRITE, &old)) return;
        for (i = 0; i < 5; i++) entry[i] = saved[i];
        VirtualProtect(entry, 5, old, &old);
        FlushInstructionCache(GetCurrentProcess(), entry, 5);
    }
    run_patches();
}

#ifndef RA3_V01_RELEASE
static int is_game_process(void)
{
    WCHAR exe[MAX_PATH];
    int n = GetModuleFileNameW(0, exe, MAX_PATH);
    WCHAR *name = exe + n;
    WIN32_FILE_ATTRIBUTE_DATA fa;
    /* RA3_1.xx.game, cnc3game.dat, cnc3ep1.dat, bfme game.dat */
    if (n > 5 && (lstrcmpiW(exe + n - 5, L".game") == 0 || lstrcmpiW(exe + n - 4, L".dat") == 0)) return 1;
    /* the BFME All In One Launcher puts the whole game in place of lotrbfme2.exe / lotrbfme2ep1.exe (normally a
       ~500 KB launcher that starts game.dat). only the big one is the game */
    while (name > exe && name[-1] != L'\\') name--;
    if (CompareStringW(LOCALE_INVARIANT, NORM_IGNORECASE, name, 8, L"lotrbfme", 8) != CSTR_EQUAL) return 0;
    return GetFileAttributesExW(exe, GetFileExInfoStandard, &fa) && (fa.nFileSizeHigh || fa.nFileSizeLow > 4000000);
}
#else
static DWORD verified_release_entry(void)
{
    WCHAR exe[MAX_PATH], *name;
    char hash[65], text[160];
    DWORD n = GetModuleFileNameW(0, exe, MAX_PATH), rva;
    if (!n || n >= MAX_PATH) return 0;
    for (name = exe + n; name > exe && name[-1] != L'\\'; --name) {}
    if (n < 5 || lstrcmpiW(exe + n - 5, L".game")) return 0;
    rva = release_image(exe, hash);
    if (rva && !lstrcmpiW(name, L"RA3_1.12.game")) return rva;
    lstrcpyA(text, "Stock fallback; unsupported executable; SHA-256=");
    lstrcatA(text, hash);
    lstrcatA(text, "\r\n");
    log_line(text, 1);
    return 0;
}
#endif

BOOL WINAPI DllMain(HINSTANCE inst, DWORD reason, LPVOID reserved)
{
    (void)reserved;
    if (reason == DLL_PROCESS_ATTACH)
    {
        IMAGE_DOS_HEADER *dos;
        IMAGE_NT_HEADERS *nt;
        BYTE *stub, *p;
        DWORD old;
        int i;
#ifdef RA3_V01_RELEASE
        DWORD pinned;
        const BYTE signature[] = {0xE8,0xA4,0x03,0,0,0xE9,0x35,0xFD,0xFF,0xFF};
#endif

        DisableThreadLibraryCalls(inst);
        if (!GetModuleFileNameW(inst, dll_dir, MAX_PATH - 32)) return FALSE;
        for (i = lstrlenW(dll_dir); i > 0 && dll_dir[i] != L'\\'; i--) {}
        dll_dir[i] = 0;
        load_real();
#ifdef RA3_V01_RELEASE
        pinned = verified_release_entry();
        if (!pinned) return TRUE;
#else
        if (!is_game_process()) return TRUE;
#endif

        /* loader lock is held here so no .net yet. hook the entry point:
           pushad / call on_entry / popad / [first call] / jmp [entry_ptr]
           entry starts with call __security_init_cookie in all 3 games, run it from the stub */
        dos = (IMAGE_DOS_HEADER *)GetModuleHandleW(0);
        nt = (IMAGE_NT_HEADERS *)((BYTE *)dos + dos->e_lfanew);
#ifdef RA3_V01_RELEASE
        if ((DWORD)dos != 0x400000 || nt->OptionalHeader.AddressOfEntryPoint != pinned) {
            log_line("Stock fallback; unexpected live startup address.\r\n", 1);
            return TRUE;
        }
#else
        game_base = (DWORD)dos;
        game_end = game_base + nt->OptionalHeader.SizeOfImage;
#endif
        entry = (BYTE *)dos + nt->OptionalHeader.AddressOfEntryPoint;
#ifdef RA3_V01_RELEASE
        for (i = 0; i < (int)sizeof(signature); ++i) {
            if (entry[i] != signature[i]) {
                log_line("Stock fallback; startup bytes differ in memory.\r\n", 1);
                return TRUE;
            }
        }
#endif
        entry_ptr = entry;
#ifdef RA3_V01_RELEASE
        stub = (BYTE *)VirtualAlloc(0, 64, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
#else
        stub = (BYTE *)VirtualAlloc(0, 64, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
#endif
        if (!stub) return TRUE;
        p = stub;
        *p++ = 0x60;                                                    /* pushad */
        *p++ = 0xE8; *(DWORD *)p = (DWORD)((BYTE *)on_entry - (p + 4)); p += 4;   /* call on_entry */
        *p++ = 0x61;                                                    /* popad */
        if (entry[0] == 0xE8)
        {
            BYTE *target = entry + 5 + *(int *)(entry + 1);
            *p++ = 0xE8; *(DWORD *)p = (DWORD)(target - (p + 4)); p += 4;         /* call <first call> */
            entry_ptr = entry + 5;
        }
        *p++ = 0xFF; *p++ = 0x25; *(DWORD *)p = (DWORD)&entry_ptr; p += 4;       /* jmp [entry_ptr] */
        for (i = 0; i < 5; i++) saved[i] = entry[i];
#ifdef RA3_V01_RELEASE
        if (!VirtualProtect(stub, 64, PAGE_EXECUTE_READ, &old) ||
            !FlushInstructionCache(GetCurrentProcess(), stub, 64)) return TRUE;
#endif
        if (!VirtualProtect(entry, 5, PAGE_EXECUTE_READWRITE, &old)) return TRUE;
        entry[0] = 0xE9; *(DWORD *)(entry + 1) = (DWORD)(stub - (entry + 5));   /* jmp stub */
        VirtualProtect(entry, 5, old, &old);
        FlushInstructionCache(GetCurrentProcess(), entry, 5);
    }
    return TRUE;
}
