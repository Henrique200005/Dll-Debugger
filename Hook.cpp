#define WIN32_LEAN_AND_MEAN
#define NOMINMAX

#include <windows.h>
#include <tlhelp32.h>
#include <intrin.h>

#include <cstring>
#include <cstdio>
#include <string>
#include <vector>

#include "Hook.h"
#include "Log.h"

#define DLLDBG_VERSAO "2.2 (2026-09-26)"

thread_local int g_hookDepth = 0;

namespace
{
    HMODULE g_self = nullptr;
    volatile LONG g_running = 1;
    FARPROC(WINAPI* g_realGetProcAddress)(HMODULE, LPCSTR) = nullptr;

    struct LdrDataX
    {
        ULONG Length;
        BOOLEAN Initialized;
        PVOID SsHandle;
        LIST_ENTRY InLoadOrderModuleList;
    };

    struct LdrEntryX
    {
        LIST_ENTRY InLoadOrderLinks;
        LIST_ENTRY InMemoryOrderLinks;
        LIST_ENTRY InInitializationOrderLinks;
        PVOID DllBase;
    };

    using EnumCb = void(*)(HMODULE, void*);

    PVOID CurrentPeb()
    {
#ifdef _WIN64
        return (PVOID)__readgsqword(0x60);
#else
        return (PVOID)__readfsdword(0x30);
#endif
    }

    void EnumModulesPeb(EnumCb cb, void* ctx)
    {
        BYTE* peb = (BYTE*)CurrentPeb();
        if (!peb)
            return;

#ifdef _WIN64
        LdrDataX* ldr = *(LdrDataX**)(peb + 0x18);
#else
        LdrDataX* ldr = *(LdrDataX**)(peb + 0x0C);
#endif
        if (!ldr || !ldr->InLoadOrderModuleList.Flink)
            return;

        LIST_ENTRY* head = &ldr->InLoadOrderModuleList;
        LIST_ENTRY* e = head->Flink;
        for (int guard = 0; e && e != head && guard < 4096; ++guard, e = e->Flink)
        {
            auto* entry = (LdrEntryX*)e;
            if (entry->DllBase)
                cb((HMODULE)entry->DllBase, ctx);
        }
    }

    void EnumModulesToolhelp(EnumCb cb, void* ctx)
    {
        HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32,
                                               GetCurrentProcessId());
        if (snap == INVALID_HANDLE_VALUE)
            return;

        MODULEENTRY32W me{};
        me.dwSize = sizeof(me);
        if (Module32FirstW(snap, &me))
        {
            int guard = 0;
            do
            {
                if (me.hModule)
                    cb(me.hModule, ctx);
                if (++guard >= 4096)
                    break;
            } while (Module32NextW(snap, &me));
        }
        CloseHandle(snap);
    }

    void ResolveSpecs()
    {
        // HookScope: our own resolutions must not be redirected
        // (or registered) by the GetProcAddress/LdrGetProcedureAddress hooks.
        HookScope hs;
        for (size_t i = 0; i < g_specCount; ++i)
        {
            if (g_specs[i].real)
                continue;
            HMODULE h = GetModuleHandleA(g_specs[i].dll);
            if (!h)
                continue;
            g_specs[i].real = (void*)GetProcAddress(h, g_specs[i].fn);
        }
    }

    std::wstring ModuleBaseName(HMODULE mod)
    {
        wchar_t buf[1024] = {};
        DWORD n = GetModuleFileNameW(mod, buf, 1024);
        if (n == 0)
            return L"";
        std::wstring p(buf, n);
        size_t s = p.find_last_of(L"\\/");
        return (s == std::wstring::npos) ? p : p.substr(s + 1);
    }

    void ResolveSpecsForModule(HMODULE mod)
    {
        HookScope hs;
        std::wstring base = ModuleBaseName(mod);
        if (base.empty())
            return;
        std::string base8 = Log::Narrow(base);

        for (size_t i = 0; i < g_specCount; ++i)
        {
            if (g_specs[i].real)
                continue;
            if (_stricmp(base8.c_str(), g_specs[i].dll) != 0)
                continue;
            g_specs[i].real = (void*)GetProcAddress(mod, g_specs[i].fn);
        }
    }

    bool PatchModule(HMODULE mod, bool restore)
    {
        if (!mod || mod == g_self)
            return false;

        BYTE* base = (BYTE*)mod;
        auto* dos = (IMAGE_DOS_HEADER*)base;
        if (dos->e_magic != IMAGE_DOS_SIGNATURE)
            return false;
        if (dos->e_lfanew < (LONG)sizeof(IMAGE_DOS_HEADER) || dos->e_lfanew > 0x1000000)
            return false;

        auto* nt = (IMAGE_NT_HEADERS*)(base + dos->e_lfanew);
        if (nt->Signature != IMAGE_NT_SIGNATURE)
            return false;
        if (nt->OptionalHeader.SizeOfImage == 0)
            return false;

        const IMAGE_DATA_DIRECTORY& dir =
            nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT];
        if (!dir.VirtualAddress || dir.VirtualAddress >= nt->OptionalHeader.SizeOfImage)
            return false;

        auto* imp = (IMAGE_IMPORT_DESCRIPTOR*)(base + dir.VirtualAddress);
        for (int desc = 0; imp->Name && desc < 1024; ++imp, ++desc)
        {
            if (!imp->FirstThunk)
                continue;

            auto* ft = (IMAGE_THUNK_DATA*)(base + imp->FirstThunk);
            for (int i = 0; i < 65536 && ft[i].u1.Function; ++i)
            {
                void* addr = (void*)(ULONG_PTR)ft[i].u1.Function;

                for (size_t s = 0; s < g_specCount; ++s)
                {
                    const ApiSpec& sp = g_specs[s];
                    if (!sp.hook || !sp.real)
                        continue;

                    bool match = restore ? (addr == sp.hook) : (addr == sp.real);
                    if (!match)
                        continue;

                    void* value = restore ? sp.real : sp.hook;
                    DWORD old = 0;
                    if (VirtualProtect(&ft[i].u1.Function, sizeof(ULONG_PTR),
                                       PAGE_READWRITE, &old))
                    {
                        ft[i].u1.Function = (ULONG_PTR)value;
                        DWORD tmp = 0;
                        VirtualProtect(&ft[i].u1.Function, sizeof(ULONG_PTR), old, &tmp);
                    }
                    break;
                }
            }
        }
        return true;
    }

    void PatchCb(HMODULE mod, void*)
    {
        PatchModule(mod, false);
    }

    void RestoreCb(HMODULE mod, void*)
    {
        PatchModule(mod, true);
    }

    // -------------------------------------------------------------------------
    // Inline hook: writes a jump into the prologue of the original function.
    // Catches calls even when the IAT is rebuilt by the protector
    // (VMProtect) or when the address was already resolved/copied beforehand.
    // -------------------------------------------------------------------------
    struct Insn
    {
        size_t len = 0;
        int relOff = -1;   // offset do deslocamento relativo (branch)
        int relSz = 0;     // 1 or 4
        int ripOff = -1;   // offset of the RIP-relative disp32
        bool term = false; // ret/jmp: no linear code follows
    };

    static const char* g_motivo = "";
    static volatile LONG g_inlineLock = 0;
    static int g_inlineLogOk = -1;
    static int g_inlineLogFalhou = -1;

    // Diagnostics: how long each phase of the inline installation takes.
    static ULONGLONG g_msDecod = 0;
    static ULONGLONG g_msFreeze = 0;
    static ULONGLONG g_msProt = 0;
    static ULONGLONG g_msSnap = 0;
    static ULONGLONG g_msSus = 0;

    struct InlineGuard
    {
        InlineGuard()
        {
            while (InterlockedCompareExchange(&g_inlineLock, 1, 0) != 0)
                Sleep(1);
        }
        ~InlineGuard() { InterlockedExchange(&g_inlineLock, 0); }
    };

    static size_t ModRmSize(const BYTE* p, size_t avail, bool ripOk, size_t* ripPos)
    {
        *ripPos = (size_t)-1;
        if (avail < 1)
            return 0;
        unsigned mod = p[0] >> 6;
        unsigned rm = p[0] & 7;
        size_t n = 1;
        if (mod == 3)
            return 1;
        if (rm == 4)
        {
            if (avail < 2)
                return 0;
            unsigned base = p[1] & 7;
            n = 2;
            if (mod == 0 && base == 5)
            {
                if (avail < n + 4)
                    return 0;
                n += 4;
            }
        }
        else if (mod == 0 && rm == 5)
        {
            if (avail < n + 4)
                return 0;
            if (ripOk)
                *ripPos = n;
            n += 4;
        }
        if (mod == 1)
        {
            if (avail < n + 1)
                return 0;
            n += 1;
        }
        else if (mod == 2)
        {
            if (avail < n + 4)
                return 0;
            n += 4;
        }
        return n;
    }

    // Size of ONE instruction. Returns false for anything we cannot
    // measure reliably (VEX/EVEX, rare escapes) - in that case the
    // inline hook is simply skipped and we stay with the IAT.
    static bool DecodeAt(const BYTE* p, size_t avail, Insn* out)
    {
        *out = Insn();
        if (avail == 0)
            return false;

        size_t i = 0;
        bool op66 = false, addr67 = false, rexW = false;
        while (i < avail && i < 14)
        {
            BYTE b = p[i];
            if (b == 0x66) { op66 = true; ++i; continue; }
            if (b == 0x67) { addr67 = true; ++i; continue; }
            if (b == 0xF0 || b == 0xF2 || b == 0xF3) { ++i; continue; }
            if (b == 0x2E || b == 0x3E || b == 0x26 || b == 0x36 || b == 0x64 ||
                b == 0x65) { ++i; continue; }
#ifdef _WIN64
            if (b >= 0x40 && b <= 0x4F) { if (b & 8) rexW = true; ++i; continue; }
#endif
            break;
        }
        if (i >= avail)
            return false;

        BYTE op = p[i++];
        bool hasMod = false;
        int imm = 0;
        bool term = false;

        if (op == 0x0F)
        {
            if (i >= avail)
                return false;
            BYTE op2 = p[i++];
            if (op2 == 0x38 || op2 == 0x3A)
                return false;
            if (op2 == 0x0F)
            {
                hasMod = true;       // 3DNOW: modrm + imm8
                imm = 1;
            }
            else if (op2 >= 0x80 && op2 <= 0x8F)
            {
                imm = 6;             // jcc rel32
                term = true;
            }
            else if (op2 == 0x70 || (op2 >= 0x71 && op2 <= 0x73) || op2 == 0xC2 ||
                     op2 == 0xC4 || op2 == 0xC5 || op2 == 0xC6 || op2 == 0xBA ||
                     op2 == 0xA4 || op2 == 0xAC)
            {
                hasMod = true;
                imm = 1;
            }
            else if (op2 == 0x05 || op2 == 0x06 || op2 == 0x07 || op2 == 0x08 ||
                     op2 == 0x09 || op2 == 0x0A || op2 == 0x0B || op2 == 0x0E ||
                     op2 == 0x30 || op2 == 0x31 || op2 == 0x32 || op2 == 0x33 ||
                     op2 == 0x34 || op2 == 0x35 || op2 == 0x37 || op2 == 0x77 ||
                     op2 == 0xA0 || op2 == 0xA1 || op2 == 0xA2 || op2 == 0xA8 ||
                     op2 == 0xA9 || op2 == 0xAA)
            {
                // no ModRM
            }
            else
            {
                hasMod = true;
            }
        }
        else if (op <= 0x3F)
        {
            unsigned r = op & 7;
            if (r <= 2)
                hasMod = true;
            else if (r == 4)
                imm = 1;
            else if (r == 5)
                imm = 2;
        }
        else if (op == 0x62)
        {
#ifdef _WIN64
            return false;           // EVEX
#else
            hasMod = true;          // BOUND
#endif
        }
        else if (op == 0x63) { hasMod = true; }
        else if (op == 0x68) { imm = 2; }
        else if (op == 0x69) { hasMod = true; imm = 2; }
        else if (op == 0x6A) { imm = 1; }
        else if (op == 0x6B) { hasMod = true; imm = 1; }
        else if (op >= 0x6C && op <= 0x6F) { }
        else if (op >= 0x70 && op <= 0x7F) { imm = 5; term = true; }
        else if (op == 0x80 || op == 0x82 || op == 0x83) { hasMod = true; imm = 1; }
        else if (op == 0x81) { hasMod = true; imm = 2; }
        else if (op >= 0x84 && op <= 0x8F) { hasMod = true; }
        else if (op == 0x9A) { return false; }            // call far
        else if (op >= 0x90 && op <= 0x9F) { }
        else if (op >= 0xA0 && op <= 0xA3) { imm = 8; }
        else if (op >= 0xA4 && op <= 0xA7) { }
        else if (op == 0xA8) { imm = 1; }
        else if (op == 0xA9) { imm = 2; }
        else if (op >= 0xAA && op <= 0xAF) { }
        else if (op >= 0xB0 && op <= 0xB7) { imm = 1; }
        else if (op >= 0xB8 && op <= 0xBF) { imm = 4; }
        else if (op == 0xC0 || op == 0xC1) { hasMod = true; imm = 1; }
        else if (op == 0xC2) { imm = 7; term = true; }
        else if (op == 0xC3) { term = true; }
        else if (op == 0xC4 || op == 0xC5) { return false; }   // VEX
        else if (op == 0xC6) { hasMod = true; imm = 1; }
        else if (op == 0xC7) { hasMod = true; imm = 2; }
        else if (op == 0xC8) { imm = 9; }
        else if (op == 0xCA) { imm = 7; term = true; }
        else if (op == 0xCB) { term = true; }
        else if (op == 0xCD) { imm = 1; }
        else if (op >= 0xD0 && op <= 0xD3) { hasMod = true; }
        else if (op == 0xD4 || op == 0xD5) { imm = 1; }
        else if (op >= 0xD8 && op <= 0xDF) { hasMod = true; }
        else if (op >= 0xE0 && op <= 0xE3) { imm = 5; term = true; }
        else if (op >= 0xE4 && op <= 0xE7) { imm = 1; }
        else if (op == 0xE8 || op == 0xE9) { imm = 6; term = true; }
        else if (op == 0xEA) { return false; }
        else if (op == 0xEB) { imm = 5; term = true; }
        else if (op == 0xF6) { hasMod = true; imm = 10; }
        else if (op == 0xF7) { hasMod = true; imm = 11; }
        else if (op == 0xFE || op == 0xFF) { hasMod = true; }
        else if (op >= 0x50 && op <= 0x5F) { }
        else if (op == 0x60 || op == 0x61) { }
        else if (op == 0xC9 || op == 0xCC || op == 0xCE || op == 0xCF) { }
        else if (op == 0xD6 || op == 0xD7) { }
        else if (op >= 0xEC && op <= 0xEF) { }
        else if (op == 0xF1 || op == 0xF4 || op == 0xF5) { }
        else if (op >= 0xF8 && op <= 0xFD) { }
        else { return false; }

        size_t ripPos = (size_t)-1;
        size_t modLen = 0;
        if (hasMod)
        {
            bool ripOk = false;
#ifdef _WIN64
            ripOk = !addr67;
#endif
            modLen = ModRmSize(p + i, avail - i, ripOk, &ripPos);
            if (modLen == 0)
                return false;
        }

        size_t immLen = 0;
        switch (imm)
        {
        case 1: immLen = 1; break;
        case 2: immLen = op66 ? 2 : 4; break;
        case 4: immLen = rexW ? 8 : (op66 ? 2 : 4); break;
        case 5: immLen = 1; break;
        case 6: immLen = op66 ? 2 : 4; break;
        case 7: immLen = 2; break;
        case 8:
#ifdef _WIN64
            immLen = addr67 ? 4 : (op66 ? 2 : 8);
#else
            immLen = op66 ? 2 : 4;
#endif
            break;
        case 9: immLen = 3; break;
        case 10:
        case 11:
            if (!hasMod || i + modLen >= avail)
                return false;
            if (((p[i + modLen] >> 3) & 7) <= 1)
                immLen = (imm == 10) ? 1 : (op66 ? 2 : 4);
            break;
        default: break;
        }

        size_t total = i + modLen + immLen;
        if (total == 0 || total > avail)
            return false;

        out->len = total;
        out->term = term;
        if (imm == 5 || imm == 6)
        {
            out->relOff = (int)i;
            out->relSz = (int)immLen;
            if ((size_t)out->relOff + immLen > total)
                return false;
        }
        if (ripPos != (size_t)-1)
        {
            if (i + ripPos + 4 > total)
                return false;
            out->ripOff = (int)(i + ripPos);
        }
        return true;
    }

    static void* AllocNear(void* target, size_t size)
    {
        SYSTEM_INFO si{};
        GetSystemInfo(&si);
        ULONG_PTR t = (ULONG_PTR)target;
        const ULONG_PTR step = 0x10000;
        for (ULONG_PTR d = step; d < 0x40000000; d += step)
        {
            for (int s = 0; s < 2; ++s)
            {
                ULONG_PTR a = (s == 0) ? (t - d) : (t + d);
                a &= ~(ULONG_PTR)0xFFFF;
                if (a < (ULONG_PTR)si.lpMinimumApplicationAddress)
                    continue;
                if (a > (ULONG_PTR)si.lpMaximumApplicationAddress)
                    continue;
                LONG64 dist = (LONG64)a - (LONG64)t;
                if (dist > 0x7FFFFFFF || dist < (LONG64)-0x7FFFFFFF)
                    continue;
                void* p = VirtualAlloc((void*)a, size, MEM_COMMIT | MEM_RESERVE,
                                       PAGE_EXECUTE_READWRITE);
                if (p)
                    return p;
            }
        }
        return nullptr;
    }

    // Process thread list with a TTL: the Toolhelp snapshot walks the
    // TODO whole system (~8000 threads here) and costs ~35ms - impossible
    // to repeat it 60+ times in a row.
    static std::vector<DWORD> g_tidCache;
    static ULONGLONG g_tidStamp = 0;

    static void FreezeOther(std::vector<HANDLE>& out)
    {
        ULONGLONG t0 = GetTickCount64();
        DWORD self = GetCurrentThreadId();
        DWORD pid = GetCurrentProcessId();

        if (g_tidCache.empty() || GetTickCount64() - g_tidStamp > 100)
        {
            g_tidCache.clear();
            HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
            if (snap != INVALID_HANDLE_VALUE)
            {
                THREADENTRY32 te{};
                te.dwSize = sizeof(te);
                if (Thread32First(snap, &te))
                {
                    do
                    {
                        if (te.th32OwnerProcessID == pid)
                            g_tidCache.push_back(te.th32ThreadID);
                    } while (Thread32Next(snap, &te));
                }
                CloseHandle(snap);
            }
            g_tidStamp = GetTickCount64();
        }
        g_msSnap += GetTickCount64() - t0;

        ULONGLONG t1 = GetTickCount64();
        // Open all handles BEFORE suspending: an OpenThread done after
        // we already suspended some thread may wait on a lock that is
        // held by that thread (deadlock).
        std::vector<HANDLE> hs;
        hs.reserve(g_tidCache.size());
        for (DWORD id : g_tidCache)
        {
            if (id == self)
                continue;
            HANDLE th = OpenThread(THREAD_SUSPEND_RESUME, FALSE, id);
            if (!th)
                continue;
            // The id may have been reused by another thread (the 100ms
            // cache window): verify the process before suspending.
            if (GetProcessIdOfThread(th) != pid)
            {
                CloseHandle(th);
                continue;
            }
            hs.push_back(th);
        }
        for (HANDLE th : hs)
        {
            if (SuspendThread(th) != (DWORD)-1)
                out.push_back(th);
            else
                CloseHandle(th);
        }
        g_msSus += GetTickCount64() - t1;
    }

    static void ThawThreads(std::vector<HANDLE>& v)
    {
        for (HANDLE h : v)
        {
            ResumeThread(h);
            CloseHandle(h);
        }
        v.clear();
    }

    static bool InstallInline(ApiSpec& sp)
    {
        HookScope hs;
        if (sp.inlineOn)
            return true;
        if (sp.inlineFail)
            return false;
        if (!sp.real || !sp.hook)
        {
            g_motivo = "address/hook unresolved";
            return false;
        }

        g_motivo = "";
        sp.inlineFail = 1;

        for (size_t i = 0; i < g_specCount; ++i)
        {
            if (&g_specs[i] != &sp && g_specs[i].inlineOn && g_specs[i].real == sp.real)
            {
                g_motivo = "address already used by another api";
                return false;
            }
        }

        MEMORY_BASIC_INFORMATION mbi{};
        if (!VirtualQuery(sp.real, &mbi, sizeof(mbi)) || mbi.State != MEM_COMMIT)
        {
            g_motivo = "address not mapped";
            return false;
        }
        if (mbi.Protect & (PAGE_GUARD | PAGE_NOACCESS))
        {
            g_motivo = "protected page";
            return false;
        }
        if (!(mbi.Protect & (PAGE_EXECUTE | PAGE_EXECUTE_READ |
                             PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY)))
        {
            g_motivo = "address not executable";
            return false;
        }
        {
            MEMORY_BASIC_INFORMATION m2{};
            if (!VirtualQuery((const BYTE*)sp.real + 16, &m2, sizeof(m2)) ||
                m2.State != MEM_COMMIT || (m2.Protect & (PAGE_GUARD | PAGE_NOACCESS)))
            {
                g_motivo = "prologue crosses invalid page";
                return false;
            }
        }

        const BYTE* code = (const BYTE*)sp.real;

        ULONGLONG tDec = GetTickCount64();

        struct Step
        {
            size_t off;
            Insn in;
        };
        std::vector<Step> steps;
        size_t stolen = 0;
        while (stolen < 5)
        {
            Insn in;
            if (!DecodeAt(code + stolen, 16 - stolen, &in))
            {
                g_motivo = "prologue not decoded";
                return false;
            }
            if (in.len == 0 || stolen + in.len > 15)
            {
                g_motivo = "instruction too long";
                return false;
            }
            steps.push_back({stolen, in});
            stolen += in.len;
            if (in.term)
                break;
        }
        if (stolen < 5)
        {
            g_motivo = "function too short";
            return false;
        }

        void* page = AllocNear(sp.real, 0x1000);
        if (!page)
        {
            g_motivo = "no memory near function";
            return false;
        }
        g_msDecod += GetTickCount64() - tDec;

        BYTE* tramp = (BYTE*)page;
        size_t di = 0;
        for (size_t k = 0; k < steps.size(); ++k)
        {
            const BYTE* src = code + steps[k].off;
            const Insn& in = steps[k].in;
            if (di + in.len + 5 >= 64)
            {
                g_motivo = "trampoline does not fit";
                VirtualFree(page, 0, MEM_RELEASE);
                return false;
            }
            memcpy(tramp + di, src, in.len);

            if (in.ripOff >= 0)
            {
                int old = 0;
                memcpy(&old, tramp + di + in.ripOff, 4);
                LONG64 alvo = (LONG64)(src + in.len) + old;
                int novo = (int)(alvo - ((LONG64)(tramp + di) + in.len));
                memcpy(tramp + di + in.ripOff, &novo, 4);
            }
            if (in.relOff >= 0)
            {
                LONG64 alvo = 0;
                if (in.relSz == 1)
                {
                    signed char old = (signed char)tramp[di + in.relOff];
                    alvo = (LONG64)(src + in.len) + old;
                    LONG64 dist = alvo - ((LONG64)(tramp + di) + in.len);
                    if (dist < -128 || dist > 127)
                    {
                        g_motivo = "relative branch too far";
                        VirtualFree(page, 0, MEM_RELEASE);
                        return false;
                    }
                    tramp[di + in.relOff] = (BYTE)(char)dist;
                }
                else
                {
                    int old = 0;
                    memcpy(&old, tramp + di + in.relOff, 4);
                    alvo = (LONG64)(src + in.len) + old;
                    int novo = (int)(alvo - ((LONG64)(tramp + di) + in.len));
                    memcpy(tramp + di + in.relOff, &novo, 4);
                }
            }
            di += in.len;
        }
        {
            int volta = (int)((LONG64)(code + stolen) - ((LONG64)(tramp + di) + 5));
            tramp[di] = 0xE9;
            memcpy(tramp + di + 1, &volta, 4);
        }

        BYTE* relay = tramp + 64;
        relay[0] = 0xFF;
        relay[1] = 0x25;
#ifdef _WIN64
        relay[2] = 0x02;
        relay[3] = 0;
        relay[4] = 0;
        relay[5] = 0;
        memcpy(relay + 8, &sp.hook, sizeof(void*));
#else
        DWORD abs = (DWORD)(ULONG_PTR)(relay + 6);
        memcpy(relay + 2, &abs, 4);
        memcpy(relay + 6, &sp.hook, sizeof(void*));
#endif

        sp.tramp = tramp;
        sp.relay = relay;
        sp.stolen = (unsigned char)stolen;

        // Our code calls GetProcAddress internally: after the patch that
        // address also enters the hook, so we must go through the trampoline.
        if (_stricmp(sp.dll, "kernel32.dll") == 0 &&
            _stricmp(sp.fn, "GetProcAddress") == 0)
            g_realGetProcAddress = (FARPROC(WINAPI*)(HMODULE, LPCSTR))tramp;

        std::vector<HANDLE> frozen;
        DWORD oldProt = 0;
        // VirtualProtect outside the suspension: it may wait on system
        // locks that would be held by a suspended thread (deadlock).
        ULONGLONG tProt = GetTickCount64();
        bool ok = VirtualProtect(sp.real, 16, PAGE_EXECUTE_READWRITE, &oldProt) != 0;
        ULONGLONG tFrz = GetTickCount64();
        g_msProt += tFrz - tProt;
        if (ok)
        {
            FreezeOther(frozen);
            memcpy(sp.orig, sp.real, stolen);
            int rel = (int)((BYTE*)relay - (code + 5));
            BYTE* w = (BYTE*)sp.real;
            w[0] = 0xE9;
            memcpy(w + 1, &rel, 4);
            for (size_t p = 5; p < stolen; ++p)
                w[p] = 0x90;
            ThawThreads(frozen);
            ULONGLONG tDep = GetTickCount64();
            g_msFreeze += tDep - tFrz;

            DWORD tmp = 0;
            ULONGLONG tP2 = GetTickCount64();
            VirtualProtect(sp.real, 16, oldProt, &tmp);
            FlushInstructionCache(GetCurrentProcess(), sp.real, stolen);
            g_msProt += GetTickCount64() - tP2;
        }
        else
        {
            ThawThreads(frozen);
            g_msFreeze += GetTickCount64() - tFrz;
        }

        if (!ok)
        {
            sp.tramp = nullptr;
            sp.relay = nullptr;
            sp.stolen = 0;
            g_motivo = "VirtualProtect failed";
            return false;
        }

        sp.inlineOn = 1;
        sp.inlineFail = 0;
        return true;
    }

    static void RemoveInline(ApiSpec& sp)
    {
        HookScope hs;
        if (!sp.inlineOn || !sp.real || !sp.stolen)
            return;

        std::vector<HANDLE> frozen;
        DWORD oldProt = 0;
        if (VirtualProtect(sp.real, 16, PAGE_EXECUTE_READWRITE, &oldProt))
        {
            FreezeOther(frozen);
            memcpy((BYTE*)sp.real, sp.orig, sp.stolen);
            ThawThreads(frozen);

            DWORD tmp = 0;
            VirtualProtect(sp.real, 16, oldProt, &tmp);
            FlushInstructionCache(GetCurrentProcess(), sp.real, sp.stolen);
        }
        else
        {
            ThawThreads(frozen);
        }

        sp.inlineOn = 0;
        sp.tramp = nullptr;
        sp.relay = nullptr;
        sp.stolen = 0;
    }

    // Secondary entry points: mswsock returns provider-specific pointers from
    // WSAIoctl(SIO_GET_EXTENSION_FUNCTION_POINTER) that can differ from the
    // DLL's exported stub (AcceptEx export +1C5C0 vs provider +1C780).
    // Calls through the provider pointer must reach the same hook, so patch
    // those addresses with a jump to the primary relay; the original bytes
    // there are never executed (the hook always resumes through the primary
    // trampoline, which runs a full implementation of the same function).
    struct ExtPatch
    {
        ApiSpec* sp;
        void* addr;
        unsigned char orig[16];
        unsigned char stolen;
    };
    static std::vector<ExtPatch> g_extPatches;

    static bool ExtPatched(void* addr)
    {
        for (const auto& e : g_extPatches)
            if (e.addr == addr)
                return true;
        return false;
    }

    static bool InstallExtPatch(ApiSpec& sp, void* addr)
    {
        HookScope hs;
        if (!addr || addr == sp.real)
        {
            g_motivo = "same address";
            return false;
        }
        if (ExtPatched(addr))
        {
            g_motivo = "already patched";
            return false;
        }
        if (!sp.inlineOn || !sp.relay)
        {
            g_motivo = "primary hook not installed";
            return false;
        }
        for (size_t i = 0; i < g_specCount; ++i)
        {
            if (&g_specs[i] != &sp && g_specs[i].inlineOn && g_specs[i].real == addr)
            {
                g_motivo = "address already used by another api";
                return false;
            }
        }
        MEMORY_BASIC_INFORMATION mbi{};
        if (!VirtualQuery(addr, &mbi, sizeof(mbi)) || mbi.State != MEM_COMMIT)
        {
            g_motivo = "address not mapped";
            return false;
        }
        if (mbi.Protect & (PAGE_GUARD | PAGE_NOACCESS))
        {
            g_motivo = "protected page";
            return false;
        }
        if (!(mbi.Protect & (PAGE_EXECUTE | PAGE_EXECUTE_READ |
                             PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY)))
        {
            g_motivo = "address not executable";
            return false;
        }

        ExtPatch ep{};
        ep.sp = &sp;
        ep.addr = addr;
        ep.stolen = 5;

        std::vector<HANDLE> frozen;
        DWORD oldProt = 0;
        if (!VirtualProtect(addr, 16, PAGE_EXECUTE_READWRITE, &oldProt))
        {
            g_motivo = "VirtualProtect failed";
            return false;
        }
        FreezeOther(frozen);
        memcpy(ep.orig, addr, 5);
        int rel = (int)((BYTE*)sp.relay - ((BYTE*)addr + 5));
        BYTE* w = (BYTE*)addr;
        w[0] = 0xE9;
        memcpy(w + 1, &rel, 4);
        ThawThreads(frozen);
        DWORD tmp = 0;
        VirtualProtect(addr, 16, oldProt, &tmp);
        FlushInstructionCache(GetCurrentProcess(), addr, 5);

        g_extPatches.push_back(ep);
        return true;
    }

    static void InstallInlineAll(const char* quando)
    {
        HookScope hs;
        wchar_t flag[8] = {};
        if (GetEnvironmentVariableW(L"DLLDEBUG_INLINE", flag, 8) > 0 &&
            flag[0] == L'0')
            return;

        // DLLDEBUG_INLINE_RANGE=from-to limits installation to a range of
        // spec table indices (trampoline bisection tool).
        size_t r0 = 0, r1 = g_specCount ? g_specCount - 1 : 0;
        wchar_t rng[40] = {};
        if (GetEnvironmentVariableW(L"DLLDEBUG_INLINE_RANGE", rng, 40) > 0)
        {
            int a = -1, b = -1;
            if (swscanf_s(rng, L"%d-%d", &a, &b) == 2 && a >= 0 && b >= a)
            {
                r0 = (size_t)a;
                r1 = (size_t)b < g_specCount - 1 ? (size_t)b : g_specCount - 1;
            }
        }

        InlineGuard guard;
        bool verb = false;
        {
            wchar_t v[8] = {};
            if (GetEnvironmentVariableW(L"DLLDEBUG_INLINE_LOG", v, 8) > 0 &&
                v[0] == L'1')
                verb = true;
        }
        ULONGLONG t0 = GetTickCount64();
        ULONGLONG a0 = g_msDecod, f0 = g_msFreeze, p0 = g_msProt;
        ULONGLONG s0 = g_msSnap, u0 = g_msSus;
        int ok = 0, falhou = 0;
        for (size_t i = 0; i < g_specCount; ++i)
        {
            if (i < r0 || i > r1)
                continue;
            if (g_specs[i].inlineOn)
            {
                ++ok;
                continue;
            }
            if (g_specs[i].inlineFail)
            {
                ++falhou;
                continue;
            }
            if (!g_specs[i].real)
                continue;

            if (InstallInline(g_specs[i]))
            {
                ++ok;
                if (verb)
                {
                    char hx[64] = "";
                    size_t pos = 0;
                    for (size_t k = 0; k < g_specs[i].stolen && pos + 3 < sizeof(hx);
                         ++k)
                        pos += snprintf(hx + pos, sizeof(hx) - pos, "%02X ",
                                        g_specs[i].orig[k]);
                    Log::Writef("SYS", "  inline installed[%u]: %s!%s stolen=%u: %s",
                                (unsigned)i, g_specs[i].dll, g_specs[i].fn,
                                (unsigned)g_specs[i].stolen, hx);
                }
            }
            else
            {
                ++falhou;
                Log::Writef("SYS", "  inline skipped: %s!%s (%s)", g_specs[i].dll,
                            g_specs[i].fn, g_motivo);
            }
        }

        if (ok != g_inlineLogOk || falhou != g_inlineLogFalhou)
        {
            g_inlineLogOk = ok;
            g_inlineLogFalhou = falhou;
            char rngInfo[48] = "";
            if (r0 != 0 || r1 + 1 != g_specCount)
                snprintf(rngInfo, sizeof(rngInfo), " rango=%u-%u", (unsigned)r0,
                         (unsigned)r1);
            Log::Writef("SYS",
                        "Hooks inline: %d active, %d skipped (%s%s; %ums: alloc=%ums freeze=%ums[snap=%ums susp=%ums] prot=%ums)",
                        ok, falhou, quando, rngInfo, (unsigned)(GetTickCount64() - t0),
                        (unsigned)(g_msDecod - a0), (unsigned)(g_msFreeze - f0),
                        (unsigned)(g_msSnap - s0), (unsigned)(g_msSus - u0),
                        (unsigned)(g_msProt - p0));
        }
    }

    static void RemoveInlineAll()
    {
        HookScope hs;
        InlineGuard guard;
        for (auto& e : g_extPatches)
        {
            if (!e.addr || !e.stolen)
                continue;
            std::vector<HANDLE> frozen;
            DWORD oldProt = 0;
            if (VirtualProtect(e.addr, 16, PAGE_EXECUTE_READWRITE, &oldProt))
            {
                FreezeOther(frozen);
                memcpy(e.addr, e.orig, e.stolen);
                ThawThreads(frozen);
                DWORD tmp = 0;
                VirtualProtect(e.addr, 16, oldProt, &tmp);
                FlushInstructionCache(GetCurrentProcess(), e.addr, e.stolen);
            }
            else
            {
                ThawThreads(frozen);
            }
            e.addr = nullptr;
        }
        g_extPatches.clear();
        for (size_t i = 0; i < g_specCount; ++i)
            RemoveInline(g_specs[i]);
    }

    std::string FileStamp(const wchar_t* path)
    {
        HANDLE f = CreateFileW(path, GENERIC_READ,
                               FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr,
                               OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
        if (f == INVALID_HANDLE_VALUE)
            return "";
        FILETIME ft{};
        GetFileTime(f, nullptr, nullptr, &ft);
        CloseHandle(f);

        FILETIME local{};
        if (!FileTimeToLocalFileTime(&ft, &local))
            return "";
        SYSTEMTIME st{};
        if (!FileTimeToSystemTime(&local, &st))
            return "";

        char buf[32];
        std::snprintf(buf, sizeof(buf), "%04u-%02u-%02u %02u:%02u:%02u", st.wYear,
                      st.wMonth, st.wDay, st.wHour, st.wMinute, st.wSecond);
        return buf;
    }

    DWORD WINAPI MonitorProc(LPVOID)
    {
        Log::Writef("SYS", "DllDebugger v%s - PID %lu", DLLDBG_VERSAO,
                    GetCurrentProcessId());

        wchar_t self[1024] = {};
        DWORD n = g_self ? GetModuleFileNameW(g_self, self, 1024) : 0;
        if (n > 0)
            Log::Writef("SYS", "DLL loaded: %s (build %s)",
                        Log::Narrow(std::wstring(self, n)).c_str(),
                        FileStamp(self).c_str());

        Log::Writef("SYS", "Log file: %s", Log::Narrow(Log::FilePath()).c_str());
        LogAmbiente();
        Log::Writef("SYS", "----------------------------------------");

        while (InterlockedCompareExchange(&g_running, 1, 1) == 1)
        {
            ResolveSpecs();
            EnumModulesToolhelp(PatchCb, nullptr);
            InstallInlineAll("monitor");
            Sleep(500);
        }
        return 0;
    }
}

bool PatchModuleIats(HMODULE mod)
{
    return PatchModule(mod, false);
}

void OnModuleLoaded(HMODULE mod)
{
    if (!mod)
        return;
    ResolveSpecsForModule(mod);
    PatchModule(mod, false);
    InstallInlineAll("module");
}

// Registers a function pointer resolved at runtime (mswsock extension
// functions such as ConnectEx are not exported by name) and installs the
// inline hook on first discovery. The provider pointer can differ from the
// exported address already resolved for the spec (AcceptEx, TransmitFile);
// in that case both addresses must enter the same hook.
void RegisterExtensionHook(size_t specId, void* addr)
{
    if (specId >= g_specCount || !addr)
        return;
    ApiSpec& sp = g_specs[specId];
    if (sp.real && sp.real != addr)
    {
        // The extension pointer is the actual provider implementation; the
        // already-resolved address (the DLL export) is a wrapper that can
        // call INTO the provider entry - patching both while resuming
        // through the export would loop. Re-make the hook with the provider
        // address as primary and demote the export to a secondary jump, so
        // every entry lands on the hook and resumes at the provider.
        void* oldReal = sp.real;
        bool ok = false;
        bool dup = false;
        char motivo[128] = "";
        {
            InlineGuard guard;
            dup = ExtPatched(addr) || ExtPatched(oldReal);
            if (!dup)
            {
                if (sp.inlineOn)
                    RemoveInline(sp);
                sp.real = addr;
                sp.inlineFail = 0;
                if (InstallInline(sp))
                {
                    if (InstallExtPatch(sp, oldReal))
                    {
                        ok = true;
                    }
                    else
                    {
                        snprintf(motivo, sizeof(motivo), "%s", g_motivo);
                        RemoveInline(sp);
                        sp.real = oldReal;
                        sp.inlineFail = 0;
                        InstallInline(sp);
                    }
                }
                else
                {
                    snprintf(motivo, sizeof(motivo), "%s", g_motivo);
                    sp.real = oldReal;
                    sp.inlineFail = 0;
                    InstallInline(sp);
                }
            }
        }
        if (ok)
            Log::Writef("SYS",
                        "  extension hooked: %s @ %p (inline, provider primary; "
                        "export @ %p secondary)",
                        sp.fn, addr, oldReal);
        else if (!dup)
            Log::Writef("SYS", "  extension skipped: %s @ %p (%s)", sp.fn, addr,
                        motivo);
        return;
    }
    bool installed = false;
    {
        InlineGuard guard;
        if (!sp.real)
            sp.real = addr;
        if (sp.real == addr && !sp.inlineOn && !sp.inlineFail)
            installed = InstallInline(sp);
    }
    if (installed)
        Log::Writef("SYS", "  extension hooked: %s @ %p (inline)", sp.fn, addr);
}

void InstallHooks(HMODULE self)
{
    g_self = self;
    ResolveSpecs();
    EnumModulesPeb(PatchCb, nullptr);
    // The inline hook (61 installs, with thread freezing) does NOT run
    // here: DllMain executes with the loader lock held and injection would
    // block ~2s. The IAT already covers immediate calls; the inline pass is
    // done right after by the monitoring thread.
}

void UninstallHooks()
{
    InterlockedExchange(&g_running, 0);
    RemoveInlineAll();
    EnumModulesPeb(RestoreCb, nullptr);
}

void StartMonitorThread()
{
    HANDLE h = CreateThread(nullptr, 0, MonitorProc, nullptr, 0, nullptr);
    if (h)
        CloseHandle(h);
}

FARPROC WINAPI Hook_GetProcAddress(HMODULE hModule, LPCSTR name)
{
    auto real = g_realGetProcAddress;
    if (!real)
    {
        HMODULE k32 = GetModuleHandleA("kernel32.dll");
        if (!k32)
            return nullptr;
        HookScope hs;
        real = (FARPROC(WINAPI*)(HMODULE, LPCSTR))::GetProcAddress(k32, "GetProcAddress");
        if (!real)
            return nullptr;
        g_realGetProcAddress = real;
    }

    HookScope hs;
    FARPROC p = real(hModule, name);
    if (!p)
        return p;

    void* addr = (void*)p;

    // Only the application should see the redirected addresses: our own
    // resolutions enter with depth > 0 and stay intact.
    if (hs.outer())
    {
        char path[MAX_PATH] = {};
        const char* dll = "?";
        if (hModule && GetModuleFileNameA(hModule, path, MAX_PATH))
        {
            char* slash = strrchr(path, '\\');
            dll = slash ? slash + 1 : path;
        }
        void* origAddr = addr;
        bool hooked = false;
        for (size_t i = 0; i < g_specCount; ++i)
        {
            bool match = (g_specs[i].real && g_specs[i].real == origAddr);
            if (!match && !g_specs[i].real && (ULONG_PTR)name > 0xFFFF &&
                _stricmp(g_specs[i].fn, name) == 0 &&
                (dll[0] == '?' || _stricmp(g_specs[i].dll, dll) == 0))
            {
                g_specs[i].real = origAddr;
                match = true;
            }
            if (match && g_specs[i].hook)
            {
                addr = g_specs[i].hook;
                p = (FARPROC)addr;
                hooked = true;
                break;
            }
        }

        if ((ULONG_PTR)name <= 0xFFFF)
            Log::Writef("DLL", "GetProcAddress %s ordinal=%u => %p%s", dll,
                        (unsigned)(ULONG_PTR)name, origAddr, hooked ? " (hooked)" : "");
        else
            Log::Writef("DLL", "GetProcAddress %s \"%s\" => %p%s", dll, name, origAddr,
                        hooked ? " (hooked)" : "");
    }
    return p;
}
