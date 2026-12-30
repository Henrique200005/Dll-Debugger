#pragma once

#include <windows.h>

struct ApiSpec
{
    const char* dll;
    const char* fn;
    void* hook;
    void* real;

    // Inline hook: used when the IAT is unreliable (VMProtect, protectors
    // that rebuild/redirect imports or resolve addresses separately).
    void* tramp;                // executable copy of original bytes + jmp back
    void* relay;                // stub within +/-2GB of `real` -> hook
    unsigned char orig[16];     // original bytes (for restore)
    unsigned char stolen;       // how many bytes were replaced
    unsigned char inlineOn;     // 1 = inline hook active
    unsigned char inlineFail;   // 1 = attempt failed (do not retry)
};

extern ApiSpec g_specs[];
extern const size_t g_specCount;

extern thread_local int g_hookDepth;

struct HookScope
{
    bool first;
    HookScope() : first(g_hookDepth == 0) { ++g_hookDepth; }
    ~HookScope() { --g_hookDepth; }
    bool outer() const { return first; }
};

FARPROC WINAPI Hook_GetProcAddress(HMODULE hModule, LPCSTR name);

void InstallHooks(HMODULE self);
void UninstallHooks();
void StartMonitorThread();
void LogAmbiente();

bool PatchModuleIats(HMODULE mod);
void OnModuleLoaded(HMODULE mod);

// Registers a function pointer resolved at runtime (mswsock extension
// functions such as ConnectEx are not exported by name) and installs the
// inline hook on first discovery.
void RegisterExtensionHook(size_t specId, void* addr);
