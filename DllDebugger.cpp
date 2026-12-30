#define WIN32_LEAN_AND_MEAN
#define NOMINMAX

#include <windows.h>

#include "Hook.h"
#include "Log.h"

BOOL APIENTRY DllMain(HMODULE hModule, DWORD reason, LPVOID reserved)
{
    switch (reason)
    {
    case DLL_PROCESS_ATTACH:
        Log::Init();
        InstallHooks(hModule);
        StartMonitorThread();

        // Keep the DLL loaded until the process exits.
        // Prevents a crash if an injector tries to "eject" with hooks still active.
        {
            HMODULE pinned = nullptr;
            GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_PIN |
                                   GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS,
                               (LPCWSTR)(void*)&DllMain, &pinned);
        }
        break;

    case DLL_PROCESS_DETACH:
        if (!reserved)
        {
            UninstallHooks();
            Log::Close();
        }
        break;
    }
    return TRUE;
}
