#define WIN32_LEAN_AND_MEAN
#define NOMINMAX

#include <windows.h>

#include <cstdarg>
#include <cstdio>
#include <cstring>
#include <mutex>

#include "Log.h"

namespace
{
    std::mutex g_mtx;
    HANDLE g_file = INVALID_HANDLE_VALUE;
    HANDLE g_out = INVALID_HANDLE_VALUE;
    bool g_outIsConsole = false;
    bool g_outTried = false;
    bool g_consoleEnabled = true;
    std::wstring g_path;

    std::wstring BaseNameNoExt(const std::wstring& p)
    {
        size_t slash = p.find_last_of(L"\\/");
        std::wstring f = (slash == std::wstring::npos) ? p : p.substr(slash + 1);
        size_t dot = f.find_last_of(L'.');
        if (dot != std::wstring::npos && dot > 0)
            f = f.substr(0, dot);
        return f;
    }

    bool TryAppend(const std::wstring& path)
    {
        HANDLE h = CreateFileW(path.c_str(), FILE_APPEND_DATA,
                               FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr,
                               OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
        if (h == INVALID_HANDLE_VALUE)
            return false;
        CloseHandle(h);
        return true;
    }

    std::wstring ProcessStamp()
    {
        FILETIME created{}, exitT{}, kernel{}, user{};
        if (!GetProcessTimes(GetCurrentProcess(), &created, &exitT, &kernel, &user))
            return L"";
        FILETIME local{};
        if (!FileTimeToLocalFileTime(&created, &local))
            return L"";
        SYSTEMTIME st{};
        if (!FileTimeToSystemTime(&local, &st))
            return L"";

        char buf[32];
        std::snprintf(buf, sizeof(buf), "%04u%02u%02u_%02u%02u%02u",
                      st.wYear, st.wMonth, st.wDay,
                      st.wHour, st.wMinute, st.wSecond);

        std::wstring out;
        for (const char* p = buf; *p; ++p)
            out.push_back((wchar_t)(unsigned char)*p);
        return out;
    }

    std::wstring ComputePath()
    {
        wchar_t exe[1024] = {};
        DWORD n = GetModuleFileNameW(nullptr, exe, 1024);
        std::wstring exePath = (n > 0) ? std::wstring(exe, n) : L"";

        std::wstring base = BaseNameNoExt(exePath);
        if (base.empty())
            base = L"target";

        std::wstring file = base + L"_calls_" + ProcessStamp() + L"_" +
                            std::to_wstring(GetCurrentProcessId()) + L".txt";

        if (!exePath.empty())
        {
            size_t s = exePath.find_last_of(L"\\/");
            if (s != std::wstring::npos)
            {
                std::wstring cand = exePath.substr(0, s + 1) + file;
                if (TryAppend(cand))
                    return cand;
            }
        }

        wchar_t tmp[MAX_PATH + 2] = {};
        DWORD tn = GetTempPathW(MAX_PATH + 1, tmp);
        if (tn > 0)
        {
            std::wstring cand = std::wstring(tmp, tn) + file;
            if (TryAppend(cand))
                return cand;
        }
        return file;
    }

    void EnsureOut()
    {
        if (g_outTried || !g_consoleEnabled)
            return;
        g_outTried = true;

        bool allocated = false;
        HANDLE h = GetStdHandle(STD_OUTPUT_HANDLE);
        if (!h || h == INVALID_HANDLE_VALUE)
        {
            if (AttachConsole(ATTACH_PARENT_PROCESS))
                h = GetStdHandle(STD_OUTPUT_HANDLE);
        }
        if (!h || h == INVALID_HANDLE_VALUE)
        {
            if (AllocConsole())
            {
                h = GetStdHandle(STD_OUTPUT_HANDLE);
                allocated = true;
            }
        }
        if (!h || h == INVALID_HANDLE_VALUE)
            return;

        if (allocated)
            SetConsoleTitleW(L"DllDebugger - activity monitor");

        CONSOLE_SCREEN_BUFFER_INFO info{};
        g_outIsConsole = (GetConsoleScreenBufferInfo(h, &info) != 0);
        g_out = h;
    }

    void Emit(const char* line, size_t len)
    {
        if (len == 0)
            return;

        if (g_out != INVALID_HANDLE_VALUE)
        {
            if (g_outIsConsole)
            {
                int need = MultiByteToWideChar(CP_UTF8, 0, line, (int)len, nullptr, 0);
                if (need > 0)
                {
                    std::wstring w((size_t)need, L'\0');
                    MultiByteToWideChar(CP_UTF8, 0, line, (int)len, &w[0], need);
                    DWORD written = 0;
                    WriteConsoleW(g_out, w.c_str(), (DWORD)need, &written, nullptr);
                }
            }
            else
            {
                DWORD written = 0;
                WriteFile(g_out, line, (DWORD)len, &written, nullptr);
            }
        }

        if (g_file != INVALID_HANDLE_VALUE)
        {
            DWORD written = 0;
            WriteFile(g_file, line, (DWORD)len, &written, nullptr);
        }
    }
}

namespace Log
{
    void Init()
    {
        wchar_t flag[8] = {};
        if (GetEnvironmentVariableW(L"DLLDEBUG_CONSOLE", flag, 8) > 0 && flag[0] == L'0')
            g_consoleEnabled = false;

        g_path = ComputePath();
        g_file = CreateFileW(g_path.c_str(), FILE_APPEND_DATA,
                             FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr,
                             OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    }

    void Close()
    {
        std::lock_guard<std::mutex> lk(g_mtx);
        if (g_file != INVALID_HANDLE_VALUE)
        {
            CloseHandle(g_file);
            g_file = INVALID_HANDLE_VALUE;
        }
    }

    std::wstring FilePath()
    {
        std::lock_guard<std::mutex> lk(g_mtx);
        return g_path;
    }

    std::string Narrow(const std::wstring& s)
    {
        if (s.empty())
            return std::string();
        int need = WideCharToMultiByte(CP_UTF8, 0, s.c_str(), (int)s.size(),
                                       nullptr, 0, nullptr, nullptr);
        if (need <= 0)
            return std::string();
        std::string out((size_t)need, '\0');
        WideCharToMultiByte(CP_UTF8, 0, s.c_str(), (int)s.size(),
                            &out[0], need, nullptr, nullptr);
        return out;
    }

    void VWritef(const char* category, const char* fmt, va_list ap)
    {
        char msg[4096];
        std::vsnprintf(msg, sizeof(msg), fmt ? fmt : "", ap);

        SYSTEMTIME st{};
        GetLocalTime(&st);

        char line[4256];
        int n = std::snprintf(line, sizeof(line), "[%02u:%02u:%02u.%03u] [%s] %s\r\n",
                              st.wHour, st.wMinute, st.wSecond, st.wMilliseconds,
                              category ? category : "LOG", msg);
        if (n <= 0)
            return;
        size_t len = (n >= (int)sizeof(line)) ? (sizeof(line) - 1) : (size_t)n;

        if (len >= 2 && !(line[len - 2] == '\r' && line[len - 1] == '\n'))
        {
            line[len - 2] = '\r';
            line[len - 1] = '\n';
        }

        std::lock_guard<std::mutex> lk(g_mtx);
        EnsureOut();
        Emit(line, len);
    }

    void Writef(const char* category, const char* fmt, ...)
    {
        va_list ap;
        va_start(ap, fmt);
        VWritef(category, fmt, ap);
        va_end(ap);
    }
}
