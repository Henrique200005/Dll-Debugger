#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
// addrinfoexA is marked deprecated by the SDK; the A version is the one
// most applications use and we want to register it anyway.
#define _WINSOCK_DEPRECATED_NO_WARNINGS

#include <winsock2.h>
#include <ws2tcpip.h>
#include <mswsock.h>
#include <windows.h>

#include <cstdarg>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <cwchar>
#include <mutex>
#include <string>
#include <unordered_map>
#include <vector>

#include "Hook.h"
#include "Log.h"

typedef LPVOID HINTERNET;

// Exact mirror of INTERNET_BUFFERSA/W from wininet.h (the SDK is not
// included because of WIN32_LEAN_AND_MEAN). The offsets must match: we
// already use lpvBuffer/dwBufferLength in InternetReadFileEx and
// dwBufferTotal in HttpSendRequestEx - previously the fields were swapped
// and the host got logged instead.
struct InetBufA
{
    DWORD dwStructSize;
    InetBufA* Next;
    LPCSTR lpszHeader;
    DWORD dwHeadersLength;
    DWORD dwHeadersTotal;
    LPCSTR lpszHostName;
    DWORD dwHostNameLength;
    LPCSTR lpszUserName;
    DWORD dwUserNameLength;
    LPCSTR lpszPassword;
    DWORD dwPasswordLength;
    DWORD dwFlags;
    LPVOID lpvBuffer;
    DWORD dwBufferLength;
    DWORD dwBufferTotal;
    DWORD dwOffsetLow;
    DWORD dwOffsetHigh;
};

struct InetBufW
{
    DWORD dwStructSize;
    InetBufW* Next;
    LPCWSTR lpszHeader;
    DWORD dwHeadersLength;
    DWORD dwHeadersTotal;
    LPCWSTR lpszHostName;
    DWORD dwHostNameLength;
    LPCWSTR lpszUserName;
    DWORD dwUserNameLength;
    LPCWSTR lpszPassword;
    DWORD dwPasswordLength;
    DWORD dwFlags;
    LPVOID lpvBuffer;
    DWORD dwBufferLength;
    DWORD dwBufferTotal;
    DWORD dwOffsetLow;
    DWORD dwOffsetHigh;
};

typedef char CharA;
typedef wchar_t CharW;

static void Logf(const char* cat, const char* fmt, ...);
static std::string HexDump(const void* p, size_t n, size_t maxn);

static size_t EnvCap(const wchar_t* name, size_t def)
{
    wchar_t buf[16] = {};
    DWORD n = GetEnvironmentVariableW(name, buf, 16);
    if (n == 0 || n >= 16)
        return def;
    long v = wcstol(buf, nullptr, 10);
    if (v <= 0)
        return def;
    if (v > 65535)
        v = 65535;
    return (size_t)v;
}

static size_t SocketCap()
{
    // No static variable with lazy initialization: in processes loaded
    // without normal TLS/static (manual map, protectors) that mechanism
    // never runs and the limit would stay 0 -> everything showed as "...".
    size_t v = EnvCap(L"DLLDEBUG_MAXPAYLOAD", 200);
    return v ? v : 200;
}

static size_t ArgCap()
{
    size_t v = EnvCap(L"DLLDEBUG_MAXARGS", 1000);
    return v ? v : 1000;
}

// Exposes the limits at the top of the log (helps diagnose truncation).
void LogAmbiente()
{
    wchar_t a[16] = {};
    wchar_t p[16] = {};
    GetEnvironmentVariableW(L"DLLDEBUG_MAXARGS", a, 16);
    GetEnvironmentVariableW(L"DLLDEBUG_MAXPAYLOAD", p, 16);
    Logf("SYS", "Limits: args=%lu (DLLDEBUG_MAXARGS=%s) payload=%lu "
                 "(DLLDEBUG_MAXPAYLOAD=%s)",
         (unsigned long)ArgCap(),
         a[0] ? Log::Narrow(std::wstring(a)).c_str() : "(not set)",
         (unsigned long)SocketCap(),
         p[0] ? Log::Narrow(std::wstring(p)).c_str() : "(not set)");
}

static const DWORD kInetSecure = 0x00800000;
static const DWORD kWinHttpSecure = 0x00800000;
static const DWORD kQueryStatusCode = 19;
static const DWORD kQueryFlagNumber = 0x20000000;
static const DWORD kDataFileFlags = 0x00000002 | 0x00000020 | 0x00000040;

// ---------------------------------------------------------------------------
// Tabela de APIs monitoradas
// ---------------------------------------------------------------------------
#define HOOKS(X)                                                                 \
    X(LoadLibraryA,        "kernel32.dll", "LoadLibraryA")                       \
    X(LoadLibraryW,        "kernel32.dll", "LoadLibraryW")                       \
    X(LoadLibraryExA,      "kernel32.dll", "LoadLibraryExA")                     \
    X(LoadLibraryExW,      "kernel32.dll", "LoadLibraryExW")                     \
    X(GetProcAddress,      "kernel32.dll", "GetProcAddress")                     \
    X(LdrLoadDll,          "ntdll.dll",    "LdrLoadDll")                            \
    X(LdrGetProcedureAddress, "ntdll.dll", "LdrGetProcedureAddress")               \
    X(CreateProcessA,      "kernel32.dll", "CreateProcessA")                     \
    X(CreateProcessW,      "kernel32.dll", "CreateProcessW")                     \
    X(GetQueuedCompletionStatus, "kernel32.dll", "GetQueuedCompletionStatus")    \
    X(GetQueuedCompletionStatusEx, "kernel32.dll", "GetQueuedCompletionStatusEx") \
    X(ShellExecuteA,       "shell32.dll",  "ShellExecuteA")                      \
    X(ShellExecuteW,       "shell32.dll",  "ShellExecuteW")                      \
    X(InternetOpenA,       "wininet.dll",  "InternetOpenA")                      \
    X(InternetOpenW,       "wininet.dll",  "InternetOpenW")                      \
    X(InternetConnectA,    "wininet.dll",  "InternetConnectA")                   \
    X(InternetConnectW,    "wininet.dll",  "InternetConnectW")                   \
    X(HttpOpenRequestA,    "wininet.dll",  "HttpOpenRequestA")                   \
    X(HttpOpenRequestW,    "wininet.dll",  "HttpOpenRequestW")                   \
    X(HttpSendRequestA,    "wininet.dll",  "HttpSendRequestA")                   \
    X(HttpSendRequestW,    "wininet.dll",  "HttpSendRequestW")                   \
    X(HttpSendRequestExA,  "wininet.dll",  "HttpSendRequestExA")                 \
    X(HttpSendRequestExW,  "wininet.dll",  "HttpSendRequestExW")                 \
    X(InternetOpenUrlA,    "wininet.dll",  "InternetOpenUrlA")                      \
    X(InternetOpenUrlW,    "wininet.dll",  "InternetOpenUrlW")                      \
    X(HttpQueryInfoA,      "wininet.dll",  "HttpQueryInfoA")                        \
    X(HttpQueryInfoW,      "wininet.dll",  "HttpQueryInfoW")                        \
    X(HttpAddRequestHeadersA, "wininet.dll", "HttpAddRequestHeadersA")              \
    X(HttpAddRequestHeadersW, "wininet.dll", "HttpAddRequestHeadersW")              \
    X(InternetSetOptionA,  "wininet.dll",  "InternetSetOptionA")                    \
    X(InternetSetOptionW,  "wininet.dll",  "InternetSetOptionW")                    \
    X(InternetReadFile,    "wininet.dll",  "InternetReadFile")                      \
    X(InternetReadFileExA, "wininet.dll",  "InternetReadFileExA")                   \
    X(InternetReadFileExW, "wininet.dll",  "InternetReadFileExW")                   \
    X(InternetWriteFile,   "wininet.dll",  "InternetWriteFile")                     \
    X(InternetCloseHandle, "wininet.dll",  "InternetCloseHandle")                \
    X(WinHttpOpen,         "winhttp.dll",  "WinHttpOpen")                        \
    X(WinHttpConnect,      "winhttp.dll",  "WinHttpConnect")                     \
    X(WinHttpOpenRequest,  "winhttp.dll",  "WinHttpOpenRequest")                 \
    X(WinHttpSendRequest,  "winhttp.dll",  "WinHttpSendRequest")                 \
    X(WinHttpAddRequestHeaders, "winhttp.dll", "WinHttpAddRequestHeaders")       \
    X(WinHttpSetOption,    "winhttp.dll",  "WinHttpSetOption")                   \
    X(WinHttpSetTimeouts,  "winhttp.dll",  "WinHttpSetTimeouts")                 \
    X(WinHttpWriteData,    "winhttp.dll",  "WinHttpWriteData")                   \
    X(WinHttpReceiveResponse, "winhttp.dll", "WinHttpReceiveResponse")           \
    X(WinHttpReadData,     "winhttp.dll",  "WinHttpReadData")                    \
    X(WinHttpReadDataEx,   "winhttp.dll",  "WinHttpReadDataEx")                  \
    X(WinHttpQueryDataAvailable, "winhttp.dll", "WinHttpQueryDataAvailable")     \
    X(WinHttpSetCredentials, "winhttp.dll", "WinHttpSetCredentials")             \
    X(WinHttpQueryHeaders, "winhttp.dll",  "WinHttpQueryHeaders")                \
    X(WinHttpCloseHandle,  "winhttp.dll",  "WinHttpCloseHandle")                 \
    X(URLDownloadToFileA,  "urlmon.dll",   "URLDownloadToFileA")                 \
    X(URLDownloadToFileW,  "urlmon.dll",   "URLDownloadToFileW")                 \
    X(WSAStartup,          "ws2_32.dll",   "WSAStartup")                         \
    X(socket,              "ws2_32.dll",   "socket")                             \
    X(WSASocketA,          "ws2_32.dll",   "WSASocketA")                         \
    X(WSASocketW,          "ws2_32.dll",   "WSASocketW")                         \
    X(bind,                "ws2_32.dll",   "bind")                               \
    X(listen,              "ws2_32.dll",   "listen")                             \
    X(accept,              "ws2_32.dll",   "accept")                             \
    X(shutdown,            "ws2_32.dll",   "shutdown")                           \
    X(getpeername,         "ws2_32.dll",   "getpeername")                        \
    X(sendto,              "ws2_32.dll",   "sendto")                             \
    X(recvfrom,            "ws2_32.dll",   "recvfrom")                           \
    X(WSASendTo,           "ws2_32.dll",   "WSASendTo")                          \
    X(WSARecvFrom,         "ws2_32.dll",   "WSARecvFrom")                        \
    X(GetAddrInfoExA,      "ws2_32.dll",   "GetAddrInfoExA")                     \
    X(GetAddrInfoExW,      "ws2_32.dll",   "GetAddrInfoExW")                     \
    X(connect,             "ws2_32.dll",   "connect")                            \
    X(WSAConnect,          "ws2_32.dll",   "WSAConnect")                         \
    X(send,                "ws2_32.dll",   "send")                               \
    X(WSASend,             "ws2_32.dll",   "WSASend")                            \
    X(recv,                "ws2_32.dll",   "recv")                               \
    X(WSARecv,             "ws2_32.dll",   "WSARecv")                            \
    X(WSAIoctl,            "ws2_32.dll",   "WSAIoctl")                           \
    X(ConnectEx,           "mswsock.dll",  "ConnectEx")                          \
    X(AcceptEx,            "mswsock.dll",  "AcceptEx")                           \
    X(DisconnectEx,        "mswsock.dll",  "DisconnectEx")                       \
    X(TransmitFile,        "mswsock.dll",  "TransmitFile")                       \
    X(closesocket,         "ws2_32.dll",   "closesocket")                        \
    X(getaddrinfo,         "ws2_32.dll",   "getaddrinfo")                        \
    X(GetAddrInfoW,        "ws2_32.dll",   "GetAddrInfoW")                       \
    X(gethostbyname,       "ws2_32.dll",   "gethostbyname")                      \
    X(DnsQuery_A,          "dnsapi.dll",   "DnsQuery_A")                         \
    X(DnsQuery_W,          "dnsapi.dll",   "DnsQuery_W")                         \
    /* NT / Native APIs */                                                       \
    X(NtQuerySystemInformation, "ntdll.dll", "NtQuerySystemInformation")         \
    X(NtQueryInformationProcess, "ntdll.dll", "NtQueryInformationProcess")       \
    X(NtSetInformationProcess, "ntdll.dll", "NtSetInformationProcess")           \
    X(NtQueryInformationThread, "ntdll.dll", "NtQueryInformationThread")         \
    X(NtDuplicateObject,   "ntdll.dll",    "NtDuplicateObject")                  \
    X(NtQueryObject,       "ntdll.dll",    "NtQueryObject")                      \
    X(NtQuerySection,      "ntdll.dll",    "NtQuerySection")                     \
    X(NtQueryVirtualMemory, "ntdll.dll",   "NtQueryVirtualMemory")               \
    X(NtLockVirtualMemory, "ntdll.dll",    "NtLockVirtualMemory")                \
    X(NtCreateThreadEx,    "ntdll.dll",    "NtCreateThreadEx")                   \
    X(NtSuspendProcess,    "ntdll.dll",    "NtSuspendProcess")                   \
    X(NtResumeProcess,     "ntdll.dll",    "NtResumeProcess")                    \
    X(NtLoadDriver,        "ntdll.dll",    "NtLoadDriver")                       \
    X(NtUnloadDriver,      "ntdll.dll",    "NtUnloadDriver")                     \
    X(NtOpenEvent,         "ntdll.dll",    "NtOpenEvent")                        \
    X(NtCreateEvent,       "ntdll.dll",    "NtCreateEvent")                      \
    X(NtQueueApcThread,    "ntdll.dll",    "NtQueueApcThread")                   \
    X(RtlQueueApcWow64Thread, "ntdll.dll", "RtlQueueApcWow64Thread")             \
    X(NtWow64QueryInformationProcess64, "ntdll.dll", "NtWow64QueryInformationProcess64") \
    X(NtWow64ReadVirtualMemory64, "ntdll.dll", "NtWow64ReadVirtualMemory64")     \
    X(NtWow64WriteVirtualMemory64, "ntdll.dll", "NtWow64WriteVirtualMemory64")   \
    X(RtlAdjustPrivilege,  "ntdll.dll",    "RtlAdjustPrivilege")                 \
    X(RtlGetVersion,       "ntdll.dll",    "RtlGetVersion")                      \
    X(NtAllocateVirtualMemory, "ntdll.dll", "NtAllocateVirtualMemory")           \
    X(NtFreeVirtualMemory, "ntdll.dll",    "NtFreeVirtualMemory")                \
    X(NtProtectVirtualMemory, "ntdll.dll", "NtProtectVirtualMemory")             \
    X(NtReadVirtualMemory, "ntdll.dll",    "NtReadVirtualMemory")                \
    X(NtWriteVirtualMemory, "ntdll.dll",   "NtWriteVirtualMemory")               \
    X(NtTerminateProcess,  "ntdll.dll",    "NtTerminateProcess")                 \
    X(NtOpenProcess,       "ntdll.dll",    "NtOpenProcess")                      \
    X(NtOpenThread,        "ntdll.dll",    "NtOpenThread")                       \
    /* Process, Thread, Memory APIs */                                           \
    X(Wow64GetThreadContext, "kernel32.dll", "Wow64GetThreadContext")            \
    X(Wow64SetThreadContext, "kernel32.dll", "Wow64SetThreadContext")            \
    X(Wow64SuspendThread,  "kernel32.dll", "Wow64SuspendThread")                 \
    X(GetProcessDEPPolicy, "kernel32.dll", "GetProcessDEPPolicy")                \
    X(QueryFullProcessImageNameW, "kernel32.dll", "QueryFullProcessImageNameW") \
    X(GetThreadId,         "kernel32.dll", "GetThreadId")                        \
    X(VirtualAlloc,        "kernel32.dll", "VirtualAlloc")                       \
    X(VirtualAllocEx,      "kernel32.dll", "VirtualAllocEx")                     \
    X(VirtualProtect,      "kernel32.dll", "VirtualProtect")                     \
    X(VirtualProtectEx,    "kernel32.dll", "VirtualProtectEx")                   \
    X(WriteProcessMemory,  "kernel32.dll", "WriteProcessMemory")                 \
    X(ReadProcessMemory,   "kernel32.dll", "ReadProcessMemory")                  \
    X(OpenProcess,         "kernel32.dll", "OpenProcess")                        \
    X(OpenThread,          "kernel32.dll", "OpenThread")                         \
    X(CreateThread,        "kernel32.dll", "CreateThread")                       \
    X(CreateRemoteThread,  "kernel32.dll", "CreateRemoteThread")                 \
    X(SuspendThread,       "kernel32.dll", "SuspendThread")                      \
    X(ResumeThread,        "kernel32.dll", "ResumeThread")                       \
    X(QueueUserAPC,        "kernel32.dll", "QueueUserAPC")                       \
    /* Crypto */                                                                 \
    X(SystemFunction036,   "advapi32.dll", "SystemFunction036")

enum HookId
{
#define X(id, dll, fn) H_##id,
    HOOKS(X)
#undef X
        H_COUNT
};

inline void* Orig(HookId id)
{
    // With an inline hook active, `real` is the function with its prologue
    // already replaced: the call must go to the trampoline (copied bytes).
    const ApiSpec& s = g_specs[(size_t)id];
    return s.tramp ? s.tramp : s.real;
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------
static std::mutex g_ctxMtx;

struct ConnCtx
{
    std::string host;
    unsigned port = 0;
};

static std::unordered_map<const void*, ConnCtx> g_conn;
static std::unordered_map<const void*, std::string> g_reqUrl;
static std::unordered_map<unsigned long long, std::string> g_peer;
static std::unordered_map<const void*, unsigned char> g_hdrDone;

static void Logf(const char* cat, const char* fmt, ...)
{
    va_list ap;
    va_start(ap, fmt);
    Log::VWritef(cat, fmt, ap);
    va_end(ap);
}

static std::string HexDump(const void* p, size_t n, size_t maxn);

static std::string San(const char* s, size_t len = (size_t)-1, size_t maxn = 4096)
{
    if (!s)
        return std::string();
    if (len == (size_t)-1)
        len = std::strlen(s);
    if (maxn == 0)   // guard: the limit must never erase all of the content
        maxn = 1000;
    bool cut = len > maxn;
    if (cut)
        len = maxn;

    std::string o;
    o.reserve(len + 4);
    size_t naoPrint = 0;
    for (size_t i = 0; i < len; ++i)
    {
        unsigned char c = (unsigned char)s[i];
        if (c >= 0x20 && c < 0x7F)
            o.push_back((char)c);
        else if (c == '\r' || c == '\n' || c == '\t')
            o.push_back(' ');
        else
        {
            o.push_back('.');
            ++naoPrint;
        }
    }

    // Binary/compressed/encrypted data: instead of a run of useless dots,
    // show the real hex (first bytes only).
    if (len > 0 && naoPrint * 2 >= len)
        return "hex:" + HexDump(s, len, 64);

    if (cut)
        o += "...";
    return o;
}

static std::string San(const wchar_t* s, size_t maxn = 4096)
{
    if (!s)
        return std::string();
    int need = WideCharToMultiByte(CP_UTF8, 0, s, -1, nullptr, 0, nullptr, nullptr);
    if (need <= 0)
        return std::string();
    std::string utf((size_t)need, '\0');
    WideCharToMultiByte(CP_UTF8, 0, s, -1, &utf[0], need, nullptr, nullptr);
    if (need > 0 && !utf.empty() && utf.back() == '\0')
        utf.pop_back();
    return San(utf.c_str(), utf.size(), maxn);
}

static std::string San(const wchar_t* s, size_t /*len*/, size_t maxn)
{
    return San(s, maxn);
}

static std::string San(const std::wstring& s, size_t maxn = 4096)
{
    return San(s.c_str(), maxn);
}

static size_t CStrLen(const char* s)
{
    return s ? std::strlen(s) : 0;
}

static size_t CStrLen(const wchar_t* s)
{
    return s ? std::wcslen(s) : 0;
}

static void SetConn(const void* h, const std::string& host, unsigned port)
{
    if (!h)
        return;
    std::lock_guard<std::mutex> lk(g_ctxMtx);
    g_conn[h] = ConnCtx{ host, port };
}

static ConnCtx GetConn(const void* h)
{
    std::lock_guard<std::mutex> lk(g_ctxMtx);
    auto it = g_conn.find(h);
    return (it == g_conn.end()) ? ConnCtx{} : it->second;
}

static void SetReq(const void* h, const std::string& url)
{
    if (!h)
        return;
    std::lock_guard<std::mutex> lk(g_ctxMtx);
    g_reqUrl[h] = url;
}

static std::string GetReq(const void* h)
{
    std::lock_guard<std::mutex> lk(g_ctxMtx);
    auto it = g_reqUrl.find(h);
    return (it == g_reqUrl.end()) ? std::string() : it->second;
}

static void EraseHandle(const void* h)
{
    if (!h)
        return;
    std::lock_guard<std::mutex> lk(g_ctxMtx);
    g_conn.erase(h);
    g_reqUrl.erase(h);
    g_hdrDone.erase(h);
}

static void SetPeer(unsigned long long s, const std::string& peer)
{
    std::lock_guard<std::mutex> lk(g_ctxMtx);
    g_peer[s] = peer;
}

static std::string SockStr(const sockaddr* na, int len);

static std::string GetPeer(unsigned long long s)
{
    {
        std::lock_guard<std::mutex> lk(g_ctxMtx);
        auto it = g_peer.find(s);
        if (it != g_peer.end())
            return it->second;
    }

    // Socket created before injection (or connection made outside `connect`):
    // ask for the real address instead of leaving a sock# without context.
    // The call enters our own getpeername hook with depth > 0,
    // so it generates no log line and no recursion.
    auto gp = (int(WINAPI*)(SOCKET, sockaddr*, int*))Orig(H_getpeername);
    if (gp)
    {
        sockaddr_storage ss{};
        int len = (int)sizeof(ss);
        if (gp((SOCKET)s, (sockaddr*)&ss, &len) == 0)
        {
            std::string v = SockStr((sockaddr*)&ss, len);
            if (!v.empty())
            {
                std::lock_guard<std::mutex> lk(g_ctxMtx);
                g_peer[s] = v;
                return v;
            }
        }
    }
    return "sock#" + std::to_string(s);
}

static void ErasePeer(unsigned long long s)
{
    std::lock_guard<std::mutex> lk(g_ctxMtx);
    g_peer.erase(s);
}

static std::string BuildUrl(bool https, const std::string& host, unsigned port,
                            const std::string& obj)
{
    std::string o = https ? "https://" : "http://";
    o += host.empty() ? "?" : host;

    bool defPort = (https && port == 443) || (!https && port == 80);
    if (port && !defPort)
    {
        o += ":";
        o += std::to_string(port);
    }

    if (obj.empty() || obj == "/")
        o += "/";
    else if (obj[0] == '/')
        o += obj;
    else
    {
        o += "/";
        o += obj;
    }
    return o;
}

static inline unsigned short Be16(const void* p)
{
    const unsigned char* b = (const unsigned char*)p;
    return (unsigned short)((b[0] << 8) | b[1]);
}

static std::string SockStr(const sockaddr* na, int len)
{
    if (!na)
        return "?";

    if (na->sa_family == AF_INET && len >= (int)sizeof(sockaddr_in))
    {
        const auto* a = (const sockaddr_in*)na;
        const unsigned char* b = (const unsigned char*)&a->sin_addr;
        char buf[40];
        std::snprintf(buf, sizeof(buf), "%u.%u.%u.%u:%u", b[0], b[1], b[2], b[3],
                      (unsigned)Be16(&a->sin_port));
        return buf;
    }

    if (na->sa_family == AF_INET6 && len >= (int)sizeof(sockaddr_in6))
    {
        const auto* a = (const sockaddr_in6*)na;
        std::string o = "[";
        char tmp[16];
        for (int i = 0; i < 8; ++i)
        {
            if (i)
                o += ":";
            std::snprintf(tmp, sizeof(tmp), "%x", (unsigned)Be16(&a->sin6_addr.u.Word[i]));
            o += tmp;
        }
        if (a->sin6_scope_id)
        {
            o += "%";
            o += std::to_string((unsigned)a->sin6_scope_id);
        }
        o += "]:";
        o += std::to_string((unsigned)Be16(&a->sin6_port));
        return o;
    }

    return "af=" + std::to_string((unsigned)na->sa_family);
}

static const char* DnsTypeName(unsigned t)
{
    switch (t)
    {
    case 1: return "A";
    case 2: return "NS";
    case 5: return "CNAME";
    case 12: return "PTR";
    case 15: return "MX";
    case 16: return "TXT";
    case 28: return "AAAA";
    case 33: return "SRV";
    default: return nullptr;
    }
}

// ---------------------------------------------------------------------------
// Formatacao de argumentos: flags, opcoes e contexto de handle
// ---------------------------------------------------------------------------
struct Fl
{
    unsigned long long bit;
    const char* name;
};

static std::string HexU(unsigned long long v)
{
    char b[32];
    std::snprintf(b, sizeof(b), "0x%llX", v);
    return b;
}

static std::string FmtBits(unsigned long long val, const Fl* defs, size_t n)
{
    std::string o = HexU(val);
    unsigned long long known = 0;
    bool any = false;
    for (size_t i = 0; i < n; ++i)
    {
        known |= defs[i].bit;
        if (val & defs[i].bit)
        {
            o += any ? " " : " [";
            o += defs[i].name;
            any = true;
        }
    }
    if (any)
        o += "]";
    unsigned long long left = val & ~known;
    if (left)
    {
        o += " +";
        o += HexU(left);
    }
    return o;
}

static const Fl kInetFlags[] = {
    {0x80000000ULL, "RELOAD"},
    {0x40000000ULL, "RAW_DATA"},
    {0x20000000ULL, "EXISTING_CONNECT"},
    {0x10000000ULL, "ASYNC"},
    {0x08000000ULL, "PASSIVE"},
    {0x04000000ULL, "NO_CACHE_WRITE"},
    {0x02000000ULL, "MAKE_PERSISTENT"},
    {0x01000000ULL, "FROM_CACHE"},
    {0x00800000ULL, "SECURE"},
    {0x00400000ULL, "KEEP_CONNECTION"},
    {0x00200000ULL, "NO_AUTO_REDIRECT"},
    {0x00100000ULL, "READ_PREFETCH"},
    {0x00080000ULL, "NO_COOKIES"},
    {0x00040000ULL, "NO_AUTH"},
    {0x00020000ULL, "RESTRICTED_ZONE"},
    {0x00010000ULL, "CACHE_IF_NET_FAIL"},
    {0x00008000ULL, "IGNORE_REDIRECT_TO_HTTP"},
    {0x00004000ULL, "IGNORE_REDIRECT_TO_HTTPS"},
    {0x00002000ULL, "IGNORE_CERT_DATE_INVALID"},
    {0x00001000ULL, "IGNORE_CERT_CN_INVALID"},
    {0x00000800ULL, "RESYNCHRONIZE"},
    {0x00000400ULL, "HYPERLINK"},
    {0x00000200ULL, "NO_UI"},
    {0x00000100ULL, "PRAGMA_NOCACHE"},
    {0x00000080ULL, "CACHE_ASYNC"},
    {0x00000040ULL, "FORMS_SUBMIT"},
    {0x00000020ULL, "FWD_BACK"},
    {0x00000010ULL, "NEED_FILE"},
    {0x00000002ULL, "TRANSFER_BINARY"},
    {0x00000001ULL, "TRANSFER_ASCII"},
};

static const Fl kWinHttpFlags[] = {
    {0x10000000ULL, "ASYNC"},
    {0x00800000ULL, "SECURE"},
    {0x00000200ULL, "AUTOMATIC_CHUNKING"},
    {0x00000100ULL, "REFRESH"},
    {0x00000080ULL, "ESCAPE_DISABLE_QUERY"},
    {0x00000040ULL, "ESCAPE_DISABLE"},
    {0x00000008ULL, "NULL_CODEPAGE"},
    {0x00000004ULL, "ESCAPE_PERCENT"},
};

static const Fl kAddReqFlags[] = {
    {0x80000000ULL, "REPLACE"},
    {0x40000000ULL, "COALESCE_WITH_COMMA"},
    {0x20000000ULL, "ADD"},
    {0x10000000ULL, "ADD_IF_NEW"},
    {0x01000000ULL, "COALESCE_WITH_SEMICOLON"},
};

static const Fl kAuthScheme[] = {
    {0x10ULL, "NEGOTIATE"},
    {0x08ULL, "DIGEST"},
    {0x04ULL, "PASSPORT"},
    {0x02ULL, "NTLM"},
    {0x01ULL, "BASIC"},
};

static std::string InetFlags(DWORD f)
{
    return FmtBits(f, kInetFlags, sizeof(kInetFlags) / sizeof(kInetFlags[0]));
}

static std::string WhFlags(DWORD f)
{
    return FmtBits(f, kWinHttpFlags, sizeof(kWinHttpFlags) / sizeof(kWinHttpFlags[0]));
}

static std::string AddReqFlags(DWORD f)
{
    std::string o = FmtBits(f, kAddReqFlags, sizeof(kAddReqFlags) / sizeof(kAddReqFlags[0]));
    unsigned idx = (unsigned)(f & 0xFFFF);
    if (idx)
        o += " indice=" + std::to_string(idx);
    return o;
}

static std::string AuthSchemes(DWORD f)
{
    return FmtBits(f, kAuthScheme, sizeof(kAuthScheme) / sizeof(kAuthScheme[0]));
}

static std::string AccInet(DWORD a)
{
    const char* n = (a == 0)   ? "PRECONFIG"
                    : (a == 1) ? "DIRECT"
                    : (a == 3) ? "PROXY"
                    : (a == 4) ? "PRECONFIG_WITH_NO_AUTOPROXY"
                               : nullptr;
    return n ? std::string(n) + "(" + std::to_string(a) + ")" : std::to_string(a);
}

static std::string AccWh(DWORD a)
{
    const char* n = (a == 0)   ? "DEFAULT_PROXY"
                    : (a == 1) ? "NO_PROXY"
                    : (a == 3) ? "NAMED_PROXY"
                    : (a == 4) ? "AUTOMATIC_PROXY"
                               : nullptr;
    return n ? std::string(n) + "(" + std::to_string(a) + ")" : std::to_string(a);
}

static std::string ServiceName(DWORD s)
{
    const char* n = (s == 1) ? "FTP" : (s == 2) ? "GOPHER" : (s == 3) ? "HTTP" : nullptr;
    return n ? std::string(n) + "(" + std::to_string(s) + ")" : std::to_string(s);
}

static const char* WinHttpOptName(DWORD o)
{
    switch (o)
    {
    case 1: return "CALLBACK";
    case 2: return "RESOLVE_TIMEOUT";
    case 3: return "CONNECT_TIMEOUT";
    case 4: return "CONNECT_RETRIES";
    case 5: return "SEND_TIMEOUT";
    case 6: return "RECEIVE_TIMEOUT";
    case 7: return "RECEIVE_RESPONSE_TIMEOUT";
    case 9: return "HANDLE_TYPE";
    case 12: return "READ_BUFFER_SIZE";
    case 13: return "WRITE_BUFFER_SIZE";
    case 21: return "PARENT_HANDLE";
    case 24: return "EXTENDED_ERROR";
    case 31: return "SECURITY_FLAGS";
    case 34: return "URL";
    case 36: return "SECURITY_KEY_BITNESS";
    case 38: return "PROXY";
    case 41: return "USER_AGENT";
    case 45: return "CONTEXT_VALUE";
    case 47: return "CLIENT_CERT_CONTEXT";
    case 58: return "REQUEST_PRIORITY";
    case 59: return "HTTP_VERSION";
    case 63: return "DISABLE_FEATURE";
    case 68: return "CODEPAGE";
    case 73: return "MAX_CONNS_PER_SERVER";
    case 74: return "MAX_CONNS_PER_1_0_SERVER";
    case 77: return "AUTOLOGON_POLICY";
    case 78: return "SERVER_CERT_CONTEXT";
    case 79: return "ENABLE_FEATURE";
    case 84: return "SECURE_PROTOCOLS";
    case 85: return "ENABLETRACING";
    case 88: return "REDIRECT_POLICY";
    case 89: return "MAX_HTTP_AUTOMATIC_REDIRECTS";
    case 90: return "MAX_HTTP_STATUS_CONTINUE";
    case 91: return "MAX_RESPONSE_HEADER_SIZE";
    case 97: return "GLOBAL_PROXY_CREDS";
    case 98: return "GLOBAL_SERVER_CREDS";
    case 101: return "USE_GLOBAL_SERVER_CREDENTIALS";
    case 114: return "UPGRADE_TO_WEB_SOCKET";
    case 118: return "DECOMPRESSION";
    case 133: return "ENABLE_HTTP_PROTOCOL";
    case 134: return "HTTP_PROTOCOL_USED";
    case 0x1000: return "USERNAME";
    case 0x1001: return "PASSWORD";
    case 0x1002: return "PROXY_USERNAME";
    case 0x1003: return "PROXY_PASSWORD";
    default: return nullptr;
    }
}

static const char* InetOptName(DWORD o)
{
    switch (o)
    {
    case 1: return "CALLBACK";
    case 2: return "CONNECT_TIMEOUT";
    case 3: return "CONNECT_RETRIES";
    case 4: return "CONNECT_BACKOFF";
    case 5: return "SEND_TIMEOUT";
    case 6: return "RECEIVE_TIMEOUT";
    case 7: return "DATA_SEND_TIMEOUT";
    case 8: return "DATA_RECEIVE_TIMEOUT";
    case 9: return "HANDLE_TYPE";
    case 11: return "LISTEN_TIMEOUT";
    case 12: return "READ_BUFFER_SIZE";
    case 13: return "WRITE_BUFFER_SIZE";
    case 21: return "PARENT_HANDLE";
    case 22: return "KEEP_CONNECTION";
    case 23: return "REQUEST_FLAGS";
    case 24: return "EXTENDED_ERROR";
    case 26: return "OFFLINE_MODE";
    case 28: return "USERNAME";
    case 29: return "PASSWORD";
    case 30: return "ASYNC";
    case 31: return "SECURITY_FLAGS";
    case 33: return "DATAFILE_NAME";
    case 34: return "URL";
    case 37: return "REFRESH";
    case 38: return "PROXY";
    case 41: return "USER_AGENT";
    case 42: return "END_BROWSER_SESSION";
    case 43: return "PROXY_USERNAME";
    case 44: return "PROXY_PASSWORD";
    case 45: return "CONTEXT_VALUE";
    case 46: return "CONNECT_LIMIT";
    case 59: return "HTTP_VERSION";
    case 65: return "HTTP_DECODING";
    case 68: return "CODEPAGE";
    case 73: return "MAX_CONNS_PER_SERVER";
    case 74: return "MAX_CONNS_PER_1_0_SERVER";
    default: return nullptr;
    }
}

static std::string OptNameStr(DWORD o, bool winhttp)
{
    const char* n = winhttp ? WinHttpOptName(o) : InetOptName(o);
    return n ? std::string(n) + "(" + std::to_string(o) + ")" : std::to_string(o);
}

static const char* QueryName(DWORD info)
{
    switch (info)
    {
    case 1: return "CONTENT_TYPE";
    case 5: return "CONTENT_LENGTH";
    case 9: return "DATE";
    case 10: return "EXPIRES";
    case 11: return "LAST_MODIFIED";
    case 17: return "PRAGMA";
    case 19: return "STATUS_CODE";
    case 22: return "RAW_HEADERS_CRLF";
    case 23: return "CONNECTION";
    case 29: return "CONTENT_ENCODING";
    case 33: return "LOCATION";
    case 37: return "SERVER";
    case 40: return "WWW_AUTHENTICATE";
    case 42: return "ACCEPT_RANGES";
    case 43: return "SET_COOKIE";
    case 48: return "AGE";
    case 49: return "CACHE_CONTROL";
    case 54: return "ETAG";
    case 66: return "VIA";
    default: return nullptr;
    }
}

static std::string QueryStr(DWORD level)
{
    DWORD info = level & 0xFFFF;
    const char* n = QueryName(info);
    std::string o =
        n ? std::string(n) + "(" + std::to_string(info) + ")" : std::to_string(info);

    DWORD flags = level & ~0xFFFFu;
    if (flags)
    {
        o += " flags=" + HexU(flags);
        if (flags & 0x20000000)
            o += " [NUMBER]";
        if (flags & 0x80000000)
            o += " [REQUEST_HEADERS]";
        if (flags & 0x40000000)
            o += " [SYSTEMTIME]";
    }
    return o;
}

static bool IsSecretOpt(DWORD o, bool winhttp)
{
    if (winhttp)
        return o == 0x1001 || o == 0x1003;
    return o == 29 || o == 44;
}

static std::string SecFlagsStr(DWORD f);

static bool LooksLikeText(const unsigned char* b, size_t n)
{
    if (n < 4)
        return false;
    size_t printable = 0;
    size_t alpha = 0;
    for (size_t i = 0; i < n; ++i)
    {
        unsigned char c = b[i];
        if (c == 0)
            continue;
        if (c < 0x20 || c >= 0x7F)
            return false;
        ++printable;
        if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z'))
            ++alpha;
    }
    return printable >= 4 && alpha >= 2;
}

static bool LooksWide(const unsigned char* b, size_t n)
{
    size_t pairs = n / 2;
    if (pairs == 0)
        return false;
    size_t ok = 0;
    for (size_t i = 0; i < pairs; ++i)
    {
        unsigned char c = b[i * 2];
        unsigned char z = b[i * 2 + 1];
        if (z == 0 && c >= 0x20 && c < 0x7F)
            ++ok;
    }
    return ok * 2 >= pairs;
}

static std::string HexDump(const void* p, size_t n, size_t maxn)
{
    const unsigned char* b = (const unsigned char*)p;
    std::string o;
    size_t lim = (n < maxn) ? n : maxn;
    char t[8];
    for (size_t i = 0; i < lim; ++i)
    {
        std::snprintf(t, sizeof(t), "%02X", b[i]);
        if (i)
            o += " ";
        o += t;
    }
    if (n > lim)
        o += " ...";
    return o;
}

static std::string OptVal(const void* buf, DWORD len)
{
    if (!buf || !len)
        return "value=<empty>";

    const unsigned char* b = (const unsigned char*)buf;
    std::string o = "len=" + std::to_string(len);

    size_t textLen = len;
    while (textLen > 0 && b[textLen - 1] == 0)
        --textLen;

    if (len == 4)
    {
        unsigned v = 0;
        std::memcpy(&v, buf, 4);
        o += " value=" + std::to_string(v) + " (" + HexU(v) + ")";
    }
    else if (len == 8)
    {
        unsigned long long v = 0;
        std::memcpy(&v, buf, 8);
        o += " value=" + std::to_string(v) + " (" + HexU(v) + ")";
    }

    if (LooksWide(b, len) && textLen)
        o += " text=\"" +
             San((const wchar_t*)buf, textLen / sizeof(wchar_t), ArgCap()) + "\"";
    else if (LooksLikeText(b, textLen))
        o += " text=\"" + San((const char*)buf, textLen, ArgCap()) + "\"";
    else if (len > 8)
        o += " hex=\"" + HexDump(buf, len, 64) + "\"";
    return o;
}

static std::string OptLine(DWORD o, bool winhttp, const void* buf, DWORD len)
{
    std::string line = "option=" + OptNameStr(o, winhttp);
    if (IsSecretOpt(o, winhttp) && buf && len)
        line += " pass=<" + std::to_string(len) + " chars>";
    else
    {
        line += " " + OptVal(buf, len);
        if (o == 31 && buf && len == 4)
        {
            DWORD v = 0;
            std::memcpy(&v, buf, 4);
            line += " => " + SecFlagsStr(v);
        }
    }
    return line;
}

static std::string HandleCtx(const void* h)
{
    if (!h)
        return "global";
    std::string u = GetReq(h);
    if (!u.empty())
        return u;
    ConnCtx c = GetConn(h);
    if (!c.host.empty())
        return c.host + ":" + std::to_string(c.port);
    return "session";
}

template <typename CH>
static std::string JoinList(const CH** arr, size_t maxItems = 6)
{
    std::string o;
    if (!arr)
        return o;
    for (size_t i = 0; i < maxItems && arr[i]; ++i)
    {
        if (i)
            o += ",";
        o += San(arr[i]);
    }
    return o;
}

static std::string SanLen(const char* s, DWORD len)
{
    return San(s, (len == (DWORD)-1) ? (size_t)-1 : (size_t)len, ArgCap());
}

static std::string SanLen(const wchar_t* s, DWORD len)
{
    return San(s, (len == (DWORD)-1) ? (size_t)-1 : (size_t)len, ArgCap());
}

static std::string BufTextA(const void* p, DWORD len, size_t cap)
{
    return San((const char*)p, (size_t)len, cap);
}

static std::string BufTextW(const void* p, DWORD len, size_t cap)
{
    return San((const wchar_t*)p, (size_t)(len / sizeof(wchar_t)), cap);
}

static std::string SecFlagsStr(DWORD f)
{
    static const Fl defs[] = {
        {0x00020000ULL, "OPT_IN_WEAK_SIGNATURE"},
        {0x00010000ULL, "IGNORE_WEAK_SIGNATURE"},
        {0x00008000ULL, "IGNORE_REDIRECT_TO_HTTP"},
        {0x00004000ULL, "IGNORE_REDIRECT_TO_HTTPS"},
        {0x00002000ULL, "IGNORE_CERT_DATE_INVALID"},
        {0x00001000ULL, "IGNORE_CERT_CN_INVALID"},
        {0x00000200ULL, "IGNORE_WRONG_USAGE"},
        {0x00000100ULL, "IGNORE_UNKNOWN_CA"},
        {0x00000080ULL, "IGNORE_REVOCATION"},
        {0x00000020ULL, "IETFSSL4"},
        {0x00000010ULL, "PCT4"},
        {0x00000008ULL, "PCT"},
        {0x00000004ULL, "SSL3"},
        {0x00000002ULL, "SSL"},
        {0x00000001ULL, "SECURE"},
    };
    if (f == 0)
        return "(none)";
    std::string o = FmtBits(f, defs, sizeof(defs) / sizeof(defs[0]));
    size_t sp = o.find(' ');
    if (sp != std::string::npos)
        return o.substr(sp + 1);
    return o;
}

static bool MarkHdrDump(const void* h)
{
    if (!h)
        return false;
    std::lock_guard<std::mutex> lk(g_ctxMtx);
    if (g_hdrDone.find(h) != g_hdrDone.end())
        return false;
    g_hdrDone[h] = 1;
    return true;
}

static void LogRawHeaders(const char* cat, const char* api, const std::string& ctx,
                          const char* raw, size_t len, size_t maxLines)
{
    if (!raw || !len)
        return;

    std::vector<std::string> parts;
    size_t start = 0;
    for (size_t a = 0; a <= len; ++a)
    {
        if (a != len && raw[a] != '\n')
            continue;
        size_t stop = a;
        if (stop > start && raw[stop - 1] == '\r')
            --stop;
        if (stop > start)
            parts.push_back(San(raw + start, stop - start, ArgCap()));
        start = a + 1;
    }
    if (parts.empty())
        return;

    Logf(cat, "%s %s - %u header line(s):", api, ctx.c_str(),
         (unsigned)parts.size());
    size_t lim = (parts.size() < maxLines) ? parts.size() : maxLines;
    for (size_t i = 0; i < lim; ++i)
        Logf(cat, "  %s", parts[i].c_str());
    if (parts.size() > lim)
        Logf(cat, "  ... (%u line(s) omitted)", (unsigned)(parts.size() - lim));
}

static void DumpWinHttpRespHeaders(HINTERNET h)
{
    if (!MarkHdrDump(h))
        return;
    using PFN = BOOL(WINAPI*)(HINTERNET, DWORD, const wchar_t*, void*, DWORD*, DWORD*);
    auto real = (PFN)Orig(H_WinHttpQueryHeaders);
    if (!real)
    {
        Logf("WINHTTP", "(warning) WinHttpQueryHeaders not resolved - no headers");
        return;
    }

    std::string url = GetReq(h);
    std::string ctx = url.empty() ? HandleCtx(h) : url;

    DWORD len = 0;
    BOOL probe = real(h, 22 /*RAW_HEADERS_CRLF*/, nullptr, nullptr, &len, nullptr);
    DWORD pe = GetLastError();
    if (!len || len > 131072)
    {
        Logf("WINHTTP", "(warning) response headers unavailable for %s "
                        "(probe=%d err=%lu len=%lu)",
             ctx.c_str(), (int)probe, (unsigned long)pe, (unsigned long)len);
        return;
    }

    size_t chars = len / sizeof(wchar_t) + 4;
    std::vector<wchar_t> buf(chars, L'\0');
    DWORD sz = (DWORD)(chars * sizeof(wchar_t));
    if (!real(h, 22, nullptr, buf.data(), &sz, nullptr))
    {
        Logf("WINHTTP", "(warning) failed to read response headers for %s (err=%lu)",
             ctx.c_str(), (unsigned long)GetLastError());
        return;
    }
    size_t n = sz / sizeof(wchar_t);
    if (n >= chars)
        n = chars - 1;
    buf[n] = L'\0';

    int bytes = WideCharToMultiByte(CP_UTF8, 0, buf.data(), (int)n, nullptr, 0,
                                    nullptr, nullptr);
    if (bytes <= 0)
        return;
    std::string utf((size_t)bytes, '\0');
    WideCharToMultiByte(CP_UTF8, 0, buf.data(), (int)n, &utf[0], bytes, nullptr,
                        nullptr);

    LogRawHeaders("WINHTTP", "Response headers", ctx, utf.data(), utf.size(), 80);
}

static void DumpInetRespHeaders(HINTERNET h)
{
    if (!MarkHdrDump(h))
        return;
    using PFN = BOOL(WINAPI*)(HINTERNET, DWORD, void*, DWORD*, DWORD*);
    auto real = (PFN)Orig(H_HttpQueryInfoA);
    if (!real)
    {
        Logf("WININET", "(warning) HttpQueryInfoA not resolved - no headers");
        return;
    }

    std::string ctx = HandleCtx(h);

    DWORD len = 0;
    BOOL probe = real(h, 22 /*RAW_HEADERS_CRLF*/, nullptr, &len, nullptr);
    DWORD pe = GetLastError();
    if (!len || len > 131072)
    {
        Logf("WININET", "(warning) response headers unavailable for %s "
                        "(probe=%d err=%lu len=%lu)",
             ctx.c_str(), (int)probe, (unsigned long)pe, (unsigned long)len);
        return;
    }

    std::vector<char> buf((size_t)len + 4, '\0');
    DWORD sz = (DWORD)buf.size();
    if (!real(h, 22, buf.data(), &sz, nullptr))
    {
        Logf("WININET", "(warning) failed to read response headers for %s (err=%lu)",
             ctx.c_str(), (unsigned long)GetLastError());
        return;
    }

    LogRawHeaders("WININET", "Response headers", ctx, buf.data(), (size_t)sz, 80);
}

// ---------------------------------------------------------------------------
// Kernel32 / Ntdll
// ---------------------------------------------------------------------------
static HMODULE WINAPI Hook_LoadLibraryA(LPCSTR name)
{
    using PFN = HMODULE(WINAPI*)(LPCSTR);
    auto real = (PFN)Orig(H_LoadLibraryA);
    HookScope hs;
    HMODULE ret = real(name);
    DWORD err = GetLastError();
    if (ret)
        OnModuleLoaded(ret);
    if (hs.outer() && ret)
        Logf("DLL", "LoadLibraryA \"%s\"", San(name).c_str());
    SetLastError(err);
    return ret;
}

static HMODULE WINAPI Hook_LoadLibraryW(LPCWSTR name)
{
    using PFN = HMODULE(WINAPI*)(LPCWSTR);
    auto real = (PFN)Orig(H_LoadLibraryW);
    HookScope hs;
    HMODULE ret = real(name);
    DWORD err = GetLastError();
    if (ret)
        OnModuleLoaded(ret);
    if (hs.outer() && ret)
        Logf("DLL", "LoadLibraryW \"%s\"", San(name).c_str());
    SetLastError(err);
    return ret;
}

static HMODULE WINAPI Hook_LoadLibraryExA(LPCSTR name, HANDLE file, DWORD flags)
{
    using PFN = HMODULE(WINAPI*)(LPCSTR, HANDLE, DWORD);
    auto real = (PFN)Orig(H_LoadLibraryExA);
    HookScope hs;
    HMODULE ret = real(name, file, flags);
    DWORD err = GetLastError();
    if (ret && !(flags & kDataFileFlags))
        OnModuleLoaded(ret);
    if (hs.outer() && ret)
        Logf("DLL", "LoadLibraryExA \"%s\" flags=0x%08lX", San(name).c_str(),
             (unsigned long)flags);
    SetLastError(err);
    return ret;
}

static HMODULE WINAPI Hook_LoadLibraryExW(LPCWSTR name, HANDLE file, DWORD flags)
{
    using PFN = HMODULE(WINAPI*)(LPCWSTR, HANDLE, DWORD);
    auto real = (PFN)Orig(H_LoadLibraryExW);
    HookScope hs;
    HMODULE ret = real(name, file, flags);
    DWORD err = GetLastError();
    if (ret && !(flags & kDataFileFlags))
        OnModuleLoaded(ret);
    if (hs.outer() && ret)
        Logf("DLL", "LoadLibraryExW \"%s\" flags=0x%08lX", San(name).c_str(),
             (unsigned long)flags);
    SetLastError(err);
    return ret;
}

struct Us
{
    unsigned short Length;
    unsigned short MaximumLength;
    wchar_t* Buffer;
};

struct AnsiStrX
{
    unsigned short Length;
    unsigned short MaximumLength;
    char* Buffer;
};

struct ClientIdX
{
    HANDLE UniqueProcess;
    HANDLE UniqueThread;
};

static long NTAPI Hook_LdrLoadDll(wchar_t* path, unsigned long* chars, Us* name,
                                  void** base)
{
    using PFN = long(NTAPI*)(wchar_t*, unsigned long*, Us*, void**);
    auto real = (PFN)Orig(H_LdrLoadDll);
    HookScope hs;
    long st = real(path, chars, name, base);
    if (base && *base)
        OnModuleLoaded((HMODULE)*base);
    if (hs.outer() && base && *base && name && name->Buffer)
        Logf("DLL", "LdrLoadDll \"%s\"",
             San(std::wstring(name->Buffer, name->Length / sizeof(wchar_t))).c_str());
    return st;
}

// Redirects direct resolutions to our hooks: if a program
// (or a VMP-style protector) resolves imports manually through
// LdrGetProcedureAddress, the address handed out becomes the hook instead
// of the real one, so a by-address IAT comparison also matches.
static long NTAPI Hook_LdrGetProcedureAddress(void* base, void* ansiName,
                                              unsigned long ord, void** addr)
{
    using PFN = long(NTAPI*)(void*, void*, unsigned long, void**);
    auto real = (PFN)Orig(H_LdrGetProcedureAddress);
    HookScope hs;
    long st = real(base, ansiName, ord, addr);
    if (st == 0 && addr && *addr && hs.outer())
    {
        for (size_t i = 0; i < g_specCount; ++i)
        {
            if (!g_specs[i].hook)
                continue;
            bool match = (g_specs[i].real && g_specs[i].real == *addr);
            if (!match && !g_specs[i].real && ansiName)
            {
                auto* as = (AnsiStrX*)ansiName;
                if (as && as->Buffer && as->Length)
                {
                    if (as->Length == strlen(g_specs[i].fn) &&
                        _strnicmp(g_specs[i].fn, as->Buffer, as->Length) == 0)
                    {
                        g_specs[i].real = *addr;
                        match = true;
                    }
                }
            }
            if (match)
            {
                Logf("DLL", "LdrGetProcedureAddress -> redirected to hook for %s!%s",
                     g_specs[i].dll, g_specs[i].fn);
                *addr = g_specs[i].hook;
                break;
            }
        }
    }
    return st;
}

static BOOL WINAPI Hook_CreateProcessA(LPCSTR app, LPSTR cmd, void* pa, void* ta,
                                       BOOL inherit, DWORD flags, void* env,
                                       LPCSTR dir, STARTUPINFOA* si,
                                       PROCESS_INFORMATION* pi)
{
    using PFN = BOOL(WINAPI*)(LPCSTR, LPSTR, void*, void*, BOOL, DWORD, void*, LPCSTR,
                              STARTUPINFOA*, PROCESS_INFORMATION*);
    auto real = (PFN)Orig(H_CreateProcessA);
    HookScope hs;
    BOOL ok = real(app, cmd, pa, ta, inherit, flags, env, dir, si, pi);
    DWORD err = GetLastError();
    if (hs.outer())
    {
        std::string line = "app=\"" + (app ? San(app) : std::string()) + "\" cmd=\"" +
                           (cmd ? San(cmd) : std::string()) + "\"";
        Logf("PROC", "CreateProcessA %s%s", line.c_str(), ok ? "" : " (failed)");
    }
    SetLastError(err);
    return ok;
}

static BOOL WINAPI Hook_CreateProcessW(LPCWSTR app, LPWSTR cmd, void* pa, void* ta,
                                       BOOL inherit, DWORD flags, void* env,
                                       LPCWSTR dir, STARTUPINFOW* si,
                                       PROCESS_INFORMATION* pi)
{
    using PFN = BOOL(WINAPI*)(LPCWSTR, LPWSTR, void*, void*, BOOL, DWORD, void*, LPCWSTR,
                              STARTUPINFOW*, PROCESS_INFORMATION*);
    auto real = (PFN)Orig(H_CreateProcessW);
    HookScope hs;
    BOOL ok = real(app, cmd, pa, ta, inherit, flags, env, dir, si, pi);
    DWORD err = GetLastError();
    if (hs.outer())
    {
        std::string line = "app=\"" + (app ? San(app) : std::string()) + "\" cmd=\"" +
                           (cmd ? San(cmd) : std::string()) + "\"";
        Logf("PROC", "CreateProcessW %s%s", line.c_str(), ok ? "" : " (failed)");
    }
    SetLastError(err);
    return ok;
}

static HINSTANCE WINAPI Hook_ShellExecuteA(void* hwnd, LPCSTR op, LPCSTR file,
                                           LPCSTR params, LPCSTR dir, int show)
{
    using PFN = HINSTANCE(WINAPI*)(void*, LPCSTR, LPCSTR, LPCSTR, LPCSTR, int);
    auto real = (PFN)Orig(H_ShellExecuteA);
    HookScope hs;
    HINSTANCE ret = real(hwnd, op, file, params, dir, show);
    DWORD err = GetLastError();
    if (hs.outer())
    {
        std::string line = "op=\"" + (op ? San(op) : std::string()) + "\" file=\"" +
                           (file ? San(file) : std::string()) + "\"";
        if (params && *params)
            line += " params=\"" + San(params, (size_t)-1, ArgCap()) + "\"";
        Logf("PROC", "ShellExecuteA %s", line.c_str());
    }
    SetLastError(err);
    return ret;
}

static HINSTANCE WINAPI Hook_ShellExecuteW(void* hwnd, LPCWSTR op, LPCWSTR file,
                                           LPCWSTR params, LPCWSTR dir, int show)
{
    using PFN = HINSTANCE(WINAPI*)(void*, LPCWSTR, LPCWSTR, LPCWSTR, LPCWSTR, int);
    auto real = (PFN)Orig(H_ShellExecuteW);
    HookScope hs;
    HINSTANCE ret = real(hwnd, op, file, params, dir, show);
    DWORD err = GetLastError();
    if (hs.outer())
    {
        std::string line = "op=\"" + (op ? San(op) : std::string()) + "\" file=\"" +
                           (file ? San(file) : std::string()) + "\"";
        if (params && *params)
            line += " params=\"" + San(params, ArgCap()) + "\"";
        Logf("PROC", "ShellExecuteW %s", line.c_str());
    }
    SetLastError(err);
    return ret;
}

// ---------------------------------------------------------------------------
// WinINet
// ---------------------------------------------------------------------------
#define DEFINE_INTERNET_OPEN(S)                                                    \
    static HINTERNET WINAPI Hook_InternetOpen##S(const Char##S* agent, DWORD access, \
                                                const Char##S* proxy,               \
                                                const Char##S* proxyBypass, DWORD flags) \
    {                                                                              \
        using PFN = HINTERNET(WINAPI*)(const Char##S*, DWORD, const Char##S*,      \
                                       const Char##S*, DWORD);                     \
        auto real = (PFN)Orig(H_InternetOpen##S);                                  \
        HookScope hs;                                                              \
        HINTERNET ret = real(agent, access, proxy, proxyBypass, flags);            \
        DWORD err = GetLastError();                                                \
        if (hs.outer() && ret)                                                     \
            Logf("WININET",                                                         \
                 "InternetOpen%s agent=\"%s\" access=%s proxy=\"%s\" bypass=\"%s\"" \
                 " flags=%s",                                                       \
                 #S, agent ? San(agent).c_str() : "", AccInet(access).c_str(),      \
                 proxy ? San(proxy).c_str() : "(none)",                           \
                 proxyBypass ? San(proxyBypass).c_str() : "(none)",               \
                 InetFlags(flags).c_str());                                         \
        SetLastError(err);                                                         \
        return ret;                                                                \
    }

DEFINE_INTERNET_OPEN(A)
DEFINE_INTERNET_OPEN(W)

#define DEFINE_INTERNET_CONNECT(S)                                                 \
    static HINTERNET WINAPI Hook_InternetConnect##S(HINTERNET h,                   \
                                                   const Char##S* server, WORD port, \
                                                   const Char##S* user,            \
                                                   const Char##S* pass, DWORD service, \
                                                   DWORD flags, DWORD_PTR ctx)     \
    {                                                                              \
        using PFN = HINTERNET(WINAPI*)(HINTERNET, const Char##S*, WORD,            \
                                       const Char##S*, const Char##S*, DWORD,      \
                                       DWORD, DWORD_PTR);                          \
        auto real = (PFN)Orig(H_InternetConnect##S);                               \
        HookScope hs;                                                              \
        HINTERNET ret = real(h, server, port, user, pass, service, flags, ctx);    \
        DWORD err = GetLastError();                                                \
        if (ret)                                                                   \
        {                                                                          \
            std::string host = server ? San(server) : std::string("?");            \
            SetConn(ret, host, port);                                              \
            if (hs.outer())                                                        \
                Logf("WININET",                                                     \
                     "InternetConnect%s %s:%u user=\"%s\" pass=<%u chars>"         \
                     " service=%s flags=%s",                                       \
                     #S, host.c_str(), port, user ? San(user).c_str() : "",        \
                     (unsigned)CStrLen(pass),                                      \
                     ServiceName(service).c_str(), InetFlags(flags).c_str());      \
        }                                                                          \
        SetLastError(err);                                                         \
        return ret;                                                                \
    }

DEFINE_INTERNET_CONNECT(A)
DEFINE_INTERNET_CONNECT(W)

#define DEFINE_HTTP_OPEN_REQUEST(S)                                                \
    static HINTERNET WINAPI Hook_HttpOpenRequest##S(                              \
        HINTERNET hConnect, const Char##S* verb, const Char##S* obj,               \
        const Char##S* version, const Char##S* referrer, const Char##S** accept,   \
        DWORD flags, DWORD_PTR ctx)                                                \
    {                                                                              \
        using PFN = HINTERNET(WINAPI*)(HINTERNET, const Char##S*, const Char##S*,  \
                                       const Char##S*, const Char##S*,             \
                                       const Char##S**, DWORD, DWORD_PTR);         \
        auto real = (PFN)Orig(H_HttpOpenRequest##S);                               \
        HookScope hs;                                                              \
        HINTERNET ret = real(hConnect, verb, obj, version, referrer, accept,       \
                             flags, ctx);                                          \
        DWORD err = GetLastError();                                                \
        if (ret)                                                                   \
        {                                                                          \
            ConnCtx c = GetConn(hConnect);                                         \
            std::string url = BuildUrl((flags & kInetSecure) != 0, c.host, c.port, \
                                       obj ? San(obj) : std::string("/"));         \
            SetReq(ret, url);                                                      \
            if (hs.outer())                                                        \
            {                                                                      \
                std::string line =                                                 \
                    "HttpOpenRequest" #S " " +                                     \
                    ((!verb || !*verb) ? std::string("GET") : San(verb)) + " " +   \
                    url + " version=\"" +                                           \
                    (version ? San(version) : std::string("HTTP/1.1")) +           \
                    "\" referrer=\"" +                                             \
                    (referrer ? San(referrer) : std::string("(none)")) +         \
                    "\" accept=\"" + JoinList(accept) + "\"" +                     \
                    " flags=" + InetFlags(flags);                                  \
                Logf("WININET", "%s", line.c_str());                               \
            }                                                                      \
        }                                                                          \
        SetLastError(err);                                                         \
        return ret;                                                                \
    }

DEFINE_HTTP_OPEN_REQUEST(A)
DEFINE_HTTP_OPEN_REQUEST(W)

#define DEFINE_HTTP_SEND_REQUEST(S)                                                \
    static BOOL WINAPI Hook_HttpSendRequest##S(HINTERNET h, const Char##S* headers, \
                                              DWORD headersLen, void* optional,    \
                                              DWORD optionalLen)                   \
    {                                                                              \
        using PFN = BOOL(WINAPI*)(HINTERNET, const Char##S*, DWORD, void*, DWORD); \
        auto real = (PFN)Orig(H_HttpSendRequest##S);                               \
        HookScope hs;                                                              \
        BOOL ok = real(h, headers, headersLen, optional, optionalLen);             \
        DWORD err = GetLastError();                                                \
        if (hs.outer())                                                            \
        {                                                                          \
            std::string url = GetReq(h);                                           \
            size_t hl = (headersLen == (DWORD)-1) ? CStrLen(headers)               \
                                                  : (size_t)headersLen;            \
            std::string line = "HttpSendRequest" #S " " +                          \
                               (url.empty() ? std::string("(no-url)") : url) +    \
                               " headers_len=" + std::to_string(hl) +              \
                               " body_len=" + std::to_string(optionalLen);         \
            if (headers && hl)                                                     \
                line += " req=\"" + SanLen(headers, headersLen) + "\"";            \
            if (optional && optionalLen)                                           \
                line += " body=\"" +                                               \
                        San((const char*)optional, (size_t)optionalLen,            \
                            ArgCap()) +                                            \
                        "\"";                                                      \
            if (!ok)                                                               \
                line += " (failed)";                                               \
            Logf("WININET", "%s", line.c_str());                                   \
        }                                                                          \
        SetLastError(err);                                                         \
        return ok;                                                                 \
    }

DEFINE_HTTP_SEND_REQUEST(A)
DEFINE_HTTP_SEND_REQUEST(W)

// Variant where the headers go into a structure and the body is written
// afterwards with InternetWriteFile - logs the same thing in one go.
#define DEFINE_HTTP_SEND_REQUEST_EX(S)                                             \
    static BOOL WINAPI Hook_HttpSendRequestEx##S(HINTERNET h, void* bufsIn,        \
                                                void* bufsOut, DWORD flags,        \
                                                DWORD_PTR ctx)                     \
    {                                                                              \
        using PFN = BOOL(WINAPI*)(HINTERNET, void*, void*, DWORD, DWORD_PTR);      \
        auto real = (PFN)Orig(H_HttpSendRequestEx##S);                             \
        HookScope hs;                                                              \
        BOOL ok = real(h, bufsIn, bufsOut, flags, ctx);                            \
        DWORD err = GetLastError();                                                \
        if (hs.outer())                                                            \
        {                                                                          \
            std::string url = GetReq(h);                                           \
            std::string line = "HttpSendRequestEx" #S " " +                        \
                               (url.empty() ? std::string("(no-url)") : url) +    \
                               " flags=" + HexU(flags);                            \
            if (bufsIn)                                                            \
            {                                                                      \
                const auto* b = (const InetBuf##S*)bufsIn;                         \
                line += " headers_len=" +                                          \
                        std::to_string((unsigned long long)b->dwHeadersLength) +   \
                        " body_total=" +                                           \
                        std::to_string((unsigned long long)b->dwBufferTotal);      \
                if (b->lpszHeader && b->dwHeadersLength)                           \
                    line += " req=\"" +                                            \
                            SanLen(b->lpszHeader, b->dwHeadersLength) + "\"";      \
            }                                                                      \
            if (!ok)                                                               \
                line += " (failed)";                                               \
            Logf("WININET", "%s", line.c_str());                                   \
        }                                                                          \
        SetLastError(err);                                                         \
        return ok;                                                                 \
    }

DEFINE_HTTP_SEND_REQUEST_EX(A)
DEFINE_HTTP_SEND_REQUEST_EX(W)

#define DEFINE_INTERNET_OPEN_URL(S)                                                \
    static HINTERNET WINAPI Hook_InternetOpenUrl##S(                              \
        HINTERNET h, const Char##S* url, const Char##S* headers, DWORD headersLen, \
        DWORD flags, DWORD_PTR ctx)                                                \
    {                                                                              \
        using PFN = HINTERNET(WINAPI*)(HINTERNET, const Char##S*, const Char##S*,  \
                                       DWORD, DWORD, DWORD_PTR);                   \
        auto real = (PFN)Orig(H_InternetOpenUrl##S);                               \
        HookScope hs;                                                              \
        HINTERNET ret = real(h, url, headers, headersLen, flags, ctx);             \
        DWORD err = GetLastError();                                                \
        if (ret)                                                                   \
        {                                                                          \
            std::string u = url ? San(url) : std::string();                        \
            SetReq(ret, u);                                                        \
            if (hs.outer())                                                        \
            {                                                                      \
                std::string line = "InternetOpenUrl" #S " " + u +                  \
                                   " flags=" + InetFlags(flags);                   \
                if (headers && headersLen)                                         \
                    line += " req=\"" + SanLen(headers, headersLen) + "\"";        \
                Logf("WININET", "%s", line.c_str());                               \
            }                                                                      \
        }                                                                          \
        SetLastError(err);                                                         \
        return ret;                                                                \
    }

DEFINE_INTERNET_OPEN_URL(A)
DEFINE_INTERNET_OPEN_URL(W)

#define DEFINE_HTTP_QUERY_INFO(S)                                                  \
    static BOOL WINAPI Hook_HttpQueryInfo##S(HINTERNET h, DWORD level, void* buf,  \
                                            DWORD* bufLen, DWORD* idx)             \
    {                                                                              \
        using PFN = BOOL(WINAPI*)(HINTERNET, DWORD, void*, DWORD*, DWORD*);        \
        auto real = (PFN)Orig(H_HttpQueryInfo##S);                                 \
        HookScope hs;                                                              \
        BOOL ok = real(h, level, buf, bufLen, idx);                                \
        DWORD err = GetLastError();                                                \
        if (hs.outer() && ok && buf && bufLen)                                     \
        {                                                                          \
        DWORD info = level & 0xFFFF;                                           \
        DumpInetRespHeaders(h);                                                \
        if (info == kQueryStatusCode)                                          \
            {                                                                      \
                long code = -1;                                                    \
                if (level & kQueryFlagNumber)                                      \
                    code = (long)*(const DWORD*)buf;                               \
                else if (*bufLen)                                                  \
                {                                                                  \
                    std::string sv =                                               \
                        San((const Char##S*)buf,                                   \
                            (size_t)(*bufLen / sizeof(Char##S)), 32);              \
                    code = std::atoi(sv.c_str());                                  \
                }                                                                  \
                if (code > 0)                                                      \
                {                                                                  \
                    std::string url = GetReq(h);                                   \
                    Logf("WININET", "HTTP status %ld %s", code,                    \
                         url.empty() ? "(no-url)" : url.c_str());                 \
                }                                                                  \
            }                                                                      \
            else if ((level & kQueryFlagNumber) && *bufLen == sizeof(DWORD))       \
            {                                                                      \
                Logf("WININET", "HttpQueryInfo%s %s value=%lu", #S,                \
                     QueryStr(level).c_str(),                                      \
                     (unsigned long)*(const DWORD*)buf);                           \
            }                                                                      \
            else                                                                   \
            {                                                                      \
                std::string val =                                                  \
                    San((const Char##S*)buf, (size_t)(*bufLen / sizeof(Char##S)),  \
                        ArgCap());                                                 \
                Logf("WININET", "HttpQueryInfo%s %s value=\"%s\"", #S,             \
                     QueryStr(level).c_str(), val.c_str());                        \
            }                                                                      \
        }                                                                          \
        SetLastError(err);                                                         \
        return ok;                                                                 \
    }

DEFINE_HTTP_QUERY_INFO(A)
DEFINE_HTTP_QUERY_INFO(W)

static BOOL WINAPI Hook_InternetCloseHandle(HINTERNET h)
{
    using PFN = BOOL(WINAPI*)(HINTERNET);
    auto real = (PFN)Orig(H_InternetCloseHandle);
    BOOL ok = real(h);
    EraseHandle(h);
    return ok;
}

#define DEFINE_HTTP_ADD_HEADERS(S)                                                 \
    static BOOL WINAPI Hook_HttpAddRequestHeaders##S(HINTERNET h,                  \
                                                     const Char##S* headers,       \
                                                     DWORD headersLen,             \
                                                     DWORD modifiers)              \
    {                                                                              \
        using PFN = BOOL(WINAPI*)(HINTERNET, const Char##S*, DWORD, DWORD);        \
        auto real = (PFN)Orig(H_HttpAddRequestHeaders##S);                         \
        HookScope hs;                                                              \
        BOOL ok = real(h, headers, headersLen, modifiers);                         \
        DWORD err = GetLastError();                                                \
        if (hs.outer())                                                            \
        {                                                                          \
            std::string line = "HttpAddRequestHeaders" #S " " + HandleCtx(h) +     \
                               " modifiers=" + AddReqFlags(modifiers);         \
            if (headers && *headers)                                               \
                line += " req=\"" + SanLen(headers, headersLen) + "\"";            \
            if (!ok)                                                               \
                line += " (failed)";                                               \
            Logf("WININET", "%s", line.c_str());                                   \
        }                                                                          \
        SetLastError(err);                                                         \
        return ok;                                                                 \
    }

DEFINE_HTTP_ADD_HEADERS(A)
DEFINE_HTTP_ADD_HEADERS(W)

#define DEFINE_INTERNET_SET_OPTION(S)                                              \
    static BOOL WINAPI Hook_InternetSetOption##S(HINTERNET h, DWORD opt,           \
                                                 void* buf, DWORD len)             \
    {                                                                              \
        using PFN = BOOL(WINAPI*)(HINTERNET, DWORD, void*, DWORD);                 \
        auto real = (PFN)Orig(H_InternetSetOption##S);                             \
        HookScope hs;                                                              \
        BOOL ok = real(h, opt, buf, len);                                          \
        DWORD err = GetLastError();                                                \
        if (hs.outer())                                                            \
        {                                                                          \
            std::string line = "InternetSetOption" #S " " + HandleCtx(h) + " " +    \
                               OptLine(opt, false, buf, len);                       \
            if (!ok)                                                               \
                line += " (failed)";                                               \
            Logf("WININET", "%s", line.c_str());                                   \
        }                                                                          \
        SetLastError(err);                                                         \
        return ok;                                                                 \
    }

DEFINE_INTERNET_SET_OPTION(A)
DEFINE_INTERNET_SET_OPTION(W)

static BOOL WINAPI Hook_InternetReadFile(HINTERNET h, void* buf, DWORD toRead,
                                         DWORD* read)
{
    using PFN = BOOL(WINAPI*)(HINTERNET, void*, DWORD, DWORD*);
    auto real = (PFN)Orig(H_InternetReadFile);
    HookScope hs;
    BOOL ok = real(h, buf, toRead, read);
    DWORD err = GetLastError();
    DumpInetRespHeaders(h);
    if (hs.outer() && ok && buf && read && *read)
        Logf("WININET", "InternetReadFile %s bytes=%lu data=\"%s\"",
             HandleCtx(h).c_str(), (unsigned long)*read,
             San((const char*)buf, (size_t)*read, ArgCap()).c_str());
    SetLastError(err);
    return ok;
}

#define DEFINE_INTERNET_READ_EX(S, B, T)                                           \
    static BOOL WINAPI Hook_InternetReadFileEx##S(HINTERNET h, B* bufs, DWORD fl,  \
                                                  DWORD_PTR ctx)                   \
    {                                                                              \
        using PFN = BOOL(WINAPI*)(HINTERNET, B*, DWORD, DWORD_PTR);                \
        auto real = (PFN)Orig(H_InternetReadFileEx##S);                            \
        HookScope hs;                                                              \
        BOOL ok = real(h, bufs, fl, ctx);                                          \
        DWORD err = GetLastError();                                                \
        DumpInetRespHeaders(h);                                                    \
        if (hs.outer() && ok && bufs)                                              \
        {                                                                          \
            std::string data;                                                      \
            DWORD total = 0;                                                       \
            for (B* b = bufs; b; b = b->Next)                                      \
            {                                                                      \
                if (b->lpvBuffer && b->dwBufferLength)                             \
                {                                                                  \
                    total += b->dwBufferLength;                                    \
                    if (data.size() < ArgCap())                                    \
                        data += BufText##T(b->lpvBuffer, b->dwBufferLength,        \
                                           ArgCap() - data.size());                \
                }                                                                  \
            }                                                                      \
            if (total)                                                             \
                Logf("WININET", "InternetReadFileEx" #S " %s bytes=%lu data=\"%s\"", \
                     HandleCtx(h).c_str(), (unsigned long)total, data.c_str());    \
        }                                                                          \
        SetLastError(err);                                                         \
        return ok;                                                                 \
    }

DEFINE_INTERNET_READ_EX(A, InetBufA, A)
DEFINE_INTERNET_READ_EX(W, InetBufW, W)

static BOOL WINAPI Hook_InternetWriteFile(HINTERNET h, const void* buf, DWORD toWrite,
                                          DWORD* written)
{
    using PFN = BOOL(WINAPI*)(HINTERNET, const void*, DWORD, DWORD*);
    auto real = (PFN)Orig(H_InternetWriteFile);
    HookScope hs;
    BOOL ok = real(h, buf, toWrite, written);
    DWORD err = GetLastError();
    if (hs.outer() && ok && buf && toWrite)
        Logf("WININET", "InternetWriteFile %s bytes=%lu data=\"%s\"",
             HandleCtx(h).c_str(), (unsigned long)toWrite,
             San((const char*)buf, (size_t)toWrite, ArgCap()).c_str());
    SetLastError(err);
    return ok;
}

// ---------------------------------------------------------------------------
// WinHTTP
// ---------------------------------------------------------------------------
static HINTERNET WINAPI Hook_WinHttpOpen(const wchar_t* agent, DWORD access,
                                         const wchar_t* proxy,
                                         const wchar_t* proxyBypass, DWORD flags)
{
    using PFN = HINTERNET(WINAPI*)(const wchar_t*, DWORD, const wchar_t*,
                                   const wchar_t*, DWORD);
    auto real = (PFN)Orig(H_WinHttpOpen);
    HookScope hs;
    HINTERNET ret = real(agent, access, proxy, proxyBypass, flags);
    DWORD err = GetLastError();
    if (hs.outer() && ret)
        Logf("WINHTTP",
             "WinHttpOpen agent=\"%s\" access=%s proxy=\"%s\" bypass=\"%s\" flags=%s",
             agent ? San(agent).c_str() : "", AccWh(access).c_str(),
             proxy ? San(proxy).c_str() : "(none)",
             proxyBypass ? San(proxyBypass).c_str() : "(none)",
             WhFlags(flags).c_str());
    SetLastError(err);
    return ret;
}

static HINTERNET WINAPI Hook_WinHttpConnect(HINTERNET hSession, const wchar_t* server,
                                            unsigned short port, DWORD reserved)
{
    using PFN = HINTERNET(WINAPI*)(HINTERNET, const wchar_t*, unsigned short, DWORD);
    auto real = (PFN)Orig(H_WinHttpConnect);
    HookScope hs;
    HINTERNET ret = real(hSession, server, port, reserved);
    DWORD err = GetLastError();
    if (ret)
    {
        std::string host = server ? San(server) : std::string("?");
        SetConn(ret, host, port);
        if (hs.outer())
            Logf("WINHTTP", "WinHttpConnect %s:%u", host.c_str(), port);
    }
    SetLastError(err);
    return ret;
}

static HINTERNET WINAPI Hook_WinHttpOpenRequest(
    HINTERNET hConnect, const wchar_t* verb, const wchar_t* obj,
    const wchar_t* version, const wchar_t* referrer, const wchar_t** accept,
    DWORD flags)
{
    using PFN = HINTERNET(WINAPI*)(HINTERNET, const wchar_t*, const wchar_t*,
                                   const wchar_t*, const wchar_t*, const wchar_t**,
                                   DWORD);
    auto real = (PFN)Orig(H_WinHttpOpenRequest);
    HookScope hs;
    HINTERNET ret =
        real(hConnect, verb, obj, version, referrer, accept, flags);
    DWORD err = GetLastError();
    if (ret)
    {
        ConnCtx c = GetConn(hConnect);
        std::string url = BuildUrl((flags & kWinHttpSecure) != 0, c.host, c.port,
                                   obj ? San(obj) : std::string("/"));
        SetReq(ret, url);
        if (hs.outer())
        {
            std::string line =
                "WinHttpOpenRequest " +
                ((!verb || !*verb) ? std::string("GET") : San(verb)) + " " + url +
                " version=\"" +
                (version ? San(version) : std::string("HTTP/1.1")) +
                "\" referrer=\"" +
                (referrer ? San(referrer) : std::string("(none)")) +
                "\" accept=\"" + JoinList(accept) + "\"" +
                " flags=" + WhFlags(flags);
            Logf("WINHTTP", "%s", line.c_str());
        }
    }
    SetLastError(err);
    return ret;
}

static BOOL WINAPI Hook_WinHttpSendRequest(HINTERNET h, const wchar_t* headers,
                                           DWORD headersLen, void* optional,
                                           DWORD optionalLen, DWORD totalLength,
                                           DWORD_PTR ctx)
{
    using PFN = BOOL(WINAPI*)(HINTERNET, const wchar_t*, DWORD, void*, DWORD, DWORD,
                              DWORD_PTR);
    auto real = (PFN)Orig(H_WinHttpSendRequest);
    HookScope hs;
    BOOL ok = real(h, headers, headersLen, optional, optionalLen, totalLength, ctx);
    DWORD err = GetLastError();
    if (hs.outer())
    {
        std::string url = GetReq(h);
        size_t hl = (headersLen == (DWORD)-1) ? CStrLen(headers) : (size_t)headersLen;
        std::string line = "WinHttpSendRequest " +
                           (url.empty() ? std::string("(no-url)") : url) +
                           " headers_len=" + std::to_string(hl) +
                           " body_len=" + std::to_string(optionalLen) +
                           " total=" + std::to_string(totalLength);
        if (headers && hl)
            line += " req=\"" + SanLen(headers, headersLen) + "\"";
        if (optional && optionalLen)
            line += " body=\"" +
                    San((const char*)optional, (size_t)optionalLen, ArgCap()) + "\"";
        if (!ok)
            line += " (failed)";
        Logf("WINHTTP", "%s", line.c_str());
    }
    SetLastError(err);
    return ok;
}

static BOOL WINAPI Hook_WinHttpQueryHeaders(HINTERNET h, DWORD level,
                                            const wchar_t* name, void* buf,
                                            DWORD* bufLen, DWORD* idx)
{
    using PFN = BOOL(WINAPI*)(HINTERNET, DWORD, const wchar_t*, void*, DWORD*, DWORD*);
    auto real = (PFN)Orig(H_WinHttpQueryHeaders);
    HookScope hs;
    BOOL ok = real(h, level, name, buf, bufLen, idx);
    DWORD err = GetLastError();
    if (hs.outer() && ok && buf && bufLen)
    {
        DWORD info = level & 0xFFFF;
        if (info == kQueryStatusCode)
        {
            long code = -1;
            if (level & kQueryFlagNumber)
                code = (long)*(const DWORD*)buf;
            else if (*bufLen)
            {
                std::string sv =
                    San((const wchar_t*)buf, (size_t)(*bufLen / sizeof(wchar_t)), 32);
                code = std::atoi(sv.c_str());
            }
            if (code > 0)
            {
                std::string url = GetReq(h);
                Logf("WINHTTP", "HTTP status %ld %s", code,
                     url.empty() ? "(no-url)" : url.c_str());
            }
        }
        else if ((level & kQueryFlagNumber) && *bufLen == sizeof(DWORD))
        {
            Logf("WINHTTP", "WinHttpQueryHeaders %s value=%lu", QueryStr(level).c_str(),
                 (unsigned long)*(const DWORD*)buf);
        }
        else
        {
            std::string val =
                San((const wchar_t*)buf, (size_t)(*bufLen / sizeof(wchar_t)), ArgCap());
            std::string extra;
            if (name && *name)
                extra = " name=\"" + San(name) + "\"";
            Logf("WINHTTP", "WinHttpQueryHeaders %s%s value=\"%s\"",
                 QueryStr(level).c_str(), extra.c_str(), val.c_str());
        }
    }
    SetLastError(err);
    return ok;
}

static BOOL WINAPI Hook_WinHttpCloseHandle(HINTERNET h)
{
    using PFN = BOOL(WINAPI*)(HINTERNET);
    auto real = (PFN)Orig(H_WinHttpCloseHandle);
    BOOL ok = real(h);
    EraseHandle(h);
    return ok;
}

static BOOL WINAPI Hook_WinHttpAddRequestHeaders(HINTERNET h, const wchar_t* headers,
                                                 DWORD headersLen, DWORD modifiers)
{
    using PFN = BOOL(WINAPI*)(HINTERNET, const wchar_t*, DWORD, DWORD);
    auto real = (PFN)Orig(H_WinHttpAddRequestHeaders);
    HookScope hs;
    BOOL ok = real(h, headers, headersLen, modifiers);
    DWORD err = GetLastError();
    if (hs.outer())
    {
        std::string line = "WinHttpAddRequestHeaders " + HandleCtx(h) +
                           " modifiers=" + AddReqFlags(modifiers);
        if (headers && *headers)
            line += " req=\"" + SanLen(headers, headersLen) + "\"";
        if (!ok)
            line += " (failed)";
        Logf("WINHTTP", "%s", line.c_str());
    }
    SetLastError(err);
    return ok;
}

static BOOL WINAPI Hook_WinHttpSetOption(HINTERNET h, DWORD opt, void* buf, DWORD len)
{
    using PFN = BOOL(WINAPI*)(HINTERNET, DWORD, void*, DWORD);
    auto real = (PFN)Orig(H_WinHttpSetOption);
    HookScope hs;
    BOOL ok = real(h, opt, buf, len);
    DWORD err = GetLastError();
    if (hs.outer())
    {
        std::string line = "WinHttpSetOption " + HandleCtx(h) + " " +
                           OptLine(opt, true, buf, len);
        if (!ok)
            line += " (failed)";
        Logf("WINHTTP", "%s", line.c_str());
    }
    SetLastError(err);
    return ok;
}

static BOOL WINAPI Hook_WinHttpSetTimeouts(HINTERNET h, int resolve, int connect,
                                           int send, int receive)
{
    using PFN = BOOL(WINAPI*)(HINTERNET, int, int, int, int);
    auto real = (PFN)Orig(H_WinHttpSetTimeouts);
    HookScope hs;
    BOOL ok = real(h, resolve, connect, send, receive);
    DWORD err = GetLastError();
    if (hs.outer())
        Logf("WINHTTP", "WinHttpSetTimeouts %s resolve=%d connect=%d send=%d receive=%d%s",
             HandleCtx(h).c_str(), resolve, connect, send, receive,
             ok ? "" : " (failed)");
    SetLastError(err);
    return ok;
}

static BOOL WINAPI Hook_WinHttpWriteData(HINTERNET h, const void* buf, DWORD len,
                                         DWORD* written)
{
    using PFN = BOOL(WINAPI*)(HINTERNET, const void*, DWORD, DWORD*);
    auto real = (PFN)Orig(H_WinHttpWriteData);
    HookScope hs;
    BOOL ok = real(h, buf, len, written);
    DWORD err = GetLastError();
    if (hs.outer() && buf && len)
        Logf("WINHTTP", "WinHttpWriteData %s bytes=%lu data=\"%s\"%s",
             HandleCtx(h).c_str(), (unsigned long)len,
             San((const char*)buf, (size_t)len, ArgCap()).c_str(),
             ok ? "" : " (failed)");
    SetLastError(err);
    return ok;
}

static BOOL WINAPI Hook_WinHttpReceiveResponse(HINTERNET h, void* reserved)
{
    using PFN = BOOL(WINAPI*)(HINTERNET, void*);
    auto real = (PFN)Orig(H_WinHttpReceiveResponse);
    HookScope hs;
    BOOL ok = real(h, reserved);
    DWORD err = GetLastError();
    if (hs.outer())
        Logf("WINHTTP", "WinHttpReceiveResponse %s%s", HandleCtx(h).c_str(),
             ok ? "" : " (failed)");
    DumpWinHttpRespHeaders(h);
    SetLastError(err);
    return ok;
}

static BOOL WINAPI Hook_WinHttpReadData(HINTERNET h, void* buf, DWORD toRead,
                                        DWORD* read)
{
    using PFN = BOOL(WINAPI*)(HINTERNET, void*, DWORD, DWORD*);
    auto real = (PFN)Orig(H_WinHttpReadData);
    HookScope hs;
    BOOL ok = real(h, buf, toRead, read);
    DWORD err = GetLastError();
    DumpWinHttpRespHeaders(h);
    if (hs.outer() && ok && buf && read && *read)
        Logf("WINHTTP", "WinHttpReadData %s bytes=%lu data=\"%s\"",
             HandleCtx(h).c_str(), (unsigned long)*read,
             San((const char*)buf, (size_t)*read, ArgCap()).c_str());
    SetLastError(err);
    return ok;
}

static DWORD WINAPI Hook_WinHttpReadDataEx(HINTERNET h, void* buf, DWORD toRead,
                                           DWORD* read, unsigned long long flags,
                                           DWORD cbProperty, void* pvProperty)
{
    using PFN = DWORD(WINAPI*)(HINTERNET, void*, DWORD, DWORD*, unsigned long long,
                               DWORD, void*);
    auto real = (PFN)Orig(H_WinHttpReadDataEx);
    HookScope hs;
    DWORD r = real(h, buf, toRead, read, flags, cbProperty, pvProperty);
    DWORD err = GetLastError();
    DumpWinHttpRespHeaders(h);
    if (hs.outer() && buf && read && *read)
        Logf("WINHTTP", "WinHttpReadDataEx %s bytes=%lu flags=0x%llX data=\"%s\"",
             HandleCtx(h).c_str(), (unsigned long)*read, flags,
             San((const char*)buf, (size_t)*read, ArgCap()).c_str());
    SetLastError(err);
    return r;
}

static BOOL WINAPI Hook_WinHttpQueryDataAvailable(HINTERNET h, DWORD* avail)
{
    using PFN = BOOL(WINAPI*)(HINTERNET, DWORD*);
    auto real = (PFN)Orig(H_WinHttpQueryDataAvailable);
    HookScope hs;
    BOOL ok = real(h, avail);
    DWORD err = GetLastError();
    DumpWinHttpRespHeaders(h);
    if (hs.outer() && ok && avail)
        Logf("WINHTTP", "WinHttpQueryDataAvailable %s bytes=%lu", HandleCtx(h).c_str(),
             (unsigned long)*avail);
    SetLastError(err);
    return ok;
}

static BOOL WINAPI Hook_WinHttpSetCredentials(HINTERNET h, DWORD targets,
                                              DWORD schemes, const wchar_t* user,
                                              const wchar_t* pass, void* params)
{
    using PFN = BOOL(WINAPI*)(HINTERNET, DWORD, DWORD, const wchar_t*,
                              const wchar_t*, void*);
    auto real = (PFN)Orig(H_WinHttpSetCredentials);
    HookScope hs;
    BOOL ok = real(h, targets, schemes, user, pass, params);
    DWORD err = GetLastError();
    if (hs.outer())
    {
        std::string line = "WinHttpSetCredentials " + HandleCtx(h) +
                           " target=" +
                           ((targets & 1) ? std::string("PROXY") : std::string("SERVER")) +
                           " esquemas=" + AuthSchemes(schemes) +
                           " user=\"" + (user ? San(user) : std::string("(default)")) +
                           "\" pass=<" +
                           std::to_string(CStrLen(pass)) + " chars>" +
                           (ok ? "" : " (failed)");
        Logf("WINHTTP", "%s", line.c_str());
    }
    SetLastError(err);
    return ok;
}

// ---------------------------------------------------------------------------
// URLMon
// ---------------------------------------------------------------------------
#define DEFINE_URL_DOWNLOAD(S)                                                     \
    static long WINAPI Hook_URLDownloadToFile##S(void* unk, const Char##S* url,    \
                                                const Char##S* file, DWORD reserved, \
                                                void* cb)                          \
    {                                                                              \
        using PFN = long(WINAPI*)(void*, const Char##S*, const Char##S*, DWORD,    \
                                  void*);                                          \
        auto real = (PFN)Orig(H_URLDownloadToFile##S);                             \
        HookScope hs;                                                              \
        long hr = real(unk, url, file, reserved, cb);                              \
        DWORD err = GetLastError();                                                \
        if (hs.outer())                                                            \
            Logf("URLMON", "URLDownloadToFile%s hr=0x%08lX url=\"%s\" dest=\"%s\"", \
                 #S, (unsigned long)hr, url ? San(url).c_str() : "",               \
                 file ? San(file).c_str() : "");                                   \
        SetLastError(err);                                                         \
        return hr;                                                                 \
    }

DEFINE_URL_DOWNLOAD(A)
DEFINE_URL_DOWNLOAD(W)

// ---------------------------------------------------------------------------
// Winsock
// ---------------------------------------------------------------------------
static std::string FamilyStr(int af)
{
    switch (af)
    {
    case AF_UNSPEC: return "AF_UNSPEC(0)";
    case AF_INET:   return "AF_INET(2)";
    case AF_INET6:  return "AF_INET6(23)";
    default:        return "AF(" + std::to_string(af) + ")";
    }
}

static std::string SockTypeStr(int type)
{
    int base = type & 0xF;
    const char* n = nullptr;
    switch (base)
    {
    case 1: n = "SOCK_STREAM"; break;
    case 2: n = "SOCK_DGRAM"; break;
    case 3: n = "SOCK_RAW"; break;
    case 4: n = "SOCK_RDM"; break;
    case 5: n = "SOCK_SEQPACKET"; break;
    }
    std::string r;
    if (n)
        r = std::string(n) + "(" + std::to_string(base) + ")";
    else
        r = "type=" + std::to_string(base);
    int flags = type & ~0xF;
    if (flags)
        r += "+" + HexU((unsigned)flags);
    return r;
}

static std::string ProtoStr(int proto)
{
    const char* n = nullptr;
    switch (proto)
    {
    case 1:  n = "ICMP"; break;
    case 6:  n = "TCP"; break;
    case 17: n = "UDP"; break;
    case 58: n = "ICMPV6"; break;
    }
    if (!n)
        return std::to_string(proto);
    return std::string(n) + "(" + std::to_string(proto) + ")";
}

static int WINAPI Hook_WSAStartup(WORD ver, void* data)
{
    using PFN = int(WINAPI*)(WORD, void*);
    auto real = (PFN)Orig(H_WSAStartup);
    HookScope hs;
    int r = real(ver, data);
    if (hs.outer())
    {
        if (r == 0)
        {
            unsigned got = 0;
            if (data)
                got = (unsigned)((const unsigned char*)data)[2] |
                      ((unsigned)((const unsigned char*)data)[3] << 8);
            Logf("SOCK", "WSAStartup requested=%u.%u -> %u.%u", (unsigned)(ver >> 8),
                 (unsigned)(ver & 0xFF), got >> 8, got & 0xFF);
        }
        else
        {
            Logf("SOCK", "WSAStartup requested=%u.%u error=%d", (unsigned)(ver >> 8),
                 (unsigned)(ver & 0xFF), r);
        }
    }
    return r;
}

static SOCKET WINAPI Hook_socket(int af, int type, int proto)
{
    using PFN = SOCKET(WINAPI*)(int, int, int);
    auto real = (PFN)Orig(H_socket);
    HookScope hs;
    SOCKET s = real(af, type, proto);
    DWORD err = GetLastError();
    if (hs.outer())
        Logf("SOCK", "socket %s %s proto=%s -> fd=%llu", FamilyStr(af).c_str(),
             SockTypeStr(type).c_str(), ProtoStr(proto).c_str(),
             (unsigned long long)s);
    SetLastError(err);
    return s;
}

static SOCKET WINAPI Hook_WSASocketA(int af, int type, int proto, void* info,
                                     int group, unsigned long flags)
{
    using PFN = SOCKET(WINAPI*)(int, int, int, void*, int, unsigned long);
    auto real = (PFN)Orig(H_WSASocketA);
    HookScope hs;
    SOCKET s = real(af, type, proto, info, group, flags);
    DWORD err = GetLastError();
    if (hs.outer())
        Logf("SOCK", "WSASocketA %s %s proto=%s flags=%s -> fd=%llu",
             FamilyStr(af).c_str(), SockTypeStr(type).c_str(),
             ProtoStr(proto).c_str(), HexU(flags).c_str(), (unsigned long long)s);
    SetLastError(err);
    return s;
}

static SOCKET WINAPI Hook_WSASocketW(int af, int type, int proto, void* info,
                                     int group, unsigned long flags)
{
    using PFN = SOCKET(WINAPI*)(int, int, int, void*, int, unsigned long);
    auto real = (PFN)Orig(H_WSASocketW);
    HookScope hs;
    SOCKET s = real(af, type, proto, info, group, flags);
    DWORD err = GetLastError();
    if (hs.outer())
        Logf("SOCK", "WSASocketW %s %s proto=%s flags=%s -> fd=%llu",
             FamilyStr(af).c_str(), SockTypeStr(type).c_str(),
             ProtoStr(proto).c_str(), HexU(flags).c_str(), (unsigned long long)s);
    SetLastError(err);
    return s;
}

static int WINAPI Hook_bind(SOCKET s, const sockaddr* name, int namelen)
{
    using PFN = int(WINAPI*)(SOCKET, const sockaddr*, int);
    auto real = (PFN)Orig(H_bind);
    HookScope hs;
    int r = real(s, name, namelen);
    DWORD err = GetLastError();
    if (hs.outer())
        Logf("SOCK", "bind%s fd=%llu local=%s", r == 0 ? "" : " (failed)",
             (unsigned long long)s, SockStr(name, namelen).c_str());
    SetLastError(err);
    return r;
}

static int WINAPI Hook_listen(SOCKET s, int backlog)
{
    using PFN = int(WINAPI*)(SOCKET, int);
    auto real = (PFN)Orig(H_listen);
    HookScope hs;
    int r = real(s, backlog);
    DWORD err = GetLastError();
    if (hs.outer())
        Logf("SOCK", "listen%s fd=%llu backlog=%d", r == 0 ? "" : " (failed)",
             (unsigned long long)s, backlog);
    SetLastError(err);
    return r;
}

static SOCKET WINAPI Hook_accept(SOCKET s, sockaddr* addr, int* addrlen)
{
    using PFN = SOCKET(WINAPI*)(SOCKET, sockaddr*, int*);
    auto real = (PFN)Orig(H_accept);
    HookScope hs;
    SOCKET n = real(s, addr, addrlen);
    DWORD err = GetLastError();
    if (hs.outer())
    {
        int len = addrlen ? *addrlen : 0;
        std::string de = (addr && len > 0) ? SockStr(addr, len) : std::string("?");
        if (n != (SOCKET)-1 && addr && len > 0)
            SetPeer((unsigned long long)n, de);
        Logf("SOCK", "accept fd=%llu -> fd=%llu de %s", (unsigned long long)s,
             (unsigned long long)n, de.c_str());
    }
    SetLastError(err);
    return n;
}

static int WINAPI Hook_shutdown(SOCKET s, int how)
{
    using PFN = int(WINAPI*)(SOCKET, int);
    auto real = (PFN)Orig(H_shutdown);
    HookScope hs;
    int r = real(s, how);
    DWORD err = GetLastError();
    if (hs.outer())
    {
        static const char* modos[] = { "RECEIVE", "SEND", "BOTH" };
        const char* m = (how >= 0 && how <= 2) ? modos[how] : "?";
        Logf("SOCK", "shutdown fd=%llu mode=%s(%d)", (unsigned long long)s, m, how);
    }
    SetLastError(err);
    return r;
}

static int WINAPI Hook_getpeername(SOCKET s, sockaddr* name, int* addrlen)
{
    using PFN = int(WINAPI*)(SOCKET, sockaddr*, int*);
    auto real = (PFN)Orig(H_getpeername);
    HookScope hs;
    int r = real(s, name, addrlen);
    DWORD err = GetLastError();
    if (hs.outer())
    {
        int len = addrlen ? *addrlen : 0;
        if (r == 0 && name && len > 0)
        {
            std::string p = SockStr(name, len);
            SetPeer((unsigned long long)s, p);
            Logf("SOCK", "getpeername fd=%llu -> %s", (unsigned long long)s, p.c_str());
        }
        else
        {
            Logf("SOCK", "getpeername fd=%llu error=%d", (unsigned long long)s, r);
        }
    }
    SetLastError(err);
    return r;
}

static int WINAPI Hook_sendto(SOCKET s, const char* buf, int len, int flags,
                              const sockaddr* to, int tolen)
{
    using PFN = int(WINAPI*)(SOCKET, const char*, int, int, const sockaddr*, int);
    auto real = (PFN)Orig(H_sendto);
    HookScope hs;
    int r = real(s, buf, len, flags, to, tolen);
    DWORD err = GetLastError();
    if (hs.outer() && r > 0)
    {
        int n = (r < len) ? r : len;
        std::string dest = SockStr(to, tolen);
        if (r == len)
            SetPeer((unsigned long long)s, dest);
        Logf("SOCK", "sendto fd=%llu to %s bytes=%d data=\"%s\"",
             (unsigned long long)s, dest.c_str(), r,
             San(buf, (size_t)n, SocketCap()).c_str());
    }
    SetLastError(err);
    return r;
}

static int WINAPI Hook_recvfrom(SOCKET s, char* buf, int len, int flags,
                                sockaddr* from, int* fromlen)
{
    using PFN = int(WINAPI*)(SOCKET, char*, int, int, sockaddr*, int*);
    auto real = (PFN)Orig(H_recvfrom);
    HookScope hs;
    int r = real(s, buf, len, flags, from, fromlen);
    DWORD err = GetLastError();
    if (hs.outer() && r > 0)
    {
        int n = (r < len) ? r : len;
        std::string orig = "sock#" + std::to_string((unsigned long long)s);
        int flen = fromlen ? *fromlen : 0;
        if (from && flen > 0)
        {
            orig = SockStr(from, flen);
            SetPeer((unsigned long long)s, orig);
        }
        Logf("SOCK", "recvfrom %s bytes=%d data=\"%s\"", orig.c_str(), r,
             San(buf, (size_t)n, SocketCap()).c_str());
    }
    SetLastError(err);
    return r;
}

static int WINAPI Hook_WSASendTo(SOCKET s, void* buffers, unsigned long count,
                                 unsigned long* sent, unsigned long flags,
                                 const sockaddr* to, int tolen, void* ov, void* cr)
{
    using PFN = int(WINAPI*)(SOCKET, void*, unsigned long, unsigned long*,
                             unsigned long, const sockaddr*, int, void*, void*);
    auto real = (PFN)Orig(H_WSASendTo);
    HookScope hs;
    int r = real(s, buffers, count, sent, flags, to, tolen, ov, cr);
    DWORD err = GetLastError();
    if (hs.outer() && buffers && count)
    {
        auto* b = (WSABUF*)buffers;
        unsigned long long total = 0;
        for (unsigned long i = 0; i < count; ++i)
            total += (unsigned long long)b[i].len;
        std::string data;
        if (b[0].buf && b[0].len)
            data = San(b[0].buf, (size_t)b[0].len, SocketCap());
        Logf("SOCK", "WSASendTo fd=%llu to %s bytes=%llu buffers=%lu data=\"%s\"",
             (unsigned long long)s, SockStr(to, tolen).c_str(), total,
             (unsigned long)count, data.c_str());
    }
    SetLastError(err);
    return r;
}

static int WINAPI Hook_WSARecvFrom(SOCKET s, void* buffers, unsigned long count,
                                   unsigned long* recvd, unsigned long* flags,
                                   sockaddr* from, int* fromlen, void* ov, void* cr)
{
    using PFN = int(WINAPI*)(SOCKET, void*, unsigned long, unsigned long*,
                             unsigned long*, sockaddr*, int*, void*, void*);
    auto real = (PFN)Orig(H_WSARecvFrom);
    HookScope hs;
    int r = real(s, buffers, count, recvd, flags, from, fromlen, ov, cr);
    DWORD err = GetLastError();
    if (hs.outer() && r == 0 && recvd && *recvd && buffers)
    {
        auto* b = (WSABUF*)buffers;
        size_t n = (size_t)*recvd;
        if (b[0].buf && n > (size_t)b[0].len)
            n = (size_t)b[0].len;
        std::string orig = "sock#" + std::to_string((unsigned long long)s);
        int flen = fromlen ? *fromlen : 0;
        if (from && flen > 0)
        {
            orig = SockStr(from, flen);
            SetPeer((unsigned long long)s, orig);
        }
        Logf("SOCK", "WSARecvFrom %s bytes=%lu data=\"%s\"", orig.c_str(),
             (unsigned long)*recvd,
             b[0].buf ? San(b[0].buf, n, SocketCap()).c_str() : "");
    }
    SetLastError(err);
    return r;
}

static int WINAPI Hook_connect(SOCKET s, const sockaddr* name, int namelen)
{
    using PFN = int(WINAPI*)(SOCKET, const sockaddr*, int);
    auto real = (PFN)Orig(H_connect);
    HookScope hs;
    int r = real(s, name, namelen);
    DWORD err = GetLastError();
    if (hs.outer())
    {
        std::string peer = SockStr(name, namelen);
        if (r == 0)
            SetPeer((unsigned long long)s, peer);
        Logf("SOCK", "connect%s fd=%llu %s", r == 0 ? "" : " (failed)",
             (unsigned long long)s, peer.c_str());
    }
    SetLastError(err);
    return r;
}

static int WINAPI Hook_WSAConnect(SOCKET s, const sockaddr* name, int namelen,
                                  void* callerData, void* calleeData, void* sqos,
                                  void* gqos)
{
    using PFN = int(WINAPI*)(SOCKET, const sockaddr*, int, void*, void*, void*, void*);
    auto real = (PFN)Orig(H_WSAConnect);
    HookScope hs;
    int r = real(s, name, namelen, callerData, calleeData, sqos, gqos);
    DWORD err = GetLastError();
    if (hs.outer())
    {
        std::string peer = SockStr(name, namelen);
        if (r == 0)
            SetPeer((unsigned long long)s, peer);
        Logf("SOCK", "WSAConnect%s fd=%llu %s", r == 0 ? "" : " (failed)",
             (unsigned long long)s, peer.c_str());
    }
    SetLastError(err);
    return r;
}

static int WINAPI Hook_send(SOCKET s, const char* buf, int len, int flags)
{
    using PFN = int(WINAPI*)(SOCKET, const char*, int, int);
    auto real = (PFN)Orig(H_send);
    HookScope hs;
    int r = real(s, buf, len, flags);
    DWORD err = GetLastError();
    if (hs.outer() && r > 0)
    {
        int n = (r < len) ? r : len;
        Logf("SOCK", "send %s bytes=%d data=\"%s\"", GetPeer((unsigned long long)s).c_str(),
             r, San(buf, (size_t)n, SocketCap()).c_str());
    }
    SetLastError(err);
    return r;
}

static int WINAPI Hook_recv(SOCKET s, char* buf, int len, int flags)
{
    using PFN = int(WINAPI*)(SOCKET, char*, int, int);
    auto real = (PFN)Orig(H_recv);
    HookScope hs;
    int r = real(s, buf, len, flags);
    DWORD err = GetLastError();
    if (hs.outer() && r > 0)
    {
        int n = (r < len) ? r : len;
        Logf("SOCK", "recv %s bytes=%d data=\"%s\"", GetPeer((unsigned long long)s).c_str(),
             r, San(buf, (size_t)n, SocketCap()).c_str());
    }
    SetLastError(err);
    return r;
}

static int WINAPI Hook_WSASend(SOCKET s, WSABUF* buffers, DWORD count, DWORD* sent,
                               DWORD flags, void* ov, void* cr)
{
    using PFN = int(WINAPI*)(SOCKET, WSABUF*, DWORD, DWORD*, DWORD, void*, void*);
    auto real = (PFN)Orig(H_WSASend);
    HookScope hs;
    int r = real(s, buffers, count, sent, flags, ov, cr);
    DWORD err = GetLastError();
    if (hs.outer() && buffers && count)
    {
        unsigned long long total = 0;
        for (DWORD i = 0; i < count; ++i)
            total += (unsigned long long)buffers[i].len;
        std::string data;
        if (buffers[0].buf && buffers[0].len)
            data = San(buffers[0].buf, (size_t)buffers[0].len, SocketCap());
        Logf("SOCK", "WSASend %s bytes=%llu buffers=%lu data=\"%s\"",
             GetPeer((unsigned long long)s).c_str(), total, (unsigned long)count,
             data.c_str());
    }
    SetLastError(err);
    return r;
}

static int WINAPI Hook_WSARecv(SOCKET s, WSABUF* buffers, DWORD count, DWORD* recvd,
                               DWORD* flags, void* ov, void* cr)
{
    using PFN = int(WINAPI*)(SOCKET, WSABUF*, DWORD, DWORD*, DWORD*, void*, void*);
    auto real = (PFN)Orig(H_WSARecv);
    HookScope hs;
    int r = real(s, buffers, count, recvd, flags, ov, cr);
    DWORD err = GetLastError();
    if (hs.outer() && r == 0 && recvd && *recvd && buffers && buffers[0].buf)
    {
        size_t n = (size_t)*recvd;
        if (n > (size_t)buffers[0].len)
            n = (size_t)buffers[0].len;
        Logf("SOCK", "WSARecv %s bytes=%lu data=\"%s\"",
             GetPeer((unsigned long long)s).c_str(), (unsigned long)*recvd,
             San(buffers[0].buf, n, SocketCap()).c_str());
    }
    SetLastError(err);
    return r;
}

static int WINAPI Hook_closesocket(SOCKET s)
{
    using PFN = int(WINAPI*)(SOCKET);
    auto real = (PFN)Orig(H_closesocket);
    int r = real(s);
    ErasePeer((unsigned long long)s);
    return r;
}

static int WINAPI Hook_getaddrinfo(const char* node, const char* service,
                                   const ADDRINFOA* hints, ADDRINFOA** res)
{
    using PFN = int(WINAPI*)(const char*, const char*, const ADDRINFOA*, ADDRINFOA**);
    auto real = (PFN)Orig(H_getaddrinfo);
    HookScope hs;
    int r = real(node, service, hints, res);
    DWORD err = GetLastError();
    if (hs.outer())
    {
        std::string line = "getaddrinfo node=\"" + (node ? San(node) : std::string("?")) +
                           "\"";
        if (service && *service)
            line += " service=" + San(service);
        if (r == 0 && res && *res)
        {
            line += " -> ";
            int n = 0;
            for (ADDRINFOA* p = *res; p; p = p->ai_next)
            {
                if (n >= 8)
                {
                    line += ", ...";
                    break;
                }
                if (n)
                    line += ", ";
                line += SockStr(p->ai_addr, (int)p->ai_addrlen);
                ++n;
            }
        }
        else if (r != 0)
        {
            line += " error=" + std::to_string(r);
        }
        Logf("DNS", "%s", line.c_str());
    }
    SetLastError(err);
    return r;
}

static int WINAPI Hook_GetAddrInfoW(const wchar_t* node, const wchar_t* service,
                                    const ADDRINFOW* hints, ADDRINFOW** res)
{
    using PFN = int(WINAPI*)(const wchar_t*, const wchar_t*, const ADDRINFOW*,
                             ADDRINFOW**);
    auto real = (PFN)Orig(H_GetAddrInfoW);
    HookScope hs;
    int r = real(node, service, hints, res);
    DWORD err = GetLastError();
    if (hs.outer())
    {
        std::string line = "GetAddrInfoW node=\"" + (node ? San(node) : std::string("?")) +
                           "\"";
        if (service && *service)
            line += " service=" + San(service);
        if (r == 0 && res && *res)
        {
            line += " -> ";
            int n = 0;
            for (ADDRINFOW* p = *res; p; p = p->ai_next)
            {
                if (n >= 8)
                {
                    line += ", ...";
                    break;
                }
                if (n)
                    line += ", ";
                line += SockStr(p->ai_addr, (int)p->ai_addrlen);
                ++n;
            }
        }
        else if (r != 0)
        {
            line += " error=" + std::to_string(r);
        }
        Logf("DNS", "%s", line.c_str());
    }
    SetLastError(err);
    return r;
}

static int WINAPI Hook_GetAddrInfoExA(const char* node, const char* service,
                                      unsigned long ns, void* nspid,
                                      const ADDRINFOEXA* hints, ADDRINFOEXA** res,
                                      void* timeout, void* ov, void* cr,
                                      void* nameHandle)
{
    using PFN = int(WINAPI*)(const char*, const char*, unsigned long, void*,
                             const ADDRINFOEXA*, ADDRINFOEXA**, void*, void*,
                             void*, void*);
    auto real = (PFN)Orig(H_GetAddrInfoExA);
    HookScope hs;
    int r = real(node, service, ns, nspid, hints, res, timeout, ov, cr,
                 nameHandle);
    DWORD err = GetLastError();
    if (hs.outer())
    {
        std::string line =
            "GetAddrInfoExA node=\"" + (node ? San(node) : std::string("?")) + "\"";
        if (service && *service)
            line += " service=" + San(service);
        if (ov || cr)
            line += " (async)";
        if (r == 0 && res && *res)
        {
            line += " -> ";
            int n = 0;
            for (const ADDRINFOEXA* p = *res; p; p = p->ai_next)
            {
                if (n >= 8)
                {
                    line += ", ...";
                    break;
                }
                if (n)
                    line += ", ";
                line += SockStr(p->ai_addr, (int)p->ai_addrlen);
                ++n;
            }
        }
        else if (r != 0)
        {
            line += " error=" + std::to_string(r);
        }
        Logf("DNS", "%s", line.c_str());
    }
    SetLastError(err);
    return r;
}

static int WINAPI Hook_GetAddrInfoExW(const wchar_t* node, const wchar_t* service,
                                      unsigned long ns, void* nspid,
                                      const ADDRINFOEXW* hints, ADDRINFOEXW** res,
                                      void* timeout, void* ov, void* cr,
                                      void* nameHandle)
{
    using PFN = int(WINAPI*)(const wchar_t*, const wchar_t*, unsigned long, void*,
                             const ADDRINFOEXW*, ADDRINFOEXW**, void*, void*,
                             void*, void*);
    auto real = (PFN)Orig(H_GetAddrInfoExW);
    HookScope hs;
    int r = real(node, service, ns, nspid, hints, res, timeout, ov, cr,
                 nameHandle);
    DWORD err = GetLastError();
    if (hs.outer())
    {
        std::string line =
            "GetAddrInfoExW node=\"" + (node ? San(node) : std::string("?")) + "\"";
        if (service && *service)
            line += " service=" + San(service);
        if (ov || cr)
            line += " (async)";
        if (r == 0 && res && *res)
        {
            line += " -> ";
            int n = 0;
            for (const ADDRINFOEXW* p = *res; p; p = p->ai_next)
            {
                if (n >= 8)
                {
                    line += ", ...";
                    break;
                }
                if (n)
                    line += ", ";
                line += SockStr(p->ai_addr, (int)p->ai_addrlen);
                ++n;
            }
        }
        else if (r != 0)
        {
            line += " error=" + std::to_string(r);
        }
        Logf("DNS", "%s", line.c_str());
    }
    SetLastError(err);
    return r;
}

static hostent* WINAPI Hook_gethostbyname(const char* name)
{
    using PFN = hostent*(WINAPI*)(const char*);
    auto real = (PFN)Orig(H_gethostbyname);
    HookScope hs;
    hostent* h = real(name);
    DWORD err = GetLastError();
    if (hs.outer())
    {
        std::string line = "gethostbyname \"" + (name ? San(name) : std::string("?")) + "\"";
        if (h && h->h_addr_list)
        {
            line += " -> ";
            for (int i = 0; h->h_addr_list[i] && i < 8; ++i)
            {
                if (i)
                    line += ", ";
                if (h->h_addrtype == AF_INET && h->h_length >= 4)
                {
                    const unsigned char* b = (const unsigned char*)h->h_addr_list[i];
                    char t[32];
                    std::snprintf(t, sizeof(t), "%u.%u.%u.%u", b[0], b[1], b[2], b[3]);
                    line += t;
                }
                else
                    line += "?";
            }
        }
        else if (!h)
        {
            line += " (failed)";
        }
        Logf("DNS", "%s", line.c_str());
    }
    SetLastError(err);
    return h;
}

// ---------------------------------------------------------------------------
// DNS API
// ---------------------------------------------------------------------------
static long WINAPI Hook_DnsQuery_A(const char* name, unsigned short type,
                                   unsigned long options, void* extra, void** results,
                                   void* reserved)
{
    using PFN = long(WINAPI*)(const char*, unsigned short, unsigned long, void*, void**,
                              void*);
    auto real = (PFN)Orig(H_DnsQuery_A);
    HookScope hs;
    long st = real(name, type, options, extra, results, reserved);
    DWORD err = GetLastError();
    if (hs.outer())
    {
        const char* tn = DnsTypeName(type);
        if (tn)
            Logf("DNS", "DnsQuery_A name=\"%s\" type=%s", name ? San(name).c_str() : "",
                 tn);
        else
            Logf("DNS", "DnsQuery_A name=\"%s\" type=%u", name ? San(name).c_str() : "",
                 (unsigned)type);
    }
    SetLastError(err);
    return st;
}

static long WINAPI Hook_DnsQuery_W(const wchar_t* name, unsigned short type,
                                   unsigned long options, void* extra, void** results,
                                   void* reserved)
{
    using PFN = long(WINAPI*)(const wchar_t*, unsigned short, unsigned long, void*,
                              void**, void*);
    auto real = (PFN)Orig(H_DnsQuery_W);
    HookScope hs;
    long st = real(name, type, options, extra, results, reserved);
    DWORD err = GetLastError();
    if (hs.outer())
    {
        std::string n = name ? San(name) : std::string();
        const char* tn = DnsTypeName(type);
        if (tn)
            Logf("DNS", "DnsQuery_W name=\"%s\" type=%s", n.c_str(), tn);
        else
            Logf("DNS", "DnsQuery_W name=\"%s\" type=%u", n.c_str(), (unsigned)type);
    }
    SetLastError(err);
    return st;
}

// ---------------------------------------------------------------------------
// IOCP and mswsock extension functions
// ---------------------------------------------------------------------------
// AcceptEx completions carry the peer address and any early request data in
// the caller's output buffer; remember pending calls so the IOCP dequeue can
// report them (the call itself only reports WSA_IO_PENDING).
struct AcceptExPending
{
    SOCKET listen = INVALID_SOCKET;
    SOCKET accept = INVALID_SOCKET;
    char* buf = nullptr;
    DWORD dataLen = 0;
    DWORD localLen = 0;
    DWORD remoteLen = 0;
    DWORD tick = 0;
};

static std::mutex g_aeMtx;
static std::unordered_map<LPOVERLAPPED, AcceptExPending> g_aeOv;

static void LogAcceptExDone(const AcceptExPending& p, bool ok, DWORD bytes,
                            DWORD err)
{
    if (!ok)
    {
        Logf("SOCK", "AcceptEx completion (failed) listen=%llu accept=%llu error=%lu",
             (unsigned long long)p.listen, (unsigned long long)p.accept, err);
        return;
    }
    bool fresh = (GetTickCount() - p.tick) < 30000;
    std::string loc = "?", rem = "?";
    if (p.buf && p.localLen && p.remoteLen && fresh)
    {
        auto good = [](const sockaddr* sa)
        {
            return sa->sa_family == AF_INET || sa->sa_family == AF_INET6;
        };
        const sockaddr* la = (const sockaddr*)(p.buf + p.dataLen);
        const sockaddr* ra = (const sockaddr*)(p.buf + p.dataLen + p.localLen);
        if (good(la) && good(ra))
        {
            loc = SockStr(la, (int)p.localLen);
            rem = SockStr(ra, (int)p.remoteLen);
        }
        else
        {
            // The WOW64/x86 provider prefixes each stored address with a
            // small header (observed: u32, u32, u16), so the declared
            // offsets miss. Locate the actual sockaddrs by family scan.
            DWORD lim = p.dataLen + p.localLen + p.remoteLen + 16;
            if (lim > 2048)
                lim = 2048;
            const sockaddr* found[2] = {};
            DWORD minGap = 16;
            for (DWORD o = p.dataLen; o + 16 <= lim; o += 2)
            {
                unsigned short fam = 0;
                memcpy(&fam, p.buf + o, 2);
                if (fam != AF_INET && fam != AF_INET6)
                    continue;
                if (!found[0])
                {
                    found[0] = (const sockaddr*)(p.buf + o);
                    minGap = (fam == AF_INET6) ? 28 : 16;
                }
                else if ((DWORD)((char*)(p.buf + o) - (char*)found[0]) >= minGap)
                {
                    found[1] = (const sockaddr*)(p.buf + o);
                    break;
                }
            }
            if (found[0])
                loc = SockStr(found[0], 32);
            if (found[1])
                rem = SockStr(found[1], 32);
        }
    }
    std::string data;
    if (p.buf && bytes && bytes <= p.dataLen && fresh)
        data = San(p.buf, (size_t)bytes, SocketCap());
    std::string extra;
    if (!data.empty())
        extra = " data=\"" + data + "\"";
    Logf("SOCK", "AcceptEx completion listen=%llu accept=%llu local=%s remote=%s "
                 "data=%lu%s",
         (unsigned long long)p.listen, (unsigned long long)p.accept, loc.c_str(),
         rem.c_str(), bytes, extra.c_str());
}

static void ConsumeAcceptEx(LPOVERLAPPED ov, bool ok, DWORD bytes, DWORD err)
{
    AcceptExPending p{};
    {
        std::lock_guard<std::mutex> lk(g_aeMtx);
        auto it = g_aeOv.find(ov);
        if (it == g_aeOv.end())
            return;
        p = it->second;
        g_aeOv.erase(it);
    }
    LogAcceptExDone(p, ok, bytes, err);
}

static BOOL WINAPI Hook_GetQueuedCompletionStatus(HANDLE port, LPDWORD bytes,
                                                  PULONG_PTR* key, LPOVERLAPPED* ov,
                                                  DWORD ms)
{
    using PFN = BOOL(WINAPI*)(HANDLE, LPDWORD, PULONG_PTR*, LPOVERLAPPED*, DWORD);
    auto real = (PFN)Orig(H_GetQueuedCompletionStatus);
    HookScope hs;
    BOOL ok = real(port, bytes, key, ov, ms);
    DWORD err = GetLastError();
    if (hs.outer() && (ok || (ov && *ov)))
    {
        std::string line = ok ? "GetQueuedCompletionStatus"
                              : "GetQueuedCompletionStatus (failed)";
        char tmp[160];
        snprintf(tmp, sizeof(tmp), " port=%p bytes=%lu key=%llu ov=%p ms=%lu", port,
                 bytes ? *bytes : 0UL, (unsigned long long)(key ? *key : 0),
                 (void*)(ov ? *ov : nullptr), ms);
        line += tmp;
        if (!ok)
        {
            snprintf(tmp, sizeof(tmp), " error=%lu", err);
            line += tmp;
        }
        Logf("IOCP", "%s", line.c_str());
        if (ov && *ov)
            ConsumeAcceptEx(*ov, ok != FALSE, bytes ? *bytes : 0, err);
    }
    SetLastError(err);
    return ok;
}

static BOOL WINAPI Hook_GetQueuedCompletionStatusEx(HANDLE port,
                                                    LPOVERLAPPED_ENTRY entries,
                                                    ULONG count, PULONG removed,
                                                    DWORD ms, BOOL alertable)
{
    using PFN = BOOL(WINAPI*)(HANDLE, LPOVERLAPPED_ENTRY, ULONG, PULONG, DWORD, BOOL);
    auto real = (PFN)Orig(H_GetQueuedCompletionStatusEx);
    HookScope hs;
    BOOL ok = real(port, entries, count, removed, ms, alertable);
    DWORD err = GetLastError();
    ULONG n = (ok && removed && entries) ? *removed : 0;
    if (hs.outer() && (n > 0 || (!ok && err != WAIT_TIMEOUT)))
    {
        std::string line = "GetQueuedCompletionStatusEx";
        char tmp[160];
        snprintf(tmp, sizeof(tmp), "%s port=%p count=%lu removed=%lu ms=%lu alertable=%d",
                 ok ? "" : " (failed)", port, count, n, ms, alertable ? 1 : 0);
        line += tmp;
        ULONG show = (n < 4) ? n : 4;
        for (ULONG i = 0; i < show; ++i)
        {
            snprintf(tmp, sizeof(tmp), " [key=%llu bytes=%lu ov=%p]",
                     (unsigned long long)entries[i].lpCompletionKey,
                     (unsigned long)entries[i].dwNumberOfBytesTransferred,
                     (void*)entries[i].lpOverlapped);
            line += tmp;
        }
        if (n > show)
        {
            snprintf(tmp, sizeof(tmp), " +%lu more", n - show);
            line += tmp;
        }
        if (!ok)
        {
            snprintf(tmp, sizeof(tmp), " error=%lu", err);
            line += tmp;
        }
        Logf("IOCP", "%s", line.c_str());
        if (ok && entries)
        {
            for (ULONG i = 0; i < n; ++i)
            {
                if (entries[i].lpOverlapped)
                    ConsumeAcceptEx(entries[i].lpOverlapped, true,
                                    entries[i].dwNumberOfBytesTransferred, 0);
            }
        }
    }
    SetLastError(err);
    return ok;
}

static BOOL WINAPI Hook_ConnectEx(SOCKET s, const sockaddr* name, int namelen,
                                  void* sendBuf, DWORD sendLen, LPDWORD bytesSent,
                                  LPOVERLAPPED ov)
{
    using PFN = BOOL(WSAAPI*)(SOCKET, const sockaddr*, int, void*, DWORD, LPDWORD,
                              LPOVERLAPPED);
    auto real = (PFN)Orig(H_ConnectEx);
    HookScope hs;
    BOOL ok = real(s, name, namelen, sendBuf, sendLen, bytesSent, ov);
    int err = ok ? 0 : (int)GetLastError();
    if (hs.outer())
    {
        std::string peer =
            (name && namelen > 0) ? SockStr(name, namelen) : std::string("?");
        const char* suffix = "";
        if (!ok)
            suffix = (err == WSA_IO_PENDING) ? " (async)" : " (failed)";
        char tmp[192];
        snprintf(tmp, sizeof(tmp), "ConnectEx%s fd=%llu %s send=%lu bytes=%lu ov=%p",
                 suffix, (unsigned long long)s, peer.c_str(), sendLen,
                 (unsigned long)(ok && bytesSent ? *bytesSent : 0), (void*)ov);
        std::string line = tmp;
        if (!ok && err != WSA_IO_PENDING)
        {
            snprintf(tmp, sizeof(tmp), " error=%d", err);
            line += tmp;
        }
        Logf("SOCK", "%s", line.c_str());
    }
    return ok;
}

static BOOL WINAPI Hook_AcceptEx(SOCKET sListen, SOCKET sAccept, PVOID outBuf,
                                 DWORD dataLen, DWORD localLen, DWORD remoteLen,
                                 LPDWORD bytesRecv, LPOVERLAPPED ov)
{
    using PFN = BOOL(WSAAPI*)(SOCKET, SOCKET, PVOID, DWORD, DWORD, DWORD, LPDWORD,
                              LPOVERLAPPED);
    auto real = (PFN)Orig(H_AcceptEx);
    HookScope hs;
    BOOL ok = real(sListen, sAccept, outBuf, dataLen, localLen, remoteLen, bytesRecv,
                   ov);
    DWORD err = ok ? 0 : GetLastError();
    if (hs.outer())
    {
        const char* suffix = "";
        if (!ok)
            suffix = (err == WSA_IO_PENDING) ? " (async)" : " (failed)";
        char tmp[208];
        snprintf(tmp, sizeof(tmp),
                 "AcceptEx%s listen=%llu accept=%llu data=%lu local=%lu remote=%lu "
                 "bytes=%lu ov=%p",
                 suffix, (unsigned long long)sListen, (unsigned long long)sAccept,
                 dataLen, localLen, remoteLen,
                 (DWORD)(ok && bytesRecv ? *bytesRecv : 0), (void*)ov);
        std::string line = tmp;
        if (!ok && err != WSA_IO_PENDING)
        {
            snprintf(tmp, sizeof(tmp), " error=%lu", err);
            line += tmp;
        }
        Logf("SOCK", "%s", line.c_str());

        AcceptExPending p{sListen, sAccept, (char*)outBuf, dataLen, localLen,
                          remoteLen, GetTickCount()};
        if (ok)
            LogAcceptExDone(p, true, (bytesRecv ? *bytesRecv : 0), 0);
        else if (err == WSA_IO_PENDING && ov && outBuf)
        {
            std::lock_guard<std::mutex> lk(g_aeMtx);
            if (g_aeOv.size() < 4096)
                g_aeOv[ov] = p;
        }
    }
    return ok;
}

static BOOL WINAPI Hook_DisconnectEx(SOCKET s, LPOVERLAPPED ov, DWORD flags,
                                     DWORD reserved)
{
    using PFN = BOOL(WSAAPI*)(SOCKET, LPOVERLAPPED, DWORD, DWORD);
    auto real = (PFN)Orig(H_DisconnectEx);
    HookScope hs;
    BOOL ok = real(s, ov, flags, reserved);
    DWORD err = ok ? 0 : GetLastError();
    if (hs.outer())
    {
        const char* suffix = "";
        if (!ok)
            suffix = (err == WSA_IO_PENDING) ? " (async)" : " (failed)";
        char tmp[176];
        snprintf(tmp, sizeof(tmp), "DisconnectEx%s fd=%llu flags=0x%08lX%s ov=%p",
                 suffix, (unsigned long long)s, flags,
                 (flags & TF_REUSE_SOCKET) ? " REUSE_SOCKET" : "", (void*)ov);
        std::string line = tmp;
        if (!ok && err != WSA_IO_PENDING)
        {
            snprintf(tmp, sizeof(tmp), " error=%lu", err);
            line += tmp;
        }
        Logf("SOCK", "%s", line.c_str());
    }
    return ok;
}

static BOOL WINAPI Hook_TransmitFile(SOCKET s, HANDLE hFile, DWORD nBytes,
                                     DWORD perSend, LPOVERLAPPED ov,
                                     LPTRANSMIT_FILE_BUFFERS tbuf, DWORD flags)
{
    using PFN = BOOL(WSAAPI*)(SOCKET, HANDLE, DWORD, DWORD, LPOVERLAPPED,
                              LPTRANSMIT_FILE_BUFFERS, DWORD);
    auto real = (PFN)Orig(H_TransmitFile);
    HookScope hs;
    BOOL ok = real(s, hFile, nBytes, perSend, ov, tbuf, flags);
    DWORD err = ok ? 0 : GetLastError();
    if (hs.outer())
    {
        const char* suffix = "";
        if (!ok)
            suffix = (err == WSA_IO_PENDING) ? " (async)" : " (failed)";
        char path[320] = "";
        DWORD nr = hFile ? GetFinalPathNameByHandleA(hFile, path, sizeof(path),
                                                     FILE_NAME_NORMALIZED)
                         : 0;
        if (nr && nr < sizeof(path))
        {
            if (strncmp(path, "\\\\?\\", 4) == 0)
                memmove(path, path + 4, strlen(path + 4) + 1);
        }
        else
            snprintf(path, sizeof(path), "%p", (void*)hFile);
        DWORD total = nBytes;
        if (total == 0 && hFile)
        {
            LARGE_INTEGER sz{};
            if (GetFileSizeEx(hFile, &sz) && sz.QuadPart > 0 && sz.QuadPart < 1LL << 31)
                total = (DWORD)sz.QuadPart;
        }
        char tmp[544];
        snprintf(tmp, sizeof(tmp),
                 "TransmitFile%s fd=%llu file=%s bytes=%lu perSend=%lu flags=0x%08lX "
                 "ov=%p buf=%p",
                 suffix, (unsigned long long)s, path, total, perSend, flags, (void*)ov,
                 (void*)tbuf);
        std::string line = tmp;
        if (!ok && err != WSA_IO_PENDING)
        {
            snprintf(tmp, sizeof(tmp), " error=%lu", err);
            line += tmp;
        }
        Logf("SOCK", "%s", line.c_str());
    }
    return ok;
}

static const struct ExtGuid
{
    GUID guid;
    size_t spec;
    const char* name;
} kExtGuids[] = {
    {WSAID_CONNECTEX, H_ConnectEx, "ConnectEx"},
    {WSAID_ACCEPTEX, H_AcceptEx, "AcceptEx"},
    {WSAID_DISCONNECTEX, H_DisconnectEx, "DisconnectEx"},
    {WSAID_TRANSMITFILE, H_TransmitFile, "TransmitFile"},
};

static int WINAPI Hook_WSAIoctl(SOCKET s, DWORD code, void* inBuf, DWORD inLen,
                                void* outBuf, DWORD outLen, LPDWORD bytesReturned,
                                LPOVERLAPPED ov,
                                LPWSAOVERLAPPED_COMPLETION_ROUTINE cr)
{
    using PFN = int(WSAAPI*)(SOCKET, DWORD, void*, DWORD, void*, DWORD, LPDWORD,
                             LPOVERLAPPED, LPWSAOVERLAPPED_COMPLETION_ROUTINE);
    auto real = (PFN)Orig(H_WSAIoctl);
    HookScope hs;
    int extIdx = -1;
    if (code == SIO_GET_EXTENSION_FUNCTION_POINTER && inBuf && inLen >= sizeof(GUID))
    {
        for (size_t i = 0; i < sizeof(kExtGuids) / sizeof(kExtGuids[0]); ++i)
        {
            if (memcmp(inBuf, &kExtGuids[i].guid, sizeof(GUID)) == 0)
            {
                extIdx = (int)i;
                break;
            }
        }
    }
    int r = real(s, code, inBuf, inLen, outBuf, outLen, bytesReturned, ov, cr);
    if (extIdx >= 0 && r == 0 && outBuf && outLen >= sizeof(void*))
    {
        void* fn = *(void**)outBuf;
        if (fn)
        {
            if (hs.outer())
                Logf("SOCK",
                     "WSAIoctl SIO_GET_EXTENSION_FUNCTION_POINTER %s -> %p fd=%llu",
                     kExtGuids[extIdx].name, fn, (unsigned long long)s);
            RegisterExtensionHook(kExtGuids[extIdx].spec, fn);
        }
    }
    return r;
}

// ---------------------------------------------------------------------------
// Hooks: NT / Native APIs
// ---------------------------------------------------------------------------
static long NTAPI Hook_NtQuerySystemInformation(ULONG infoClass, void* info, ULONG len, ULONG* retLen)
{
    using PFN = long(NTAPI*)(ULONG, void*, ULONG, ULONG*);
    auto real = (PFN)Orig(H_NtQuerySystemInformation);
    HookScope hs;
    long st = real(infoClass, info, len, retLen);
    if (hs.outer())
    {
        Logf("NT", "NtQuerySystemInformation class=%u len=%u => 0x%08lX (retLen=%u)",
             infoClass, len, st, retLen ? *retLen : 0);
    }
    return st;
}

static long NTAPI Hook_NtQueryInformationProcess(HANDLE hProcess, ULONG infoClass, void* info, ULONG len, ULONG* retLen)
{
    using PFN = long(NTAPI*)(HANDLE, ULONG, void*, ULONG, ULONG*);
    auto real = (PFN)Orig(H_NtQueryInformationProcess);
    HookScope hs;
    long st = real(hProcess, infoClass, info, len, retLen);
    if (hs.outer())
    {
        Logf("NT", "NtQueryInformationProcess hProcess=%p class=%u len=%u => 0x%08lX (retLen=%u)",
             hProcess, infoClass, len, st, retLen ? *retLen : 0);
    }
    return st;
}

static long NTAPI Hook_NtSetInformationProcess(HANDLE hProcess, ULONG infoClass, void* info, ULONG len)
{
    using PFN = long(NTAPI*)(HANDLE, ULONG, void*, ULONG);
    auto real = (PFN)Orig(H_NtSetInformationProcess);
    HookScope hs;
    long st = real(hProcess, infoClass, info, len);
    if (hs.outer())
    {
        Logf("NT", "NtSetInformationProcess hProcess=%p class=%u len=%u => 0x%08lX",
             hProcess, infoClass, len, st);
    }
    return st;
}

static long NTAPI Hook_NtQueryInformationThread(HANDLE hThread, ULONG infoClass, void* info, ULONG len, ULONG* retLen)
{
    using PFN = long(NTAPI*)(HANDLE, ULONG, void*, ULONG, ULONG*);
    auto real = (PFN)Orig(H_NtQueryInformationThread);
    HookScope hs;
    long st = real(hThread, infoClass, info, len, retLen);
    if (hs.outer())
    {
        Logf("NT", "NtQueryInformationThread hThread=%p class=%u len=%u => 0x%08lX (retLen=%u)",
             hThread, infoClass, len, st, retLen ? *retLen : 0);
    }
    return st;
}

static long NTAPI Hook_NtDuplicateObject(HANDLE srcProc, HANDLE srcH, HANDLE dstProc, HANDLE* dstH,
                                         DWORD access, ULONG attr, ULONG opt)
{
    using PFN = long(NTAPI*)(HANDLE, HANDLE, HANDLE, HANDLE*, DWORD, ULONG, ULONG);
    auto real = (PFN)Orig(H_NtDuplicateObject);
    HookScope hs;
    long st = real(srcProc, srcH, dstProc, dstH, access, attr, opt);
    if (hs.outer())
    {
        Logf("NT", "NtDuplicateObject srcProc=%p srcH=%p dstProc=%p opt=0x%lX => 0x%08lX (dstH=%p)",
             srcProc, srcH, dstProc, opt, st, (dstH && st >= 0) ? *dstH : nullptr);
    }
    return st;
}

static long NTAPI Hook_NtQueryObject(HANDLE handle, ULONG infoClass, void* info, ULONG len, ULONG* retLen)
{
    using PFN = long(NTAPI*)(HANDLE, ULONG, void*, ULONG, ULONG*);
    auto real = (PFN)Orig(H_NtQueryObject);
    HookScope hs;
    long st = real(handle, infoClass, info, len, retLen);
    if (hs.outer())
    {
        Logf("NT", "NtQueryObject handle=%p class=%u len=%u => 0x%08lX (retLen=%u)",
             handle, infoClass, len, st, retLen ? *retLen : 0);
    }
    return st;
}

static long NTAPI Hook_NtQuerySection(HANDLE hSection, ULONG infoClass, void* info, SIZE_T len, SIZE_T* retLen)
{
    using PFN = long(NTAPI*)(HANDLE, ULONG, void*, SIZE_T, SIZE_T*);
    auto real = (PFN)Orig(H_NtQuerySection);
    HookScope hs;
    long st = real(hSection, infoClass, info, len, retLen);
    if (hs.outer())
    {
        Logf("NT", "NtQuerySection hSection=%p class=%u len=%llu => 0x%08lX",
             hSection, infoClass, (unsigned long long)len, st);
    }
    return st;
}

static long NTAPI Hook_NtQueryVirtualMemory(HANDLE hProcess, void* addr, ULONG infoClass, void* info, SIZE_T len, SIZE_T* retLen)
{
    using PFN = long(NTAPI*)(HANDLE, void*, ULONG, void*, SIZE_T, SIZE_T*);
    auto real = (PFN)Orig(H_NtQueryVirtualMemory);
    HookScope hs;
    long st = real(hProcess, addr, infoClass, info, len, retLen);
    if (hs.outer())
    {
        Logf("NT", "NtQueryVirtualMemory hProcess=%p addr=%p class=%u len=%llu => 0x%08lX",
             hProcess, addr, infoClass, (unsigned long long)len, st);
    }
    return st;
}

static long NTAPI Hook_NtLockVirtualMemory(HANDLE hProcess, void** base, SIZE_T* size, ULONG mapType)
{
    using PFN = long(NTAPI*)(HANDLE, void**, SIZE_T*, ULONG);
    auto real = (PFN)Orig(H_NtLockVirtualMemory);
    HookScope hs;
    void* inBase = (base && *base) ? *base : nullptr;
    SIZE_T inSize = (size && *size) ? *size : 0;
    long st = real(hProcess, base, size, mapType);
    if (hs.outer())
    {
        Logf("NT", "NtLockVirtualMemory hProcess=%p base=%p size=%llu mapType=0x%lX => 0x%08lX",
             hProcess, inBase, (unsigned long long)inSize, mapType, st);
    }
    return st;
}

static long NTAPI Hook_NtCreateThreadEx(HANDLE* hThread, DWORD access, void* objAttr, HANDLE hProcess,
                                        void* start, void* arg, ULONG flags, ULONG_PTR zeroBits,
                                        SIZE_T stackSize, SIZE_T maxStack, void* attrList)
{
    using PFN = long(NTAPI*)(HANDLE*, DWORD, void*, HANDLE, void*, void*, ULONG, ULONG_PTR, SIZE_T, SIZE_T, void*);
    auto real = (PFN)Orig(H_NtCreateThreadEx);
    HookScope hs;
    long st = real(hThread, access, objAttr, hProcess, start, arg, flags, zeroBits, stackSize, maxStack, attrList);
    if (hs.outer())
    {
        Logf("NT", "NtCreateThreadEx hProcess=%p start=%p arg=%p flags=0x%lX => 0x%08lX (hThread=%p)",
             hProcess, start, arg, flags, st, (hThread && st >= 0) ? *hThread : nullptr);
    }
    return st;
}

static long NTAPI Hook_NtSuspendProcess(HANDLE hProcess)
{
    using PFN = long(NTAPI*)(HANDLE);
    auto real = (PFN)Orig(H_NtSuspendProcess);
    HookScope hs;
    long st = real(hProcess);
    if (hs.outer())
    {
        Logf("NT", "NtSuspendProcess hProcess=%p => 0x%08lX", hProcess, st);
    }
    return st;
}

static long NTAPI Hook_NtResumeProcess(HANDLE hProcess)
{
    using PFN = long(NTAPI*)(HANDLE);
    auto real = (PFN)Orig(H_NtResumeProcess);
    HookScope hs;
    long st = real(hProcess);
    if (hs.outer())
    {
        Logf("NT", "NtResumeProcess hProcess=%p => 0x%08lX", hProcess, st);
    }
    return st;
}

static long NTAPI Hook_NtLoadDriver(Us* serviceName)
{
    using PFN = long(NTAPI*)(Us*);
    auto real = (PFN)Orig(H_NtLoadDriver);
    HookScope hs;
    long st = real(serviceName);
    if (hs.outer())
    {
        std::string s;
        if (serviceName && serviceName->Buffer && serviceName->Length)
            s = San(std::wstring(serviceName->Buffer, serviceName->Length / sizeof(wchar_t)));
        Logf("NT", "NtLoadDriver service=\"%s\" => 0x%08lX", s.c_str(), st);
    }
    return st;
}

static long NTAPI Hook_NtUnloadDriver(Us* serviceName)
{
    using PFN = long(NTAPI*)(Us*);
    auto real = (PFN)Orig(H_NtUnloadDriver);
    HookScope hs;
    long st = real(serviceName);
    if (hs.outer())
    {
        std::string s;
        if (serviceName && serviceName->Buffer && serviceName->Length)
            s = San(std::wstring(serviceName->Buffer, serviceName->Length / sizeof(wchar_t)));
        Logf("NT", "NtUnloadDriver service=\"%s\" => 0x%08lX", s.c_str(), st);
    }
    return st;
}

static long NTAPI Hook_NtOpenEvent(HANDLE* hEvent, DWORD access, void* objAttr)
{
    using PFN = long(NTAPI*)(HANDLE*, DWORD, void*);
    auto real = (PFN)Orig(H_NtOpenEvent);
    HookScope hs;
    long st = real(hEvent, access, objAttr);
    if (hs.outer())
    {
        Logf("NT", "NtOpenEvent access=0x%lX => 0x%08lX (hEvent=%p)",
             access, st, (hEvent && st >= 0) ? *hEvent : nullptr);
    }
    return st;
}

static long NTAPI Hook_NtCreateEvent(HANDLE* hEvent, DWORD access, void* objAttr, ULONG eventType, BOOLEAN initialState)
{
    using PFN = long(NTAPI*)(HANDLE*, DWORD, void*, ULONG, BOOLEAN);
    auto real = (PFN)Orig(H_NtCreateEvent);
    HookScope hs;
    long st = real(hEvent, access, objAttr, eventType, initialState);
    if (hs.outer())
    {
        Logf("NT", "NtCreateEvent type=%u init=%u => 0x%08lX (hEvent=%p)",
             eventType, (unsigned)initialState, st, (hEvent && st >= 0) ? *hEvent : nullptr);
    }
    return st;
}

static long NTAPI Hook_NtQueueApcThread(HANDLE hThread, void* routine, void* arg1, void* arg2, void* arg3)
{
    using PFN = long(NTAPI*)(HANDLE, void*, void*, void*, void*);
    auto real = (PFN)Orig(H_NtQueueApcThread);
    HookScope hs;
    long st = real(hThread, routine, arg1, arg2, arg3);
    if (hs.outer())
    {
        Logf("NT", "NtQueueApcThread hThread=%p routine=%p arg1=%p => 0x%08lX",
             hThread, routine, arg1, st);
    }
    return st;
}

static long NTAPI Hook_RtlQueueApcWow64Thread(HANDLE hThread, void* routine, void* arg1, void* arg2, void* arg3)
{
    using PFN = long(NTAPI*)(HANDLE, void*, void*, void*, void*);
    auto real = (PFN)Orig(H_RtlQueueApcWow64Thread);
    HookScope hs;
    long st = real(hThread, routine, arg1, arg2, arg3);
    if (hs.outer())
    {
        Logf("NT", "RtlQueueApcWow64Thread hThread=%p routine=%p arg1=%p => 0x%08lX",
             hThread, routine, arg1, st);
    }
    return st;
}

static long NTAPI Hook_NtWow64QueryInformationProcess64(HANDLE hProcess, ULONG infoClass, void* info, ULONG len, ULONG* retLen)
{
    using PFN = long(NTAPI*)(HANDLE, ULONG, void*, ULONG, ULONG*);
    auto real = (PFN)Orig(H_NtWow64QueryInformationProcess64);
    HookScope hs;
    long st = real(hProcess, infoClass, info, len, retLen);
    if (hs.outer())
    {
        Logf("NT", "NtWow64QueryInformationProcess64 hProcess=%p class=%u len=%u => 0x%08lX (retLen=%u)",
             hProcess, infoClass, len, st, retLen ? *retLen : 0);
    }
    return st;
}

static long NTAPI Hook_NtWow64ReadVirtualMemory64(HANDLE hProcess, unsigned __int64 addr, void* buf, unsigned __int64 len, unsigned __int64* retLen)
{
    using PFN = long(NTAPI*)(HANDLE, unsigned __int64, void*, unsigned __int64, unsigned __int64*);
    auto real = (PFN)Orig(H_NtWow64ReadVirtualMemory64);
    HookScope hs;
    long st = real(hProcess, addr, buf, len, retLen);
    if (hs.outer())
    {
        Logf("NT", "NtWow64ReadVirtualMemory64 hProcess=%p addr=0x%I64X len=%I64u => 0x%08lX",
             hProcess, addr, len, st);
    }
    return st;
}

static long NTAPI Hook_NtWow64WriteVirtualMemory64(HANDLE hProcess, unsigned __int64 addr, void* buf, unsigned __int64 len, unsigned __int64* retLen)
{
    using PFN = long(NTAPI*)(HANDLE, unsigned __int64, void*, unsigned __int64, unsigned __int64*);
    auto real = (PFN)Orig(H_NtWow64WriteVirtualMemory64);
    HookScope hs;
    long st = real(hProcess, addr, buf, len, retLen);
    if (hs.outer())
    {
        Logf("NT", "NtWow64WriteVirtualMemory64 hProcess=%p addr=0x%I64X len=%I64u => 0x%08lX",
             hProcess, addr, len, st);
    }
    return st;
}

static long NTAPI Hook_RtlAdjustPrivilege(ULONG priv, BOOLEAN enable, BOOLEAN curThread, BOOLEAN* enabled)
{
    using PFN = long(NTAPI*)(ULONG, BOOLEAN, BOOLEAN, BOOLEAN*);
    auto real = (PFN)Orig(H_RtlAdjustPrivilege);
    HookScope hs;
    long st = real(priv, enable, curThread, enabled);
    if (hs.outer())
    {
        Logf("NT", "RtlAdjustPrivilege priv=%u enable=%u curThread=%u => 0x%08lX (prev=%u)",
             priv, (unsigned)enable, (unsigned)curThread, st, enabled ? (unsigned)*enabled : 0);
    }
    return st;
}

static long NTAPI Hook_RtlGetVersion(OSVERSIONINFOW* vi)
{
    using PFN = long(NTAPI*)(OSVERSIONINFOW*);
    auto real = (PFN)Orig(H_RtlGetVersion);
    HookScope hs;
    long st = real(vi);
    if (hs.outer())
    {
        Logf("NT", "RtlGetVersion => %lu.%lu (build %lu)",
             vi ? vi->dwMajorVersion : 0, vi ? vi->dwMinorVersion : 0, vi ? vi->dwBuildNumber : 0);
    }
    return st;
}

static long NTAPI Hook_NtAllocateVirtualMemory(HANDLE hProcess, void** addr, ULONG_PTR zeroBits, SIZE_T* size, ULONG type, ULONG prot)
{
    using PFN = long(NTAPI*)(HANDLE, void**, ULONG_PTR, SIZE_T*, ULONG, ULONG);
    auto real = (PFN)Orig(H_NtAllocateVirtualMemory);
    HookScope hs;
    void* inAddr = (addr && *addr) ? *addr : nullptr;
    SIZE_T inSize = (size && *size) ? *size : 0;
    long st = real(hProcess, addr, zeroBits, size, type, prot);
    if (hs.outer())
    {
        Logf("MEM", "NtAllocateVirtualMemory hProcess=%p req=%p size=%llu type=0x%lX prot=0x%lX => 0x%08lX (base=%p allocSize=%llu)",
             hProcess, inAddr, (unsigned long long)inSize, type, prot, st,
             (addr && st >= 0) ? *addr : nullptr, (size && st >= 0) ? (unsigned long long)*size : 0);
    }
    return st;
}

static long NTAPI Hook_NtFreeVirtualMemory(HANDLE hProcess, void** addr, SIZE_T* size, ULONG freeType)
{
    using PFN = long(NTAPI*)(HANDLE, void**, SIZE_T*, ULONG);
    auto real = (PFN)Orig(H_NtFreeVirtualMemory);
    HookScope hs;
    void* inAddr = (addr && *addr) ? *addr : nullptr;
    SIZE_T inSize = (size && *size) ? *size : 0;
    long st = real(hProcess, addr, size, freeType);
    if (hs.outer())
    {
        Logf("MEM", "NtFreeVirtualMemory hProcess=%p base=%p size=%llu type=0x%lX => 0x%08lX",
             hProcess, inAddr, (unsigned long long)inSize, freeType, st);
    }
    return st;
}

static long NTAPI Hook_NtProtectVirtualMemory(HANDLE hProcess, void** addr, SIZE_T* size, ULONG newProt, ULONG* oldProt)
{
    using PFN = long(NTAPI*)(HANDLE, void**, SIZE_T*, ULONG, ULONG*);
    auto real = (PFN)Orig(H_NtProtectVirtualMemory);
    HookScope hs;
    void* inAddr = (addr && *addr) ? *addr : nullptr;
    SIZE_T inSize = (size && *size) ? *size : 0;
    long st = real(hProcess, addr, size, newProt, oldProt);
    if (hs.outer())
    {
        Logf("MEM", "NtProtectVirtualMemory hProcess=%p base=%p size=%llu newProt=0x%lX => 0x%08lX (oldProt=0x%lX)",
             hProcess, inAddr, (unsigned long long)inSize, newProt, st, oldProt ? *oldProt : 0);
    }
    return st;
}

static long NTAPI Hook_NtReadVirtualMemory(HANDLE hProcess, void* addr, void* buf, SIZE_T len, SIZE_T* retLen)
{
    using PFN = long(NTAPI*)(HANDLE, void*, void*, SIZE_T, SIZE_T*);
    auto real = (PFN)Orig(H_NtReadVirtualMemory);
    HookScope hs;
    long st = real(hProcess, addr, buf, len, retLen);
    if (hs.outer())
    {
        Logf("MEM", "NtReadVirtualMemory hProcess=%p addr=%p len=%llu => 0x%08lX (read=%llu)",
             hProcess, addr, (unsigned long long)len, st, retLen ? (unsigned long long)*retLen : 0);
    }
    return st;
}

static long NTAPI Hook_NtWriteVirtualMemory(HANDLE hProcess, void* addr, void* buf, SIZE_T len, SIZE_T* retLen)
{
    using PFN = long(NTAPI*)(HANDLE, void*, void*, SIZE_T, SIZE_T*);
    auto real = (PFN)Orig(H_NtWriteVirtualMemory);
    HookScope hs;
    long st = real(hProcess, addr, buf, len, retLen);
    if (hs.outer())
    {
        Logf("MEM", "NtWriteVirtualMemory hProcess=%p addr=%p len=%llu => 0x%08lX (written=%llu)",
             hProcess, addr, (unsigned long long)len, st, retLen ? (unsigned long long)*retLen : 0);
    }
    return st;
}

static long NTAPI Hook_NtTerminateProcess(HANDLE hProcess, long status)
{
    using PFN = long(NTAPI*)(HANDLE, long);
    auto real = (PFN)Orig(H_NtTerminateProcess);
    HookScope hs;
    if (hs.outer())
    {
        Logf("PROC", "NtTerminateProcess hProcess=%p status=0x%08lX", hProcess, status);
    }
    return real(hProcess, status);
}

static long NTAPI Hook_NtOpenProcess(HANDLE* hProcess, DWORD access, void* objAttr, ClientIdX* cid)
{
    using PFN = long(NTAPI*)(HANDLE*, DWORD, void*, ClientIdX*);
    auto real = (PFN)Orig(H_NtOpenProcess);
    HookScope hs;
    long st = real(hProcess, access, objAttr, cid);
    if (hs.outer())
    {
        DWORD pid = cid ? (DWORD)(ULONG_PTR)cid->UniqueProcess : 0;
        Logf("PROC", "NtOpenProcess pid=%lu access=0x%lX => 0x%08lX (hProcess=%p)",
             pid, access, st, (hProcess && st >= 0) ? *hProcess : nullptr);
    }
    return st;
}

static long NTAPI Hook_NtOpenThread(HANDLE* hThread, DWORD access, void* objAttr, ClientIdX* cid)
{
    using PFN = long(NTAPI*)(HANDLE*, DWORD, void*, ClientIdX*);
    auto real = (PFN)Orig(H_NtOpenThread);
    HookScope hs;
    long st = real(hThread, access, objAttr, cid);
    if (hs.outer())
    {
        DWORD tid = cid ? (DWORD)(ULONG_PTR)cid->UniqueThread : 0;
        Logf("THRD", "NtOpenThread tid=%lu access=0x%lX => 0x%08lX (hThread=%p)",
             tid, access, st, (hThread && st >= 0) ? *hThread : nullptr);
    }
    return st;
}

// ---------------------------------------------------------------------------
// Hooks: Process, Thread, Memory APIs (Kernel32)
// ---------------------------------------------------------------------------
static BOOL WINAPI Hook_Wow64GetThreadContext(HANDLE hThread, void* ctx)
{
    using PFN = BOOL(WINAPI*)(HANDLE, void*);
    auto real = (PFN)Orig(H_Wow64GetThreadContext);
    HookScope hs;
    DWORD flags = ctx ? *(DWORD*)ctx : 0;
    BOOL ok = real(hThread, ctx);
    DWORD err = GetLastError();
    if (hs.outer())
    {
        Logf("THRD", "Wow64GetThreadContext hThread=%p flags=0x%lX => %s",
             hThread, flags, ok ? "OK" : "failed");
    }
    SetLastError(err);
    return ok;
}

static BOOL WINAPI Hook_Wow64SetThreadContext(HANDLE hThread, const void* ctx)
{
    using PFN = BOOL(WINAPI*)(HANDLE, const void*);
    auto real = (PFN)Orig(H_Wow64SetThreadContext);
    HookScope hs;
    DWORD flags = ctx ? *(const DWORD*)ctx : 0;
    BOOL ok = real(hThread, ctx);
    DWORD err = GetLastError();
    if (hs.outer())
    {
        Logf("THRD", "Wow64SetThreadContext hThread=%p flags=0x%lX => %s",
             hThread, flags, ok ? "OK" : "failed");
    }
    SetLastError(err);
    return ok;
}

static DWORD WINAPI Hook_Wow64SuspendThread(HANDLE hThread)
{
    using PFN = DWORD(WINAPI*)(HANDLE);
    auto real = (PFN)Orig(H_Wow64SuspendThread);
    HookScope hs;
    DWORD ret = real(hThread);
    DWORD err = GetLastError();
    if (hs.outer())
    {
        Logf("THRD", "Wow64SuspendThread hThread=%p => prevCount=%lu", hThread, ret);
    }
    SetLastError(err);
    return ret;
}

static BOOL WINAPI Hook_GetProcessDEPPolicy(HANDLE hProcess, LPDWORD flags, PBOOL perm)
{
    using PFN = BOOL(WINAPI*)(HANDLE, LPDWORD, PBOOL);
    auto real = (PFN)Orig(H_GetProcessDEPPolicy);
    HookScope hs;
    BOOL ok = real(hProcess, flags, perm);
    DWORD err = GetLastError();
    if (hs.outer())
    {
        Logf("PROC", "GetProcessDEPPolicy hProcess=%p => %s (flags=0x%lX perm=%d)",
             hProcess, ok ? "OK" : "failed", flags ? *flags : 0, perm ? (int)*perm : 0);
    }
    SetLastError(err);
    return ok;
}

static BOOL WINAPI Hook_QueryFullProcessImageNameW(HANDLE hProcess, DWORD flags, LPWSTR name, PDWORD size)
{
    using PFN = BOOL(WINAPI*)(HANDLE, DWORD, LPWSTR, PDWORD);
    auto real = (PFN)Orig(H_QueryFullProcessImageNameW);
    HookScope hs;
    BOOL ok = real(hProcess, flags, name, size);
    DWORD err = GetLastError();
    if (hs.outer())
    {
        std::string s;
        if (ok && name && size && *size)
            s = San(std::wstring(name, *size));
        Logf("PROC", "QueryFullProcessImageNameW hProcess=%p => %s (\"%s\")",
             hProcess, ok ? "OK" : "failed", s.c_str());
    }
    SetLastError(err);
    return ok;
}

static DWORD WINAPI Hook_GetThreadId(HANDLE hThread)
{
    using PFN = DWORD(WINAPI*)(HANDLE);
    auto real = (PFN)Orig(H_GetThreadId);
    HookScope hs;
    DWORD tid = real(hThread);
    DWORD err = GetLastError();
    if (hs.outer())
    {
        Logf("THRD", "GetThreadId hThread=%p => tid=%lu", hThread, tid);
    }
    SetLastError(err);
    return tid;
}

static LPVOID WINAPI Hook_VirtualAlloc(LPVOID addr, SIZE_T size, DWORD type, DWORD prot)
{
    using PFN = LPVOID(WINAPI*)(LPVOID, SIZE_T, DWORD, DWORD);
    auto real = (PFN)Orig(H_VirtualAlloc);
    HookScope hs;
    LPVOID ret = real(addr, size, type, prot);
    DWORD err = GetLastError();
    if (hs.outer())
    {
        Logf("MEM", "VirtualAlloc addr=%p size=%llu type=0x%lX prot=0x%lX => %p",
             addr, (unsigned long long)size, type, prot, ret);
    }
    SetLastError(err);
    return ret;
}

static LPVOID WINAPI Hook_VirtualAllocEx(HANDLE hProcess, LPVOID addr, SIZE_T size, DWORD type, DWORD prot)
{
    using PFN = LPVOID(WINAPI*)(HANDLE, LPVOID, SIZE_T, DWORD, DWORD);
    auto real = (PFN)Orig(H_VirtualAllocEx);
    HookScope hs;
    LPVOID ret = real(hProcess, addr, size, type, prot);
    DWORD err = GetLastError();
    if (hs.outer())
    {
        Logf("MEM", "VirtualAllocEx hProcess=%p addr=%p size=%llu type=0x%lX prot=0x%lX => %p",
             hProcess, addr, (unsigned long long)size, type, prot, ret);
    }
    SetLastError(err);
    return ret;
}

static BOOL WINAPI Hook_VirtualProtect(LPVOID addr, SIZE_T size, DWORD newProt, PDWORD oldProt)
{
    using PFN = BOOL(WINAPI*)(LPVOID, SIZE_T, DWORD, PDWORD);
    auto real = (PFN)Orig(H_VirtualProtect);
    HookScope hs;
    BOOL ok = real(addr, size, newProt, oldProt);
    DWORD err = GetLastError();
    if (hs.outer())
    {
        Logf("MEM", "VirtualProtect addr=%p size=%llu newProt=0x%lX => %s (oldProt=0x%lX)",
             addr, (unsigned long long)size, newProt, ok ? "OK" : "failed", oldProt ? *oldProt : 0);
    }
    SetLastError(err);
    return ok;
}

static BOOL WINAPI Hook_VirtualProtectEx(HANDLE hProcess, LPVOID addr, SIZE_T size, DWORD newProt, PDWORD oldProt)
{
    using PFN = BOOL(WINAPI*)(HANDLE, LPVOID, SIZE_T, DWORD, PDWORD);
    auto real = (PFN)Orig(H_VirtualProtectEx);
    HookScope hs;
    BOOL ok = real(hProcess, addr, size, newProt, oldProt);
    DWORD err = GetLastError();
    if (hs.outer())
    {
        Logf("MEM", "VirtualProtectEx hProcess=%p addr=%p size=%llu newProt=0x%lX => %s (oldProt=0x%lX)",
             hProcess, addr, (unsigned long long)size, newProt, ok ? "OK" : "failed", oldProt ? *oldProt : 0);
    }
    SetLastError(err);
    return ok;
}

static BOOL WINAPI Hook_WriteProcessMemory(HANDLE hProcess, LPVOID addr, LPCVOID buf, SIZE_T size, SIZE_T* written)
{
    using PFN = BOOL(WINAPI*)(HANDLE, LPVOID, LPCVOID, SIZE_T, SIZE_T*);
    auto real = (PFN)Orig(H_WriteProcessMemory);
    HookScope hs;
    BOOL ok = real(hProcess, addr, buf, size, written);
    DWORD err = GetLastError();
    if (hs.outer())
    {
        Logf("MEM", "WriteProcessMemory hProcess=%p addr=%p size=%llu => %s (written=%llu)",
             hProcess, addr, (unsigned long long)size, ok ? "OK" : "failed",
             written ? (unsigned long long)*written : (ok ? (unsigned long long)size : 0));
    }
    SetLastError(err);
    return ok;
}

static BOOL WINAPI Hook_ReadProcessMemory(HANDLE hProcess, LPCVOID addr, LPVOID buf, SIZE_T size, SIZE_T* read)
{
    using PFN = BOOL(WINAPI*)(HANDLE, LPCVOID, LPVOID, SIZE_T, SIZE_T*);
    auto real = (PFN)Orig(H_ReadProcessMemory);
    HookScope hs;
    BOOL ok = real(hProcess, addr, buf, size, read);
    DWORD err = GetLastError();
    if (hs.outer())
    {
        Logf("MEM", "ReadProcessMemory hProcess=%p addr=%p size=%llu => %s (read=%llu)",
             hProcess, addr, (unsigned long long)size, ok ? "OK" : "failed",
             read ? (unsigned long long)*read : (ok ? (unsigned long long)size : 0));
    }
    SetLastError(err);
    return ok;
}

static HANDLE WINAPI Hook_OpenProcess(DWORD access, BOOL inherit, DWORD pid)
{
    using PFN = HANDLE(WINAPI*)(DWORD, BOOL, DWORD);
    auto real = (PFN)Orig(H_OpenProcess);
    HookScope hs;
    HANDLE ret = real(access, inherit, pid);
    DWORD err = GetLastError();
    if (hs.outer())
    {
        Logf("PROC", "OpenProcess pid=%lu access=0x%lX => %p", pid, access, ret);
    }
    SetLastError(err);
    return ret;
}

static HANDLE WINAPI Hook_OpenThread(DWORD access, BOOL inherit, DWORD tid)
{
    using PFN = HANDLE(WINAPI*)(DWORD, BOOL, DWORD);
    auto real = (PFN)Orig(H_OpenThread);
    HookScope hs;
    HANDLE ret = real(access, inherit, tid);
    DWORD err = GetLastError();
    if (hs.outer())
    {
        Logf("THRD", "OpenThread tid=%lu access=0x%lX => %p", tid, access, ret);
    }
    SetLastError(err);
    return ret;
}

static HANDLE WINAPI Hook_CreateThread(LPSECURITY_ATTRIBUTES attr, SIZE_T stack, LPTHREAD_START_ROUTINE start,
                                       LPVOID param, DWORD flags, LPDWORD tid)
{
    using PFN = HANDLE(WINAPI*)(LPSECURITY_ATTRIBUTES, SIZE_T, LPTHREAD_START_ROUTINE, LPVOID, DWORD, LPDWORD);
    auto real = (PFN)Orig(H_CreateThread);
    HookScope hs;
    HANDLE ret = real(attr, stack, start, param, flags, tid);
    DWORD err = GetLastError();
    if (hs.outer())
    {
        Logf("THRD", "CreateThread start=%p param=%p flags=0x%lX => %p (tid=%lu)",
             start, param, flags, ret, (ret && tid) ? *tid : 0);
    }
    SetLastError(err);
    return ret;
}

static HANDLE WINAPI Hook_CreateRemoteThread(HANDLE hProcess, LPSECURITY_ATTRIBUTES attr, SIZE_T stack,
                                             LPTHREAD_START_ROUTINE start, LPVOID param, DWORD flags, LPDWORD tid)
{
    using PFN = HANDLE(WINAPI*)(HANDLE, LPSECURITY_ATTRIBUTES, SIZE_T, LPTHREAD_START_ROUTINE, LPVOID, DWORD, LPDWORD);
    auto real = (PFN)Orig(H_CreateRemoteThread);
    HookScope hs;
    HANDLE ret = real(hProcess, attr, stack, start, param, flags, tid);
    DWORD err = GetLastError();
    if (hs.outer())
    {
        Logf("THRD", "CreateRemoteThread hProcess=%p start=%p param=%p flags=0x%lX => %p (tid=%lu)",
             hProcess, start, param, flags, ret, (ret && tid) ? *tid : 0);
    }
    SetLastError(err);
    return ret;
}

static DWORD WINAPI Hook_SuspendThread(HANDLE hThread)
{
    using PFN = DWORD(WINAPI*)(HANDLE);
    auto real = (PFN)Orig(H_SuspendThread);
    HookScope hs;
    DWORD ret = real(hThread);
    DWORD err = GetLastError();
    if (hs.outer())
    {
        Logf("THRD", "SuspendThread hThread=%p => prevCount=%lu", hThread, ret);
    }
    SetLastError(err);
    return ret;
}

static DWORD WINAPI Hook_ResumeThread(HANDLE hThread)
{
    using PFN = DWORD(WINAPI*)(HANDLE);
    auto real = (PFN)Orig(H_ResumeThread);
    HookScope hs;
    DWORD ret = real(hThread);
    DWORD err = GetLastError();
    if (hs.outer())
    {
        Logf("THRD", "ResumeThread hThread=%p => prevCount=%lu", hThread, ret);
    }
    SetLastError(err);
    return ret;
}

static DWORD WINAPI Hook_QueueUserAPC(PAPCFUNC pfn, HANDLE hThread, ULONG_PTR data)
{
    using PFN = DWORD(WINAPI*)(PAPCFUNC, HANDLE, ULONG_PTR);
    auto real = (PFN)Orig(H_QueueUserAPC);
    HookScope hs;
    DWORD ret = real(pfn, hThread, data);
    DWORD err = GetLastError();
    if (hs.outer())
    {
        Logf("THRD", "QueueUserAPC routine=%p hThread=%p data=%p => %lu", pfn, hThread, (void*)data, ret);
    }
    SetLastError(err);
    return ret;
}

static BOOLEAN NTAPI Hook_SystemFunction036(PVOID buf, ULONG len)
{
    using PFN = BOOLEAN(NTAPI*)(PVOID, ULONG);
    auto real = (PFN)Orig(H_SystemFunction036);
    HookScope hs;
    BOOLEAN ok = real(buf, len);
    if (hs.outer())
    {
        Logf("CRYP", "SystemFunction036 (RtlGenRandom) len=%u => %s", len, ok ? "OK" : "failed");
    }
    return ok;
}

// ---------------------------------------------------------------------------
// Tabela final
// ---------------------------------------------------------------------------
ApiSpec g_specs[] = {
#define X(id, dll, fn) { dll, fn, (void*)&Hook_##id, nullptr },
    HOOKS(X)
#undef X
};

const size_t g_specCount = sizeof(g_specs) / sizeof(g_specs[0]);
