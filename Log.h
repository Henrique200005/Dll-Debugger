#pragma once

#include <string>
#include <cstdarg>

namespace Log
{
    void Init();
    void Close();

    std::wstring FilePath();
    std::string Narrow(const std::wstring& s);

    void Writef(const char* category, const char* fmt, ...);
    void VWritef(const char* category, const char* fmt, va_list ap);
}
