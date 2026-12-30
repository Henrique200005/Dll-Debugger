# DllDebugger

DLL de monitorização e diagnóstico em tempo real para processos Windows (`x64` e `Win32`). Quando injetada num processo-alvo, interceta chamadas de API relevantes (rede, DNS, carregamento de DLLs, criação de processos e chamadas NT) e regista os argumentos, flags, payloads e resultados numa consola e num ficheiro de log.

---

## Funcionalidades Principais

- **Múltiplos mecanismos de hooking:**
  - **IAT Hooking** nos módulos já carregados e em novos módulos carregados dinamicamente.
  - **Resolução dinâmica** via `GetProcAddress` e `LdrGetProcedureAddress`, redirecionando ponteiros resolvidos em runtime para os hooks.
  - **Inline Hooking** com *trampoline* e *relay* (útil quando o processo usa protetores que reconstroem imports ou resolvem endereços diretamente).
  - **Extensões `mswsock` e IOCP** descobertas em runtime via `WSAIoctl` (`ConnectEx`, `AcceptEx`, `DisconnectEx`, `TransmitFile`) e conclusões assíncronas (`GetQueuedCompletionStatus` / `GetQueuedCompletionStatusEx`).
- **Proteção contra ejeção prematura:** A DLL fixa-se em memória com `GET_MODULE_HANDLE_EX_FLAG_PIN` até o processo terminar, evitando crashes caso um injetor tente descarregá-la com hooks ativos.
- **Logging em tempo real (thread-safe):**
  - Abre/anexa automaticamente uma consola (`DllDebugger - activity monitor`).
  - Grava simultaneamente num ficheiro `<executavel>_calls_<YYYYMMDD_HHMMSS>_<PID>.txt` na pasta do executável alvo (ou em `%TEMP%`, caso não tenha permissão de escrita).

---

## APIs Monitoradas

- **Kernel32 / Ntdll (Módulos e Processos):**
  `LoadLibraryA/W`, `LoadLibraryExA/W`, `LdrLoadDll`, `GetProcAddress`, `LdrGetProcedureAddress`, `CreateProcessA/W`, `ShellExecuteA/W`
- **WinINet:**
  `InternetOpenA/W`, `InternetConnectA/W`, `HttpOpenRequestA/W`, `HttpSendRequestA/W`, `HttpSendRequestExA/W`, `InternetOpenUrlA/W`, `HttpQueryInfoA/W`, `HttpAddRequestHeadersA/W`, `InternetSetOptionA/W`, `InternetReadFile`, `InternetReadFileExA/W`, `InternetWriteFile`, `InternetCloseHandle`
- **WinHTTP:**
  `WinHttpOpen`, `WinHttpConnect`, `WinHttpOpenRequest`, `WinHttpSendRequest`, `WinHttpQueryHeaders`, `WinHttpAddRequestHeaders`, `WinHttpSetOption`, `WinHttpSetTimeouts`, `WinHttpWriteData`, `WinHttpReceiveResponse`, `WinHttpReadData`, `WinHttpReadDataEx`, `WinHttpQueryDataAvailable`, `WinHttpSetCredentials`, `WinHttpCloseHandle`
- **URLMon:**
  `URLDownloadToFileA/W`
- **Winsock / DNS / IOCP:**
  `WSAStartup`, `socket`, `WSASocketA/W`, `bind`, `listen`, `accept`, `connect`, `WSAConnect`, `send`, `recv`, `sendto`, `recvfrom`, `WSASend`, `WSARecv`, `WSASendTo`, `WSARecvFrom`, `getpeername`, `shutdown`, `closesocket`, `getaddrinfo`, `GetAddrInfoW`, `GetAddrInfoExA/W`, `gethostbyname`, `DnsQuery_A/W`, `WSAIoctl`, `ConnectEx`, `AcceptEx`, `DisconnectEx`, `TransmitFile`, `GetQueuedCompletionStatus`, `GetQueuedCompletionStatusEx`
- **Native API (`ntdll`):**
  `NtQuerySystemInformation`, `NtQueryInformationProcess`, `NtSetInformationProcess`, `NtQueryInformationThread`, `NtDuplicateObject`, `NtQueryObject`

---

## Estrutura do Projeto

```text
DllDebugger/
├── DllDebugger.slnx              # Solution do Visual Studio
├── bin/<Configuration>/          # Binários compilados (.dll e .pdb)
├── obj/<Platform>/<Config>/      # Ficheiros intermédios de compilação
└── Dll Debugger/
    ├── DllDebugger.vcxproj       # Configuração do projeto MSBuild
    ├── DllDebugger.cpp           # DllMain, inicialização e pinning do módulo
    ├── Hook.h / Hook.cpp         # Motor de IAT/inline hooking e thread de monitorização
    ├── Hooks.cpp                 # Tabela de APIs (g_specs), formatadores e hooks
    └── Log.h / Log.cpp           # Logger para consola e ficheiro
```

---

## Compilação

### Requisitos
- **Visual Studio** com toolset **v145**
- **Windows SDK 10.0**
- **C++20** (`/std:c++20`)

### Passos
1. Abrir `DllDebugger.slnx` no Visual Studio.
2. Escolher a configuração (`Debug` ou `Release`) e a arquitetura (`x64` ou `Win32`).
3. Compilar a solução (`Build Solution`).

**Saídas geradas em `bin\<Configuration>\`:**
- `x64`: `DllDebugger.dll`
- `Win32`: `DllDebugger32.dll`

*(Ambas as arquiteturas usam runtime estático `/MT` ou `/MTd`, não dependendo de redistribuíveis externos do Visual C++.)*

---

## Utilização e Variáveis de Ambiente

Injeta `DllDebugger.dll` (processos 64-bit) ou `DllDebugger32.dll` (processos 32-bit) no processo-alvo utilizando o teu injetor habitual.

Podes ajustar o comportamento através das seguintes variáveis de ambiente antes de lançar o processo:

| Variável | Descrição |
|---|---|
| `DLLDEBUG_CONSOLE=0` | Desativa a criação/anexação da janela de consola (mantém apenas o ficheiro de log). |
| `DLLDEBUG_INLINE` | Controla a ativação dos *inline hooks*. |
| `DLLDEBUG_INLINE_RANGE` | Define um intervalo específico de índices da tabela `g_specs` para *inline hooks*. |
| `DLLDEBUG_INLINE_LOG` | Ativa/ajusta o registo detalhado de diagnóstico dos *inline hooks*. |
| `DLLDEBUG_MAXARGS` | Define o limite máximo de caracteres para formatação de argumentos no log. |
| `DLLDEBUG_MAXPAYLOAD` | Define o limite máximo de bytes/caracteres para payloads capturados no log. |
