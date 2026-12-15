// injector.cpp —— 32 位注入器
// 用法：
//   injector.exe --list                  列出进程
//   injector.exe war3.exe                按名字找进程并注入同目录 pktspy.dll
//   injector.exe 12345                   按 pid 注入同目录 pktspy.dll
//   injector.exe war3.exe D:\x\pktspy.dll 指定 dll
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <tlhelp32.h>
#include <stdio.h>
#include <string.h>
#include <stdlib.h>

static char g_dll[MAX_PATH] = {0};

static void set_default_dll(void) {
    if (g_dll[0]) return;
    GetModuleFileNameA(NULL, g_dll, MAX_PATH);
    char* p = strrchr(g_dll, '\\');
    if (p) { *(p + 1) = 0; } else { g_dll[0] = 0; }
    strcat(g_dll, "pktspy.dll");
}

static DWORD by_name(const char* name) {
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap == INVALID_HANDLE_VALUE) return 0;
    PROCESSENTRY32 pe; pe.dwSize = sizeof(pe);
    DWORD pid = 0;
    if (Process32First(snap, &pe)) {
        do {
            if (_stricmp(pe.szExeFile, name) == 0) { pid = pe.th32ProcessID; break; }
        } while (Process32Next(snap, &pe));
    }
    CloseHandle(snap);
    return pid;
}

static void list(void) {
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    PROCESSENTRY32 pe; pe.dwSize = sizeof(pe);
    if (Process32First(snap, &pe)) {
        do { printf("%6d  %s\n", (int)pe.th32ProcessID, pe.szExeFile); } while (Process32Next(snap, &pe));
    }
    CloseHandle(snap);
}

static int is_wow64(DWORD pid, int* out) {
    HANDLE h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
    if (!h) return 0;
    BOOL b = FALSE;
    if (IsWow64Process(h, &b)) *out = b ? 1 : 0;
    CloseHandle(h);
    return 1;
}

static int inject(DWORD pid) {
    int w = -1;
    if (!is_wow64(pid, &w)) { printf("[!] 打不开进程 %d（权限不够，用管理员运行）\n", (int)pid); return 1; }
    if (w == 0) { printf("[!] 目标 %d 是 64 位进程，这个 32 位 dll 塞不进去\n", (int)pid); return 2; }

    HANDLE hp = OpenProcess(PROCESS_ALL_ACCESS, FALSE, pid);
    if (!hp) { printf("[!] OpenProcess 失败 %lu（管理员权限试试）\n", GetLastError()); return 3; }

    int n = (int)strlen(g_dll) + 1;
    LPVOID mem = VirtualAllocEx(hp, NULL, n, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!mem) { printf("[!] VirtualAllocEx 失败 %lu\n", GetLastError()); CloseHandle(hp); return 4; }
    if (!WriteProcessMemory(hp, mem, g_dll, n, NULL)) {
        printf("[!] WriteProcessMemory 失败 %lu\n", GetLastError());
        CloseHandle(hp); return 5;
    }
    HMODULE k32 = GetModuleHandleA("kernel32.dll");
    FARPROC ll = GetProcAddress(k32, "LoadLibraryA");
    HANDLE th = CreateRemoteThread(hp, NULL, 0, (LPTHREAD_START_ROUTINE)ll, mem, 0, NULL);
    if (!th) { printf("[!] CreateRemoteThread 失败 %lu\n", GetLastError()); CloseHandle(hp); return 6; }
    WaitForSingleObject(th, 8000);
    DWORD code = 0; GetExitCodeThread(th, &code);
    CloseHandle(th);
    VirtualFreeEx(hp, mem, 0, MEM_RELEASE);
    CloseHandle(hp);
    if (code == 0) { printf("[!] LoadLibrary 返回 0，dll 没进去（同位数？路径可读？）\n"); return 7; }
    printf("[+] 注入成功 pid=%d dll=%s hmod=0x%X\n", (int)pid, g_dll, (unsigned)code);
    printf("[+] 日志：同目录 pktspy.log\n");
    return 0;
}

int main(int argc, char** argv) {
    set_default_dll();
    if (argc < 2) {
        printf("用法:\n  injector.exe --list\n  injector.exe war3.exe\n  injector.exe <pid>\n  injector.exe <pid|名字> <dll路径>\n");
        return 0;
    }
    if (strcmp(argv[1], "--list") == 0) { list(); return 0; }
    if (argc >= 3) { strncpy(g_dll, argv[2], MAX_PATH - 1); g_dll[MAX_PATH - 1] = 0; }

    if (GetFileAttributesA(g_dll) == INVALID_FILE_ATTRIBUTES) {
        printf("[!] 找不到 dll：%s\n", g_dll);
        return 1;
    }
    DWORD pid = 0;
    if (argv[1][0] >= '0' && argv[1][0] <= '9') pid = (DWORD)atoi(argv[1]);
    else pid = by_name(argv[1]);
    if (!pid) { printf("[!] 没找到进程 %s\n", argv[1]); return 1; }
    printf("[*] 目标 %s pid=%d dll=%s\n", argv[1], (int)pid, g_dll);
    return inject(pid);
}
