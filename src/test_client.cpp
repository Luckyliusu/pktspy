// test_client.cpp —— 32 位自测客户端：把 P1 密文发到 127.0.0.1:18080，睡 6 秒再发，方便注入
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <windows.h>
#include <stdio.h>

// 采集草药 P1 密文（222 字节）
static const unsigned char P1[] = {
0xC9,0x83,0xA4,0xEE,0xC2,0x00,0x00,0x00,0x3D,0xC2,0x3D,0xC2,0x3D,0xC2,0x3D,0xC2,
0x3D,0xC2,0x3D,0xC2,0x3D,0xC2,0x3D,0xC2,0x3D,0xC2,0x3D,0xC2,0x3D,0xC2,0x3D,0xC2
};

int main(int argc, char** argv) {
    WSADATA w; WSAStartup(MAKEWORD(2, 2), &w);
    SOCKET s = socket(AF_INET, SOCK_STREAM, 0);
    sockaddr_in a; memset(&a, 0, sizeof(a));
    a.sin_family = AF_INET;
    a.sin_port = htons(18080);
    a.sin_addr.s_addr = inet_addr("127.0.0.1");
    if (connect(s, (sockaddr*)&a, sizeof(a)) != 0) { printf("[!] connect 失败 %d\n", WSAGetLastError()); return 1; }
    printf("[*] 已连接，6 秒后发包（现在去注入 dll）\n");
    fflush(stdout);
    Sleep(6000);
    // 真正发包用完整 hex 从文件读，避免源码里贴 222 字节
    const char* src = argc > 1 ? argv[1] : "p1.hex";
    FILE* f = fopen(src, "rb");
    if (!f) { printf("[!] 打不开 %s\n", src); return 2; }
    char txt[4096]; int n = (int)fread(txt, 1, 4095, f); txt[n] = 0; fclose(f);
    unsigned char buf[4096]; int bl = 0, hi = -1;
    for (const char* p = txt; *p; ++p) {
        int v;
        if (*p >= '0' && *p <= '9') v = *p - '0';
        else if (*p >= 'a' && *p <= 'f') v = *p - 'a' + 10;
        else if (*p >= 'A' && *p <= 'F') v = *p - 'A' + 10;
        else continue;
        if (hi < 0) hi = v; else { buf[bl++] = (unsigned char)((hi << 4) | v); hi = -1; }
    }
    for (int k = 0; k < 3; k++) {
        int r = send(s, (const char*)buf, bl, 0);
        printf("[*] #%d send %d 字节 ret=%d\n", k + 1, bl, r);
        char rb[4096];
        int rr = recv(s, rb, sizeof(rb), 0);
        printf("[*] #%d recv ret=%d\n", k + 1, rr);
        Sleep(2000);
    }
    // 发完不退，保持 socket 活着，让 DLL 的队列通道有 socket 可用（脚本 kill 才退出）
    Sleep(25000);
    closesocket(s); WSACleanup();
    return 0;
}
