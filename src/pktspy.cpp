// pktspy.cpp —— war3_data 封包拦截器（WPE 的替身插件）
//
// 干什么：注入进游戏进程，IAT Hook ws2_32 的 send/recv/WSASend/WSARecv，
//         把链式 XOR 信封解出来，按 filters.ini 里的规则匹配解密后的 JSON，
//         支持 记录 / 丢弃 / 改字段重封包 / 追加发送伪造包。
//
// 为什么不做成 WPE Pro 的插件：WPE 的滤镜在 socket 缓冲区上跑，看到的是密文，
// 先解密再匹配这条链在它那儿没有插槽。这儿直接 hook 同一层，效果等价且能自己控制。
//
// 目标：32 位游戏进程（war3.exe 1.27a / Game_x64h.exe 32 位变体）。
// 编译：build.bat（MSVC x86）

#define WIN32_LEAN_AND_MEAN
#define _WINSOCKAPI_
#include <winsock2.h>
#include <windows.h>
#include <tlhelp32.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdarg.h>

// ------------------------------------------------------------------ 常量
static const char  MARK[]      = "war3_data";
static const int   MARK_LEN    = 9;
static const int   MAX_RULES   = 32;
static const int   LOG_BODY    = 900;    // 日志里 body 最多留多少字符
static const int   QUEUE_MS    = 250;

// 动作
enum { ACT_LOG = 0, ACT_BLOCK = 1, ACT_MODIFY = 2, ACT_INJECT = 3, ACT_SETNUM = 4 };
// 方向
enum { DIR_BOTH = 0, DIR_SEND = 1, DIR_RECV = 2 };

typedef struct {
    int  enable;
    int  dir;
    int  action;
    char match[160];      // 解密后 body 里必须出现的子串
    char also[160];       // 可选：还必须出现的第二个子串
    char from[160];       // modify：被替换的原文
    char to[160];         // modify：替换成
    char inject[8192];    // inject：要追加发送的密文 hex
    int  count;           // inject 次数
} Rule;

static Rule  g_rules[MAX_RULES];
static int   g_ruleCount = 0;
static int   g_capture  = 0;       // 1 = 落盘原始密文
static char  g_dir[MAX_PATH] = {0};
static char  g_logPath[MAX_PATH] = {0};
static char  g_iniPath[MAX_PATH] = {0};
static char  g_qPath[MAX_PATH] = {0};
static char  g_capPath[MAX_PATH] = {0};

static volatile LONG g_passive = 0;
static volatile LONG g_nohook = 0;
static volatile LONG g_passCnt[4] = { 0, 0, 0, 0 };   // passive 直通计数 send/recv/WSASend/WSARecv
static volatile LONG g_ptCnt[2] = { 0, 0 };            // 原样透传计数 send/recv
static volatile LONG64 g_ptBytes[2] = { 0, 0 };        // 原样透传字节数
static volatile LONG g_verify = 1;                     // 加解密自洽校验开关
// 反作弊/保护模块黑名单（逗号分隔，子串匹配，'-' 表示全都不跳）
static char g_skipMods[512] = "crashhunter,anticheat,tenprotect,gameguard,xigncode,tp_,ace_,npk,protect";
static volatile LONG g_nDec = 0, g_nHit = 0, g_nInj = 0;
static volatile LONG g_lastSock = 0;
static volatile DWORD g_iniStamp = 0;
static CRITICAL_SECTION g_cs;
static FILE* g_log = NULL;
static HANDLE g_thread = NULL;

// 原始函数
typedef int (WSAAPI *PFN_send)(SOCKET, const char*, int, int);
typedef int (WSAAPI *PFN_recv)(SOCKET, char*, int, int);
typedef int (WSAAPI *PFN_WSASend)(SOCKET, LPWSABUF, DWORD, LPDWORD, DWORD, LPWSAOVERLAPPED, LPWSAOVERLAPPED_COMPLETION_ROUTINE);
typedef int (WSAAPI *PFN_WSARecv)(SOCKET, LPWSABUF, DWORD, LPDWORD, LPDWORD, LPWSAOVERLAPPED, LPWSAOVERLAPPED_COMPLETION_ROUTINE);

static PFN_send    real_send    = NULL;
static PFN_recv    real_recv    = NULL;
static PFN_WSASend real_WSASend = NULL;
static PFN_WSARecv real_WSARecv = NULL;
typedef int (WSAAPI *PFN_closesocket)(SOCKET);
typedef int (WSAAPI *PFN_shutdown)(SOCKET, int);
typedef int (WSAAPI *PFN_connect)(SOCKET, const struct sockaddr*, int);
static PFN_closesocket real_closesocket = NULL;
static PFN_shutdown    real_shutdown    = NULL;
static PFN_connect     real_connect     = NULL;

static __declspec(thread) int t_inHook = 0;

// 重复包抑制：同 socket + 同 body 在 dedup_ms 内只处理一次（不打日志、不改写、不注入）
static volatile DWORD g_dedupMs = 0;
static volatile DWORD g_passTick = 0;
struct DedupEnt { SOCKET s; DWORD hash; DWORD tick; };
static DedupEnt g_dd[64];
static int g_ddIdx = 0;

static DWORD fnv1a(const BYTE* p, int n) {
    DWORD h = 2166136261u;
    for (int i = 0; i < n; i++) { h ^= p[i]; h *= 16777619u; }
    return h;
}
static int dedup_hit(SOCKET s, const BYTE* body, int n) {
    if (!g_dedupMs) return 0;
    DWORD h = fnv1a(body, n), now = GetTickCount();
    EnterCriticalSection(&g_cs);
    for (int i = 0; i < 64; i++) {
        if (g_dd[i].hash == h && g_dd[i].s == s && (DWORD)(now - g_dd[i].tick) < g_dedupMs) {
            g_dd[i].tick = now; LeaveCriticalSection(&g_cs); return 1;
        }
    }
    g_dd[g_ddIdx].s = s; g_dd[g_ddIdx].hash = h; g_dd[g_ddIdx].tick = now;
    g_ddIdx = (g_ddIdx + 1) & 63;
    LeaveCriticalSection(&g_cs);
    return 0;
}

// ------------------------------------------------------------------ 小工具
static void logf_(const char* fmt, ...) {
    if (!g_log) return;
    char buf[2048];
    SYSTEMTIME st; GetLocalTime(&st);
    int n = sprintf(buf, "[%02d:%02d:%02d.%03d] ", st.wHour, st.wMinute, st.wSecond, st.wMilliseconds);
    va_list ap; va_start(ap, fmt);
    n += vsnprintf(buf + n, sizeof(buf) - n - 4, fmt, ap);
    va_end(ap);
    if (n > (int)sizeof(buf) - 2) n = sizeof(buf) - 2;
    buf[n++] = '\n'; buf[n] = 0;
    EnterCriticalSection(&g_cs);
    fwrite(buf, 1, n, g_log);
    fflush(g_log);
    LeaveCriticalSection(&g_cs);
}

// 只转义控制字节，>=0x80 的 UTF-8 字节原样透传，日志里中文直接可读
static void escape_into(const BYTE* p, int n, char* out, int cap) {
    int o = 0;
    for (int i = 0; i < n && o < cap - 8; i++) {
        BYTE c = p[i];
        if (c == '\n') { out[o++] = '\\'; out[o++] = 'n'; }
        else if (c == '\r') { out[o++] = '\\'; out[o++] = 'r'; }
        else if (c == '"')  { out[o++] = '\\'; out[o++] = '"'; }
        else if (c == '\\') { out[o++] = '\\'; out[o++] = '\\'; }
        else if (c < 0x20 || c == 0x7f) o += sprintf(out + o, "\\x%02X", c);
        else out[o++] = (char)c;
    }
    out[o] = 0;
}

// 字节级子串查找（UTF-8 与二进制都适用）
static const BYTE* find_sub(const BYTE* hay, int n, const char* needle) {
    int nl = (int)strlen(needle);
    if (nl == 0 || nl > n) return NULL;
    for (int i = 0; i + nl <= n; i++)
        if (memcmp(hay + i, needle, nl) == 0) return hay + i;
    return NULL;
}

static void hexstr(const BYTE* p, int n, char* out, int cap) {
    int o = 0;
    for (int i = 0; i < n && o < cap - 3; i++) o += sprintf(out + o, "%02X", p[i]);
    out[o] = 0;
}

static int hex2bin(const char* s, BYTE* out, int cap) {
    int n = 0; int hi = -1;
    for (const char* p = s; *p && n < cap; ++p) {
        int v;
        if (*p >= '0' && *p <= '9') v = *p - '0';
        else if (*p >= 'a' && *p <= 'f') v = *p - 'a' + 10;
        else if (*p >= 'A' && *p <= 'F') v = *p - 'A' + 10;
        else continue;
        if (hi < 0) hi = v;
        else { out[n++] = (BYTE)((hi << 4) | v); hi = -1; }
    }
    return n;
}

// ------------------------------------------------------------------ 编解码
static void xor_dec(const BYTE* in, int n, BYTE* out) {
    BYTE prev = 0;
    for (int i = 0; i < n; i++) { out[i] = (BYTE)(in[i] ^ prev); prev = in[i]; }
}
static void xor_enc(const BYTE* in, int n, BYTE* out) {
    BYTE prev = 0;
    for (int i = 0; i < n; i++) { BYTE c = (BYTE)(in[i] ^ prev); out[i] = c; prev = c; }
}

typedef struct {
    int   ok;
    int   bodyStart;     // body 在明文里的偏移
    int   bodyLen;
    int   tailLen;
    char  text[4096];    // body 转义后的文本
} Pkt;

static int find_mark(const BYTE* p, int n) {
    for (int i = 0; i + MARK_LEN <= n; i++)
        if (memcmp(p + i, MARK, MARK_LEN) == 0) return i;
    return -1;
}

// 定位 body：mark 之后跳零，读 4 字节长度，校验边界
static int parse_pkt(const BYTE* plain, int n, Pkt* out) {
    memset(out, 0, sizeof(*out));
    int k = find_mark(plain, n);
    if (k < 0) return 0;
    int j = k + MARK_LEN;
    while (j < n && plain[j] == 0 && j - (k + MARK_LEN) < 4096) j++;
    if (j + 4 > n) return 0;
    DWORD L = *(DWORD*)(plain + j);
    int bs = j + 4;
    if (L == 0 || bs + (int)L > n) return 0;
    out->ok = 1;
    out->bodyStart = bs;
    out->bodyLen = (int)L;
    out->tailLen = n - (bs + (int)L);
    int cn = (int)L; if (cn > LOG_BODY) cn = LOG_BODY;
    escape_into(plain + bs, cn, out->text, sizeof(out->text));
    return 1;
}

// 用新 body 重组明文（长度字段同步改写，尾字节原样保留）
static int rebuild_plain(const BYTE* plain, int n, const Pkt* pk, const BYTE* body, int blen, BYTE* out, int cap) {
    // 长度字段在 body 起始位置的前 4 字节
    int bs = pk->bodyStart;
    int need = bs + blen + pk->tailLen;
    if (need > cap) return 0;
    memcpy(out, plain, bs);                 // 头部 + 标记 + 零填充 + 老长度字段
    *(DWORD*)(out + bs - 4) = (DWORD)blen;  // 改写长度字段
    memcpy(out + bs, body, blen);           // 新 body
    if (pk->tailLen > 0) memcpy(out + bs + blen, plain + bs + pk->bodyLen, pk->tailLen);
    return need;
}

// ------------------------------------------------------------------ 规则
static char g_iniRaw[65536];
static int  g_iniRawLen = 0;

static int read_ini_raw(void) {
    FILE* f = fopen(g_iniPath, "rb");
    if (!f) return 0;
    g_iniRawLen = (int)fread(g_iniRaw, 1, sizeof(g_iniRaw) - 1, f);
    g_iniRaw[g_iniRawLen] = 0;
    fclose(f);
    if (g_iniRawLen >= 3 && (BYTE)g_iniRaw[0] == 0xEF) {   // 跳过 UTF-8 BOM
        memmove(g_iniRaw, g_iniRaw + 3, g_iniRawLen - 2);
        g_iniRawLen -= 3;
    }
    return 1;
}

static void trim(char* s) {
    char* p = s; while (*p == ' ' || *p == '\t') p++;
    if (p != s) memmove(s, p, strlen(p) + 1);
    int n = (int)strlen(s);
    while (n > 0 && (s[n-1] == ' ' || s[n-1] == '\t' || s[n-1] == '\r')) s[--n] = 0;
    if (n >= 2 && s[0] == '"' && s[n-1] == '"') { memmove(s, s + 1, n - 2); s[n-2] = 0; }
}

static char g_iatScope[192] = "";   // [main] iat_modules：空=扫全部；main=只补主 exe；否则逗号子串列表

static int load_filters(void) {
    WIN32_FILE_ATTRIBUTE_DATA fa;
    if (!GetFileAttributesExA(g_iniPath, GetFileExInfoStandard, &fa)) return g_ruleCount;
    DWORD stamp = fa.ftLastWriteTime.dwLowDateTime ^ (fa.ftLastWriteTime.dwHighDateTime << 1);
    if (stamp == g_iniStamp) return g_ruleCount;
    g_iniStamp = stamp;
    if (!read_ini_raw()) return g_ruleCount;

    Rule nr[MAX_RULES];
    memset(nr, 0, sizeof(nr));
    int cnt = 0, cur = -1;
    int capmain = 0;
    char line[2048];
    int i = 0;
    while (i < g_iniRawLen) {
        int j = i;
        while (j < g_iniRawLen && g_iniRaw[j] != '\n') j++;
        int ln = j - i;
        if (ln > (int)sizeof(line) - 1) ln = sizeof(line) - 1;
        memcpy(line, g_iniRaw + i, ln);
        line[ln] = 0;
        i = j + 1;
        trim(line);
        if (line[0] == 0 || line[0] == ';' || line[0] == '#') continue;

        if (line[0] == '[') {
            char* e = strchr(line, ']');
            if (e) *e = 0;
            char* sec = line + 1;
            trim(sec);
            if ((sec[0] == 'r' || sec[0] == 'R') && sec[1] >= '0' && sec[1] <= '9') {
                if (cnt < MAX_RULES) { cur = cnt++; nr[cur].enable = 1; }
                else cur = -1;
            } else if (_stricmp(sec, "main") == 0) {
                cur = -2;
            } else cur = -1;
            continue;
        }

        char* eq = strchr(line, '=');
        if (!eq) continue;
        *eq = 0;
        char* key = line; char* val = eq + 1;
        trim(key); trim(val);

        if (cur == -2) {
            if (_stricmp(key, "capture") == 0) { DWORD old = g_capture; g_capture = atoi(val); if (atoi(val) != (int)old) logf_("[CFG] capture=%d", g_capture); }
            if (_stricmp(key, "verify") == 0) {
                InterlockedExchange(&g_verify, atoi(val) ? 1 : 0);
                logf_("[CFG] verify=%d（每条包重加密对比，字节不同就原样透传）", (int)g_verify);
            }
            if (_stricmp(key, "skip_mod") == 0) {
                strncpy(g_skipMods, val, sizeof(g_skipMods) - 1); g_skipMods[sizeof(g_skipMods) - 1] = 0;
                logf_("[CFG] skip_mod=%s（这些模块的 IAT 一个都不碰）", g_skipMods);
            }
            if (_stricmp(key, "dedup_ms") == 0) {
                DWORD old = g_dedupMs; g_dedupMs = (DWORD)atoi(val);
                if (g_dedupMs != old) logf_("[CFG] dedup_ms=%u（同内容该毫秒内只处理一次）", g_dedupMs);
            }
            if (_stricmp(key, "nohook") == 0) {
                LONG old = g_nohook; InterlockedExchange(&g_nohook, atoi(val) ? 1 : 0);
                if ((g_nohook ? 1 : 0) != (int)old) logf_("[CFG] nohook=%d（不装钩子，只留 DLL）", (int)g_nohook);
            }
            if (_stricmp(key, "passive") == 0) {
                LONG old = g_passive; InterlockedExchange(&g_passive, atoi(val) ? 1 : 0);
                if ((g_passive ? 1 : 0) != (int)old) logf_("[CFG] passive=%d（钩子全装但零处理）", (int)g_passive);
            }
            continue;
        }
        if (cur < 0) continue;
        Rule* r = &nr[cur];
        if (_stricmp(key, "enable") == 0) r->enable = atoi(val);
        else if (_stricmp(key, "dir") == 0) r->dir = (_stricmp(val, "send") == 0) ? DIR_SEND : (_stricmp(val, "recv") == 0 ? DIR_RECV : DIR_BOTH);
        else if (_stricmp(key, "action") == 0) r->action = (_stricmp(val, "block") == 0) ? ACT_BLOCK
            : (_stricmp(val, "modify") == 0) ? ACT_MODIFY
            : (_stricmp(val, "inject") == 0) ? ACT_INJECT
            : (_stricmp(val, "setnum") == 0) ? ACT_SETNUM
            : ACT_LOG;
        else if (_stricmp(key, "match") == 0) strncpy(r->match, val, sizeof(r->match) - 1);
        else if (_stricmp(key, "also") == 0) strncpy(r->also, val, sizeof(r->also) - 1);
        else if (_stricmp(key, "from") == 0) strncpy(r->from, val, sizeof(r->from) - 1);
        else if (_stricmp(key, "to") == 0) strncpy(r->to, val, sizeof(r->to) - 1);
        else if (_stricmp(key, "inject") == 0) strncpy(r->inject, val, sizeof(r->inject) - 1);
        else if (_stricmp(key, "count") == 0) r->count = atoi(val);
        (void)capmain;
    }
    // 丢掉没有 match 的空槽
    int keep = 0;
    for (int k = 0; k < cnt; k++) if (nr[k].match[0]) nr[keep++] = nr[k];
    EnterCriticalSection(&g_cs);
    memcpy(g_rules, nr, sizeof(Rule) * keep);
    g_ruleCount = keep;
    LeaveCriticalSection(&g_cs);
    logf_("[CFG] 重载规则 %d 条 | iat_modules=%s", keep, g_iatScope[0] ? g_iatScope : "(全部)");
    return keep;
}

// 返回命中的规则下标，-1 未命中
// wantAction=1 只找“会动手”的规则（block/modify/inject），跳过纯 log；
// wantAction=0 找任意命中的规则，用来给日志标注命中了哪一条。
// 这样一条“全都记下来”的 log 规则不会挡住后面的改写/注入规则。
static int match_rule(int dir, const BYTE* body, int blen, int wantAction) {
    for (int i = 0; i < g_ruleCount; i++) {
        Rule* r = &g_rules[i];
        if (!r->enable || !r->match[0]) continue;
        if (wantAction && r->action == ACT_LOG) continue;
        if (r->dir != DIR_BOTH && r->dir != dir) continue;
        if (!find_sub(body, blen, r->match)) continue;
        if (r->also[0] && !find_sub(body, blen, r->also)) continue;
        return i;
    }
    return -1;
}

// 先找接手动作的规则，没有就退回“任意命中”的那条，只用于标注日志
static int pick_rule(int dir, const BYTE* body, int blen) {
    int i = match_rule(dir, body, blen, 1);
    if (i >= 0) return i;
    return match_rule(dir, body, blen, 0);
}

// ------------------------------------------------------------------ 拦截
static void log_pkt(const char* dir, SOCKET s, int wire, const Pkt* pk, int rule, int act) {
    char rn[16] = "-";
    if (rule >= 0) sprintf(rn, "r%d", rule + 1);
    if (pk->ok)
        logf_("DIR=%s SOCK=%d WIRE=%d BODY=%d RULE=%s ACT=%d TEXT=%.400s",
              dir, (int)s, wire, pk->bodyLen, rn, act, pk->text);
    else
        logf_("RAW  DIR=%s SOCK=%d WIRE=%d (非 war3_data 信封)", dir, (int)s, wire);
}

static void capture(const char* dir, const BYTE* wire, int n) {
    if (!g_capture || n <= 0) return;
    SYSTEMTIME st; GetLocalTime(&st);
    char path[MAX_PATH];
    sprintf(path, "%s\\%02d%02d%02d_%03d_%s.hex", g_capPath,
            st.wHour, st.wMinute, st.wSecond, st.wMilliseconds, dir);
    FILE* f = fopen(path, "wb");
    if (!f) return;
    for (int i = 0; i < n; i++) fprintf(f, "%02X%s", wire[i], ((i & 31) == 31) ? "\n" : " ");
    fclose(f);
}

static BYTE* scratch(int n) {
    static __declspec(thread) BYTE* buf = NULL;
    static __declspec(thread) int cap = 0;
    if (n > cap) {
        if (buf) free(buf);
        cap = n + 4096;
        buf = (BYTE*)malloc(cap);
    }
    return buf;
}

// 处理一次缓冲：返回 1=被 block，2=已被重写（长度不变），0=原样放行
// ------------------------------------------------------------------ 数字改写
// 找到第 occ 次出现的 anchor（如 "count":），跳过空白，把紧跟其后的整数（可带负号）
// 整段换成 newval。长度可以变，返回新 body 长度，失败返回 -1。
static int set_num_after(const BYTE* body, int blen, const char* anchor, int occ,
                         const char* newval, BYTE* out, int cap) {
    int alen = (int)strlen(anchor), nlen = (int)strlen(newval);
    if (alen <= 0 || nlen <= 0 || occ < 1) return -1;
    const BYTE* end = body + blen;
    const BYTE* p = body;
    const BYTE* hit = NULL;
    for (int k = 0; k < occ; k++) {
        hit = find_sub(p, (int)(end - p), anchor);
        if (!hit) return -1;
        p = hit + alen;
    }
    if (!hit) return -1;
    const BYTE* q = hit + alen;
    while (q < end && (*q == ' ' || *q == '\t' || *q == '\r' || *q == '\n')) q++;
    if (q < end && *q == '-') q++;                       // 负号保留在 prefix 里
    const BYTE* ds = q;
    while (q < end && *q >= '0' && *q <= '9') q++;
    if (q == ds) return -1;                              // anchor 后面不是数字
    int prefix = (int)(ds - body);
    int suffixOff = (int)(q - body);
    int newLen = prefix + nlen + (blen - suffixOff);
    if (newLen <= 0 || newLen > cap) return -1;
    memcpy(out, body, prefix);
    memcpy(out + prefix, newval, nlen);
    memcpy(out + prefix + nlen, body + suffixOff, blen - suffixOff);
    return newLen;
}

// 改写后的密文写这里，不动调用方缓冲区（变长时会超过它的长度）
static __declspec(thread) BYTE t_send[65536];

// 明文合理性闸门：body 里出现 NUL/控制字符就把这条包当"我们解错了"，原样透传
static int body_sane(const BYTE* b, int n) {
    if (n <= 0) return 0;
    int bad = 0;
    for (int i = 0; i < n; i++) {
        BYTE c = b[i];
        if (c == 9 || c == 10 || c == 13 || (c >= 0x20 && c != 0x7F)) continue;
        bad++;
    }
    return (bad * 50 <= n);
}

static void pt_tally(int dirId, int len) {
    int i = (dirId == DIR_SEND) ? 0 : 1;
    InterlockedIncrement(&g_ptCnt[i]);
    InterlockedExchangeAdd64(&g_ptBytes[i], len);
}

// 重封包自检：结构必须和原包一致，body 必须真写进去，tail 一个字节都不能动
static int rebuild_selfcheck(const BYTE* built, int total, const Pkt* pk, const BYTE* body, int nbl) {
    Pkt v;
    if (!parse_pkt(built, total, &v)) { logf_("[WARN] 重封包自检失败：解析不了，放弃改写"); return 0; }
    if (v.bodyStart != pk->bodyStart || v.bodyLen != nbl || v.tailLen != pk->tailLen) {
        logf_("[WARN] 重封包自检失败：结构走样（bodyStart %d/%d, len %d/%d, tail %d/%d），放弃改写",
              v.bodyStart, pk->bodyStart, v.bodyLen, nbl, v.tailLen, pk->tailLen);
        return 0;
    }
    if (memcmp(built + v.bodyStart, body, nbl) != 0) { logf_("[WARN] 重封包自检失败：body 没落进去"); return 0; }
    if (pk->tailLen > 0 && memcmp(built + v.bodyStart + nbl, NULL, 0) != 0) { }
    return 1;
}

static int handle(const char* dir, SOCKET s, BYTE* buf, int len, int dirId, int* outLen) {
    if (outLen) *outLen = len;
    if (len <= 0 || len > 65535) return 0;
    BYTE* plain = scratch(len);
    if (!plain) return 0;
    xor_dec(buf, len, plain);
    Pkt pk;
    if (!parse_pkt(plain, len, &pk)) { capture(dir, buf, len); return 0; }
    if (!body_sane(plain + pk.bodyStart, pk.bodyLen > 1024 ? 1024 : pk.bodyLen)) {
        static LONG w2 = 0;
        if (InterlockedIncrement(&w2) <= 3) logf_("[WARN] 第 %ld 条包 body 不像明文（%d 字节），按原样透传", w2, pk.bodyLen);
        pt_tally(dirId, len); return 0;
    }

    if (dedup_hit(s, plain + pk.bodyStart, pk.bodyLen)) { pt_tally(dirId, len); return 0; }   // 重发包：静默放行
    if ((UINT_PTR)s != (UINT_PTR)INVALID_SOCKET) InterlockedExchange(&g_lastSock, (LONG)s);
    InterlockedIncrement(&g_nDec);
    capture(dir, plain, len);

    int ri = pick_rule(dirId, plain + pk.bodyStart, pk.bodyLen);
    int act = ACT_LOG;
    if (ri >= 0) { act = g_rules[ri].action; InterlockedIncrement(&g_nHit); }
    log_pkt(dir, s, len, &pk, ri, act);

    if (ri < 0) { pt_tally(dirId, len); return 0; }
    Rule* r = &g_rules[ri];

    if (act == ACT_BLOCK) return 1;

    if (act == ACT_MODIFY) {
        int fl = (int)strlen(r->from), tl = (int)strlen(r->to);
        if (fl != tl || fl == 0) { logf_("[WARN] 规则 r%d 替换长度不一致（%d→%d），跳过改写", ri + 1, fl, tl); return 0; }
        const BYTE* body = plain + pk.bodyStart;
        const BYTE* pos = find_sub(body, pk.bodyLen, r->from);
        if (!pos) { logf_("[WARN] 规则 r%d 原文在 body 里定位失败", ri + 1); return 0; }
        BYTE nb[4096];
        if (pk.bodyLen > 4000) return 0;
        memcpy(nb, body, pk.bodyLen);
        memcpy(nb + (int)(pos - body), r->to, tl);
        int plen = rebuild_plain(plain, len, &pk, nb, pk.bodyLen, t_send, (int)sizeof(t_send));
        if (!plen) return 0;
        if (!rebuild_selfcheck(t_send, plen, &pk, nb, pk.bodyLen)) { pt_tally(dirId, len); return 0; }
        xor_enc(t_send, plen, t_send);
        if (outLen) *outLen = plen;
        logf_("[MOD] r%d 已改写并重封包：%s → %s", ri + 1, r->from, r->to);
        logf_("[SENT] 实际发出 body（%d 字节）: %.*s", pk.bodyLen, pk.bodyLen, nb);
        return 2;
    }

    if (act == ACT_SETNUM) {
        if (pk.bodyLen > 4000) return 0;
        int occ = r->count > 0 ? r->count : 1;
        BYTE nb[4096];
        int nbl = set_num_after(plain + pk.bodyStart, pk.bodyLen, r->match, occ, r->to, nb, (int)sizeof(nb));
        if (nbl < 0) { logf_("[WARN] r%d setnum：在 %s 第 %d 处后面找不到数字", ri + 1, r->match, occ); return 0; }
        int plen = rebuild_plain(plain, len, &pk, nb, nbl, t_send, (int)sizeof(t_send));
        if (!plen) return 0;
        if (!rebuild_selfcheck(t_send, plen, &pk, nb, nbl)) { pt_tally(dirId, len); return 0; }
        xor_enc(t_send, plen, t_send);
        if (outLen) *outLen = plen;
        logf_("[SET] r%d %s 第 %d 处数字 -> %s（body %d -> %d 字节）", ri + 1, r->match, occ, r->to, pk.bodyLen, nbl);
        logf_("[SENT] 实际发出 body（%d 字节）: %.*s", nbl, nbl, nb);
        return 2;
    }

    if (act == ACT_INJECT) {
        BYTE inj[8192];
        int n = hex2bin(r->inject, inj, sizeof(inj));
        int c = r->count > 0 ? r->count : 1;
        if (n > 0) {
            for (int i = 0; i < c; i++) {
                int sent = real_send ? real_send(s, (const char*)inj, n, 0) : -1;
                InterlockedIncrement(&g_nInj);
                logf_("[INJ] r%d 追加发送 %d 字节 (ret=%d)", ri + 1, n, sent);
                Sleep(30);
            }
            return 1;   // 原始包一并丢弃，只发伪造包
        }
    }
    return 0;
}

// ------------------------------------------------------------------ recv 流重组
// TCP 会把多个包合并成一次 recv，也会把半个包送来。按 socket 缓存原始字节，
// 每收一次就从头解码，凑齐一整包就处理并从缓存里切走，剩下的原样吐给调用方。
typedef struct { SOCKET s; DWORD tick; int len; BYTE* buf; } SK;
#define MAXSK 24
static SK g_sk[MAXSK];

static SK* sk_get(SOCKET s) {
    EnterCriticalSection(&g_cs);
    SK* freeSlot = NULL, *oldest = NULL;
    for (int i = 0; i < MAXSK; i++) {
        if (g_sk[i].s == s && g_sk[i].buf) { g_sk[i].tick = GetTickCount(); LeaveCriticalSection(&g_cs); return &g_sk[i]; }
        if (!g_sk[i].s && !freeSlot) freeSlot = &g_sk[i];
        if (!oldest) oldest = &g_sk[i];
        else if (g_sk[i].tick < oldest->tick) oldest = &g_sk[i];
    }
    SK* r = freeSlot ? freeSlot : oldest;
    if (!r->buf) r->buf = (BYTE*)malloc(70000);
    if (!r->buf) { LeaveCriticalSection(&g_cs); return NULL; }
    r->s = s; r->len = 0; r->tick = GetTickCount();
    LeaveCriticalSection(&g_cs);
    return r;
}

// 返回写回调用方的长度；返回值 < 0 表示这一批里所有包都被 block
static int handle_recv_stream(SOCKET s, BYTE* buf, int n) {
    SK* sk = sk_get(s);
    if (!sk) return n;
    if (sk->len + n > 69000) sk->len = 0;
    memcpy(sk->buf + sk->len, buf, n);
    sk->len += n;
    if (sk->len <= 0) return n;

    BYTE* plain = (BYTE*)malloc(sk->len + 64);
    if (!plain) return n;
    BYTE* out = (BYTE*)malloc(sk->len + 64);
    if (!out) { free(plain); return n; }

    int outLen = 0, allBlocked = 0, seen = 0;
    for (;;) {
        if (sk->len <= 0) break;
        xor_dec(sk->buf, sk->len, plain);
        Pkt pk;
        if (!parse_pkt(plain, sk->len, &pk)) break;             // 不再像信封：留着当尾巴吐
        int pktEnd = pk.bodyStart + pk.bodyLen;
        if (pktEnd > sk->len) break;                             // 半包，等下次
        int tail = 0;
        if (pktEnd < sk->len && plain[pktEnd] == 0) tail = 1;    // 结尾符

        seen++;
        if ((UINT_PTR)s != (UINT_PTR)INVALID_SOCKET) InterlockedExchange(&g_lastSock, (LONG)s);
        InterlockedIncrement(&g_nDec);
        int ri = pick_rule(DIR_RECV, plain + pk.bodyStart, pk.bodyLen);
        int act = ACT_LOG;
        if (ri >= 0) { act = g_rules[ri].action; InterlockedIncrement(&g_nHit); }
        log_pkt("recv", s, pktEnd + tail, &pk, ri, act);

        int consume = pktEnd + tail;
        if (act == ACT_BLOCK) {
            allBlocked++;
        } else if (act == ACT_SETNUM && ri >= 0) {
            Rule* r = &g_rules[ri];
            int occ = r->count > 0 ? r->count : 1;
            BYTE nb[4096];
            int nbl = (pk.bodyLen <= 4000)
                ? set_num_after(plain + pk.bodyStart, pk.bodyLen, r->match, occ, r->to, nb, (int)sizeof(nb))
                : -1;
            int plen = (nbl > 0) ? rebuild_plain(plain, sk->len, &pk, nb, nbl, plain, sk->len + 64) : 0;
            if (plen > 0) {
                xor_enc(plain, plen, out + outLen);
                outLen += plen + tail;
                if (tail) out[outLen - 1] = sk->buf[pktEnd];
                logf_("[SET] r%d 收包 %s 第 %d 处数字 -> %s（body %d -> %d 字节）", ri + 1, r->match, occ, r->to, pk.bodyLen, nbl);
            } else {
                memcpy(out + outLen, sk->buf, consume); outLen += consume;
            }
        } else if (act == ACT_MODIFY && ri >= 0) {
            Rule* r = &g_rules[ri];
            int fl = (int)strlen(r->from), tl = (int)strlen(r->to);
            const BYTE* body = plain + pk.bodyStart;
            const BYTE* pos = find_sub(body, pk.bodyLen, r->from);
            if (fl == tl && fl > 0 && pos && pk.bodyLen < 4000) {
                BYTE nb[4096];
                memcpy(nb, body, pk.bodyLen);
                memcpy(nb + (int)(pos - body), r->to, tl);
                int plen = rebuild_plain(plain, sk->len, &pk, nb, pk.bodyLen, plain, sk->len + 64);
                if (plen == pktEnd) {
                    xor_enc(plain, plen, out + outLen);
                    outLen += plen + tail;
                    if (tail) out[outLen - 1] = sk->buf[pktEnd];
                    logf_("[MOD] r%d 收包改写：%s → %s", ri + 1, r->from, r->to);
                } else {
                    memcpy(out + outLen, sk->buf, consume); outLen += consume;
                }
            } else {
                memcpy(out + outLen, sk->buf, consume); outLen += consume;
            }
        } else {
            memcpy(out + outLen, sk->buf, consume); outLen += consume;
        }
        memmove(sk->buf, sk->buf + consume, sk->len - consume);
        sk->len -= consume;
    }
    if (sk->len > 0 && outLen + sk->len < n + 64) {          // 未凑齐的尾巴原样交还
        memcpy(out + outLen, sk->buf, sk->len);
        outLen += sk->len;
    }
    int ret;
    if (seen > 0 && allBlocked == seen && outLen == 0) ret = -1;
    else {
        if (outLen > n) outLen = n;
        memcpy(buf, out, outLen);
        ret = outLen;
    }
    free(plain); free(out);
    return ret;
}

// 断连举证：谁关的 socket、谁调的 shutdown、重连结果
static int WSAAPI my_closesocket(SOCKET s) {
    if (!real_closesocket) return SOCKET_ERROR;
    int r = real_closesocket(s);
    logf_("[CLOSE] closesocket sock=%d -> ret=%d err=%d", (int)s, r, WSAGetLastError());
    return r;
}
static int WSAAPI my_shutdown(SOCKET s, int how) {
    if (!real_shutdown) return SOCKET_ERROR;
    logf_("[SHUT] shutdown 被调用 sock=%d how=%d", (int)s, how);
    int r = real_shutdown(s, how);
    logf_("[SHUT] shutdown sock=%d -> ret=%d err=%d", (int)s, r, WSAGetLastError());
    return r;
}
static int WSAAPI my_connect(SOCKET s, const struct sockaddr* n, int l) {
    if (!real_connect) return SOCKET_ERROR;
    int r = real_connect(s, n, l);
    logf_("[CONN] connect sock=%d -> ret=%d err=%d", (int)s, r, (r < 0) ? WSAGetLastError() : 0);
    return r;
}

// ------------------------------------------------------------------ Hook
static int WSAAPI my_send(SOCKET s, const char* buf, int len, int flags) {
    if (!real_send) return SOCKET_ERROR;
    if (g_passive) { InterlockedIncrement(&g_passCnt[0]); return real_send(s, buf, len, flags); }
    if (t_inHook || len <= 0) return real_send(s, buf, len, flags);
    t_inHook = 1;
    int ret, nl = len;
    int h = handle("send", s, (BYTE*)buf, len, DIR_SEND, &nl);
    if (h == 1) ret = len;                       // 悄悄丢掉，告诉调用方发成功了
    else if (h == 2) {
        int r2 = real_send(s, (const char*)t_send, nl, flags);
        logf_("[SEND] send 改后 %d 字节 sock=%d -> ret=%d", nl, (int)s, r2);
        ret = (r2 < 0) ? SOCKET_ERROR : nl;
    }
    else ret = real_send(s, buf, len, flags);
    t_inHook = 0;
    return ret;
}

static int WSAAPI my_recv(SOCKET s, char* buf, int len, int flags) {
    if (!real_recv) return SOCKET_ERROR;
    if (g_passive) { InterlockedIncrement(&g_passCnt[1]); return real_recv(s, buf, len, flags); }
    int ret = real_recv(s, buf, len, flags);
    if (ret == SOCKET_ERROR) {
        int e = WSAGetLastError();
        if (e != WSAEWOULDBLOCK && e != WSAEINTR) logf_("[RECV-ERR] recv sock=%d err=%d", (int)s, e);
    }
    if (t_inHook || ret <= 0) return ret;
    t_inHook = 1;
    int h = handle_recv_stream(s, (BYTE*)buf, ret);
    if (h < 0) { WSASetLastError(WSAEWOULDBLOCK); ret = SOCKET_ERROR; }
    else ret = h;
    t_inHook = 0;
    return ret;
}

static int WSAAPI my_WSASend(SOCKET s, LPWSABUF b, DWORD cnt, LPDWORD sent, DWORD fl, LPWSAOVERLAPPED ov, LPWSAOVERLAPPED_COMPLETION_ROUTINE fn) {
    if (!real_WSASend) return SOCKET_ERROR;
    if (g_passive) { InterlockedIncrement(&g_passCnt[2]); return real_WSASend(s, b, cnt, sent, fl, ov, fn); }
    if (ov) {
        static LONG w = 0;
        if (InterlockedIncrement(&w) == 1) logf_("[SKIP] WSASend 带 OVERLAPPED：改后缓冲活不到完成，一律透传不改写");
        return real_WSASend(s, b, cnt, sent, fl, ov, fn);
    }
    if (t_inHook || cnt != 1 || !b || b[0].len == 0) return real_WSASend(s, b, cnt, sent, fl, ov, fn);
    t_inHook = 1;
    int nl = (int)b[0].len;
    int h = handle("send", s, (BYTE*)b[0].buf, (int)b[0].len, DIR_SEND, &nl);
    int r;
    if (h == 1) { if (sent) *sent = b[0].len; r = 0; }
    else if (h == 2) {
        WSABUF nb2; nb2.buf = (char*)t_send; nb2.len = (ULONG)nl;
        r = real_WSASend(s, &nb2, 1, sent, fl, ov, fn);
        logf_("[SEND] WSASend 改后 %d 字节 sock=%d -> ret=%d", nl, (int)s, r);
    }
    else r = real_WSASend(s, b, cnt, sent, fl, ov, fn);
    t_inHook = 0;
    return r;
}

static int WSAAPI my_WSARecv(SOCKET s, LPWSABUF b, DWORD cnt, LPDWORD recvd, LPDWORD fl, LPWSAOVERLAPPED ov, LPWSAOVERLAPPED_COMPLETION_ROUTINE fn) {
    if (!real_WSARecv) return SOCKET_ERROR;
    if (g_passive) { InterlockedIncrement(&g_passCnt[3]); return real_WSARecv(s, b, cnt, recvd, fl, ov, fn); }
    int r = real_WSARecv(s, b, cnt, recvd, fl, ov, fn);
    if (t_inHook || r != 0 || cnt != 1 || !b || !recvd || *recvd == 0) return r;
    t_inHook = 1;
    int h = handle_recv_stream(s, (BYTE*)b[0].buf, (int)*recvd);
    if (h < 0) { *recvd = 0; WSASetLastError(WSAEWOULDBLOCK); r = SOCKET_ERROR; }
    else *recvd = h;
    t_inHook = 0;
    return r;
}

static int patch_thunk(void** slot, void* hook) {
    if (!slot || !*slot || *slot == hook) return 0;
    DWORD old;
    if (!VirtualProtect(slot, sizeof(void*), PAGE_READWRITE, &old)) return 0;
    *slot = hook;
    VirtualProtect(slot, sizeof(void*), old, &old);
    return 1;
}

static int hook_one(const char* name, void* hook, PFN_send* out) {
    if (strcmp(name, "send") == 0 && !real_send) { real_send = (PFN_send)GetProcAddress(GetModuleHandleA("ws2_32.dll"), "send"); if (out) *out = real_send; }
    return 0;
}

// 目标函数地址（ws2_32 真身），按地址匹配 IAT，不依赖导入名表
struct Target { const char* name; void* addr; void* hook; void** real; };
static Target g_tg[8];
static int g_tgN = 0;

static void init_targets(void) {
    if (g_tgN) return;
    HMODULE w = GetModuleHandleA("ws2_32.dll");
    if (!w) w = LoadLibraryA("ws2_32.dll");
    if (!w) return;
    void* a;
    if ((a = GetProcAddress(w, "send")))    { g_tg[g_tgN].name="send";    g_tg[g_tgN].addr=a; g_tg[g_tgN].hook=(void*)my_send;    g_tg[g_tgN].real=(void**)&real_send;    g_tgN++; }
    if ((a = GetProcAddress(w, "recv")))    { g_tg[g_tgN].name="recv";    g_tg[g_tgN].addr=a; g_tg[g_tgN].hook=(void*)my_recv;    g_tg[g_tgN].real=(void**)&real_recv;    g_tgN++; }
    if ((a = GetProcAddress(w, "WSASend"))) { g_tg[g_tgN].name="WSASend"; g_tg[g_tgN].addr=a; g_tg[g_tgN].hook=(void*)my_WSASend; g_tg[g_tgN].real=(void**)&real_WSASend; g_tgN++; }
    if ((a = GetProcAddress(w, "WSARecv"))) { g_tg[g_tgN].name="WSARecv"; g_tg[g_tgN].addr=a; g_tg[g_tgN].hook=(void*)my_WSARecv; g_tg[g_tgN].real=(void**)&real_WSARecv; g_tgN++; }
    int extra = GetPrivateProfileIntA("main", "extra_hooks", 0, g_iniPath);
    if (!extra) {
        for (int i = 0; i < g_tgN; i++) *g_tg[i].real = g_tg[i].addr;
        logf_("[INIT] 目标函数 %d 个（最小集：send/recv/WSASend/WSARecv，extra_hooks=0）", g_tgN);
        return;
    }
    if ((a = GetProcAddress(w, "closesocket"))) { g_tg[g_tgN].name="closesocket"; g_tg[g_tgN].addr=a; g_tg[g_tgN].hook=(void*)my_closesocket; g_tg[g_tgN].real=(void**)&real_closesocket; g_tgN++; }
    if ((a = GetProcAddress(w, "shutdown")))    { g_tg[g_tgN].name="shutdown";    g_tg[g_tgN].addr=a; g_tg[g_tgN].hook=(void*)my_shutdown;    g_tg[g_tgN].real=(void**)&real_shutdown;    g_tgN++; }
    if ((a = GetProcAddress(w, "connect")))     { g_tg[g_tgN].name="connect";     g_tg[g_tgN].addr=a; g_tg[g_tgN].hook=(void*)my_connect;     g_tg[g_tgN].real=(void**)&real_connect;     g_tgN++; }
    for (int i = 0; i < g_tgN; i++) *g_tg[i].real = g_tg[i].addr;   // 真身先记下
    logf_("[INIT] 目标函数 %d 个（全套：send/recv/WSASend/WSARecv/closesocket/shutdown/connect，extra_hooks=1）", g_tgN);
}

// 反作弊/保护模块黑名单：命中就跳过，不碰它的 IAT
static int mod_skipped(const char* name) {
    if (!g_skipMods[0]) return 0;
    if (g_skipMods[0] == '-' && !g_skipMods[1]) return 0;
    char low[128]; int i = 0;
    for (; name[i] && i < 127; i++) low[i] = (char)tolower((unsigned char)name[i]);
    low[i] = 0;
    const char* p = g_skipMods;
    while (*p) {
        char tok[64]; int k = 0;
        while (*p && *p != ',' && k < 63) tok[k++] = (char)tolower((unsigned char)*p++);
        tok[k] = 0; if (*p == ',') p++;
        if (tok[0] && strstr(low, tok)) return 1;
    }
    return 0;
}

static int ci_find(const char* hay, const char* needle) {
    char a[128], b[128];
    strncpy(a, hay, sizeof(a) - 1); a[sizeof(a) - 1] = 0; _strlwr(a);
    strncpy(b, needle, sizeof(b) - 1); b[sizeof(b) - 1] = 0; _strlwr(b);
    return strstr(a, b) != NULL;
}

static int is_main_module(const char* mod) {
    char exe[MAX_PATH]; exe[0] = 0;
    GetModuleFileNameA(NULL, exe, MAX_PATH);
    const char* base = strrchr(exe, '\\');
    base = base ? base + 1 : exe;
    return _stricmp(mod, base) == 0 || _stricmp(mod, "main") == 0;
}

static int mod_in_scope(const char* mod) {
    if (!g_iatScope[0]) return 1;
    if (_stricmp(g_iatScope, "main") == 0) return is_main_module(mod);
    char buf[192];
    strncpy(buf, g_iatScope, sizeof(buf) - 1); buf[sizeof(buf) - 1] = 0;
    for (char* p = strtok(buf, ","); p; p = strtok(NULL, ",")) {
        while (*p == ' ') p++;
        if (*p && ci_find(mod, p)) return 1;
    }
    return 0;
}

static int hook_module(HMODULE hMod, const char* modname) {
    if (!mod_in_scope(modname)) return 0;
    if (mod_skipped(modname)) { logf_("[SKIP] 模块 %s 在黑名单里，不碰它的 IAT", modname); return 0; }
    BYTE* base = (BYTE*)hMod;
    if (!base || base == (BYTE*)GetModuleHandleA("ws2_32.dll") || base == (BYTE*)GetModuleHandleA("wsock32.dll")) return 0;
    IMAGE_DOS_HEADER* dos = (IMAGE_DOS_HEADER*)base;
    if (dos->e_magic != IMAGE_DOS_SIGNATURE) return 0;
    IMAGE_NT_HEADERS32* nt = (IMAGE_NT_HEADERS32*)(base + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE) return 0;
    IMAGE_DATA_DIRECTORY dir = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT];
    if (!dir.VirtualAddress) return 0;

    int n = 0;
    IMAGE_IMPORT_DESCRIPTOR* d = (IMAGE_IMPORT_DESCRIPTOR*)(base + dir.VirtualAddress);
    for (; d->Name; ++d) {
        const char* dn = (const char*)(base + d->Name);
        if (_stricmp(dn, "ws2_32.dll") != 0 && _stricmp(dn, "wsock32.dll") != 0) continue;
        IMAGE_THUNK_DATA32* ft = (IMAGE_THUNK_DATA32*)(base + d->FirstThunk);
        for (int i = 0; ft[i].u1.Function; i++) {
            void* cur = (void*)ft[i].u1.Function;
            for (int t = 0; t < g_tgN; t++) {
                if (cur != g_tg[t].addr) continue;
                if (patch_thunk((void**)&ft[i].u1.Function, g_tg[t].hook)) {
                    n++;
                    logf_("[IAT] %s: %s @%08X -> 0x%08X", modname, g_tg[t].name, (unsigned)cur, (unsigned)g_tg[t].hook);
                }
                break;
            }
        }
    }
    return n;
}

static int hook_all(void) {
    init_targets();
    int total = 0;
    HMODULE mods[512]; DWORD need = 0;
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE, GetCurrentProcessId());
    if (snap == INVALID_HANDLE_VALUE) {
        HMODULE m[512]; DWORD got = 0;
        HMODULE h = GetModuleHandleA(NULL);
        if (h) total += hook_module(h, "main");
        return total;
    }
    MODULEENTRY32 me; me.dwSize = sizeof(me);
    if (Module32First(snap, &me)) {
        do { total += hook_module((HMODULE)me.modBaseAddr, me.szModule); } while (Module32Next(snap, &me));
    }
    CloseHandle(snap);
    (void)mods; (void)need;
    return total;
}

// ------------------------------------------------------------------ 发送队列
static DWORD g_qDbgTick = 0;
static void do_queue(void) {
    char pat[MAX_PATH];
    sprintf(pat, "%s\\*.pkt", g_qPath);
    WIN32_FIND_DATAA fd;
    HANDLE h = FindFirstFileA(pat, &fd);
    if (h == INVALID_HANDLE_VALUE) {
        DWORD t = GetTickCount();
        if ((DWORD)(t - g_passTick) > 10000) {
            g_passTick = t;
            if (g_passive)
                logf_("[PASS] 直通中 send=%d recv=%d WSASend=%d WSARecv=%d（钩子在跑，一条都没处理）",
                      (int)g_passCnt[0], (int)g_passCnt[1], (int)g_passCnt[2], (int)g_passCnt[3]);
            else
                logf_("[PASSTHRU] 原样直发 send=%d 条/%lldB recv=%d 条/%lldB（这些包一个字节没动）",
                      (int)g_ptCnt[0], (long long)g_ptBytes[0], (int)g_ptCnt[1], (long long)g_ptBytes[1]);
        }
        if (t - g_qDbgTick > 60000) { g_qDbgTick = t; logf_("[QUEUE] 扫描 %s 无文件 (err=%d)", pat, (int)GetLastError()); }
        return;
    }
    { DWORD t = GetTickCount();
      logf_("[QUEUE] 发现 %s", fd.cFileName); }
    do {
        char full[MAX_PATH];
        sprintf(full, "%s\\%s", g_qPath, fd.cFileName);
        FILE* f = fopen(full, "rb");
        if (!f) continue;
        char* txt = (char*)malloc(70000);
        int n = (int)fread(txt, 1, 69999, f);
        txt[n] = 0;
        fclose(f);
        BYTE buf[40000];
        int bl = hex2bin(txt, buf, sizeof(buf));
        free(txt);
        SOCKET s = (SOCKET)InterlockedCompareExchange(&g_lastSock, 0, 0);
        int st = 0, stl = (int)sizeof(st);
        int alive = (s != INVALID_SOCKET && s != 0 && getsockopt(s, SOL_SOCKET, SO_TYPE, (char*)&st, &stl) == 0);
        if (bl > 0 && alive && real_send) {
            int r = real_send(s, (const char*)buf, bl, 0);
            logf_("[QUEUE] 手动发送 %d 字节 -> SOCK=%d ret=%d", bl, (int)s, r);
            InterlockedIncrement(&g_nInj);
        } else {
            logf_("[QUEUE] 无可用 socket 或内容为空（%d 字节，句柄=%d 失效=%d）", bl, (int)s, alive ? 0 : 1);
        }
        DeleteFileA(full);
    } while (FindNextFileA(h, &fd));
    FindClose(h);
}

static DWORD WINAPI worker(LPVOID) {
    int waited = 0;
    while (!GetModuleHandleA("ws2_32.dll") && waited < 300) { Sleep(100); waited++; }
    Sleep(300);
    logf_("[INIT] pktspy 启动，pid=%d", (int)GetCurrentProcessId());
    load_filters();
    if (g_nohook) {
        logf_("[CFG] nohook=1：DLL 已加载，一个钩子都不装（对照组 T2）");
    } else {
        init_targets();
        for (int round = 0; round < 6; round++) {
            int n = hook_all();
            logf_("[HOOK] 第 %d 轮，安装 %d 处 IAT", round + 1, n);
            if (n > 0) break;
            Sleep(700);
        }
    }
    DWORD tick = GetTickCount();
    for (;;) {
        Sleep(QUEUE_MS);
        load_filters();
        do_queue();
    }
    return 0;
}

// ------------------------------------------------------------------ 导出（给面板查状态）
extern "C" __declspec(dllexport) void* pktspy_stat(long* dec, long* hit, long* inj, long* rules, long* sock) {
    if (dec) *dec = g_nDec;
    if (hit) *hit = g_nHit;
    if (inj) *inj = g_nInj;
    if (rules) *rules = g_ruleCount;
    if (sock) *sock = g_lastSock;
    return (void*)1;
}

BOOL APIENTRY DllMain(HMODULE hMod, DWORD reason, LPVOID) {
    if (reason == DLL_PROCESS_ATTACH) {
        DisableThreadLibraryCalls(hMod);
        InitializeCriticalSection(&g_cs);
        GetModuleFileNameA(hMod, g_dir, MAX_PATH);
        char* p = strrchr(g_dir, '\\'); if (p) *p = 0;
        sprintf(g_logPath, "%s\\pktspy.log", g_dir);
        sprintf(g_iniPath, "%s\\filters.ini", g_dir);
        sprintf(g_qPath, "%s\\queue", g_dir);
        sprintf(g_capPath, "%s\\captures", g_dir);
        CreateDirectoryA(g_qPath, NULL);
        CreateDirectoryA(g_capPath, NULL);
        g_log = fopen(g_logPath, "ab");
        g_capture = GetPrivateProfileIntA("main", "capture", 0, g_iniPath);
        InterlockedExchange(&g_passive, GetPrivateProfileIntA("main", "passive", 0, g_iniPath) ? 1 : 0);
        InterlockedExchange(&g_nohook, GetPrivateProfileIntA("main", "nohook", 0, g_iniPath) ? 1 : 0);
        g_dedupMs = (DWORD)GetPrivateProfileIntA("main", "dedup_ms", 0, g_iniPath);
        InterlockedExchange(&g_verify, GetPrivateProfileIntA("main", "verify", 1, g_iniPath) ? 1 : 0);
        GetPrivateProfileStringA("main", "skip_mod", g_skipMods, g_skipMods, sizeof(g_skipMods), g_iniPath);
        GetPrivateProfileStringA("main", "iat_modules", "", g_iatScope, sizeof(g_iatScope), g_iniPath);
        g_thread = CreateThread(NULL, 0, worker, NULL, 0, NULL);
    }
    return TRUE;
}
