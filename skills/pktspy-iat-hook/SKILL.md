---
name: pktspy-iat-hook
description: "WPE Pro 替身插件 pktspy：在 War3/KK 平台的 ws2_32 IAT 上钩 send/recv/WSASend/WSARecv，先解 war3_data 链式 XOR 再按规则改包、重封发送。覆盖 filters.ini 规则（modify 等长 / setnum 变长 / inject / block / log）、decrypt→match→reencrypt、capture 落盘、dedup_ms、verify 自检、extra_hooks 钩子集、iat_modules 作用域、skip_mod 模块黑名单、面板 pkt_panel.py、掉线排查阶梯（钩子数/模块 IAT/CrashHunter 被扫）。触发词：pktspy、WPE 替身、封包改包、capture 抓包、filters.ini、iat_modules、extra_hooks、dedup_ms、setnum、inject、block、改包掉线、IAT hook 掉线、托盘注入、pkt_panel、war3_data 改包。"
---

# pktspy —— 解密域封包滤镜（WPE 替身）

来源仓库：`https://github.com/Luckyliusu/pktspy`
本机工作目录：`E:\DS\pkt\wpe_plugin\`

## 什么时候用

- 要抓/改/伪造走 `ws2_32` 的加密封包（`war3_data` 信封：`"war3_data"` + 4B 长度 + body + `\0`，XOR `out[i]=in[i]^prev`）。
- 要 WPE 做不到的「先解密再匹配、改完用游戏自己的加密发出去」。
- 游戏一注入就掉线、需要定位是钩子数量 / 模块作用域 / 链路的问题。

## 快速路径

```bat
:: 构建（VS BuildTools x86），产物 pktspy13.dll + injector.exe + test_client.exe
cd /d E:\DS\pkt\wpe_plugin && build.bat pktspy13.dll

:: 注入
injector.exe --list
injector.exe War3.exe pktspy13.dll

:: 面板
python pkt_panel.py

:: 自测（回环服务 + 32 位客户端 + 注入 + 判分）
python test_e2e.py
```

注入成功的三行：

```
[CFG] 重载规则 N 条 | iat_modules=main
[INIT] 目标函数 4 个（最小集：send/recv/WSASend/WSARecv，extra_hooks=0）
[HOOK] 第 1 轮，安装 2 处 IAT
```

## filters.ini 关键键（DLL 每 250ms 看 mtime 热重载）

| 键 | 值 | 说明 |
| --- | --- | --- |
| `capture` | 0/1 | 原始密文落 `captures\` |
| `verify` | 0/1 | 改写后重加密再解回来逐字节比对，不一致原样透传 |
| `dedup_ms` | ms | 同 socket 同内容 N ms 内只处理一次 |
| `skip_mod` | 逗号子串 | 这些模块的 IAT 一律不碰（crashhunter,anticheat,tenprotect,gameguard,xigncode,protect） |
| `extra_hooks` | 0/1 | 0=4 钩子（send/recv/WSASend/WSARecv）；1=再加 closesocket/shutdown/connect |
| `iat_modules` | 空/`main`/逗号子串 | 空=全模块；main=只补主 exe；如 `war3,game` |
| `nohook` / `passive` | 0/1 | 对照组：只加载 / 钩子全装但零处理 |

规则 `[rN]`：`enable dir action match also from to inject count`。
`action`：`log`（放行）`block`（丢包）`modify`（**等长** from/to 原地覆盖）`setnum`（锚点后整数整段换，**变长**自动重算）`inject`（发另一条密文，原包丢弃，`count` 份）。
动作规则优先：先找第一条动作规则命中执行；没有才退回第一条 `log` 规则标注。
`recv` 方向在这游戏上钩不到（overlapped/IOCP 的 WSARecv 立刻返回 `WSA_IO_PENDING`），要拿下发得钩 `GetQueuedCompletionStatus`。

## 掉线排查阶梯（带数字）

1. **A 组（零注入干跑）** 也掉 → 与 DLL 无关，查链路（TCP 大厅 + UDP 房间双通道，中转/加速器让源地址时序对不上会踢）。
2. **B 组** `extra_hooks=0` + `iat_modules=main` + `skip_mod=…crashhunter…`：只补主 exe 2 处 IAT。
   日志要看到 `[IAT] War3.exe: send/recv` 2 行、`[HOOK] 第 1 轮，安装 2 处 IAT`；出现 `CrashHunter_PC3.dll` 或 `mswsock.dll` 说明是老逻辑。
3. **C 组** B 组仍掉：换 inline hook（改导出函数头 5 字节 E9）或手动映射注入（模块列表不出现 DLL 名）。

历史事实：旧版 `pktspy.dll` 4 目标能撑一段；`pktspy4`–`pktspy11` 7 目标 + 全模块扫描（把 `CrashHunter_PC3.dll` 的 send 也换了）→ 一接第一条包就断。降到 4 钩子不够，`iat_modules=main` 把补丁面从 9 处压到 2 处。

## 踩坑清单

- IAT 按**函数地址**比对，不按导入名（`OriginalFirstThunk` 可能为 0）。
- recv 必须流重组（24 socket × 70KB、`consume = pktEnd + tail`）。
- 长度字段在 `plain[bodyStart-4 .. bodyStart-1]`，不是 `bodyStart`。
- INI 用自写按字节解析（跳 BOM、去引号），`GetPrivateProfileStringA` 会读坏中文规则。
- `__declspec(thread) t_inHook` 防重入。
- 面板保存要保留 `[main]` 里不认识的键（`_MAIN_KEEP`），否则 `extra_hooks`/`iat_modules` 会被清掉。
- 面板挑 DLL 用 mtime 最新；重编后旧名 dll 会被误选导致“改了没效果”。

## 边界

规则 ≤ 32 条，inject ≤ 8KB，body 改写 ≤ 4000 字节；`modify` 只等长；send 不重组（一 send 多包解不出来）；只认 ws2_32/wsock32 导入表。
