# pktspy —— WPE 替身插件（解密后滤镜 + 自动改包 + 回封发送）

WPE Pro（WinsockPacketEditor）的过滤器跑在 socket 缓冲区上，看到的是密文，所以做不到
「先解密再匹配、改完再用游戏自己的加密发出去」。这个仓库是同一层的一套替代实现：
同样用 IAT Hook（`send / recv / WSASend / WSARecv`），但滤镜作用在**解密后的明文**上，
改写/伪造后的包用游戏自己的链式 XOR 重新加密再走原 socket 发出。

针对 Warcraft III 1.27a 在 KK 对战平台的 `war3_data` 信封：`XOR(out[i] = in[i]^prev, prev=in[i])`，
结构是 `"war3_data"` + 4 字节长度 + body + 结尾空字节。

---

## 目录

| 路径 | 内容 |
| --- | --- |
| `src/pktspy.cpp` | DLL 主源码：IAT hook、流重组、规则引擎、重封包、队列线程 |
| `src/injector.cpp` | 32 位注入器：`--list` / 按进程名 / 按 pid + 指定 dll |
| `src/test_client.cpp` | 32 位回环测试客户端（默认 `p1.hex`，可传别的 hex） |
| `src/pktspy13.snapshot.cpp` | v13 源码快照（与当前 `pktspy.cpp` 相同，留作对照） |
| `panel/pkt_panel.py` | tkinter 面板：进程下拉注入、规则表格、日志 tail、伪造下发 |
| `bin/pktspy13.dll` | 预编译产物（x86，214528 字节） |
| `bin/injector.exe` / `bin/test_client.exe` | 预编译注入器与测试客户端 |
| `config/filters.example.ini` | 配置模板（复制成 `pktspy.dll` 同目录的 `filters.ini` 使用） |
| `tests/test_server.py` / `tests/test_e2e.py` | 回显服务 + 端到端自测（自动起服务、起客户端、注入、判分） |
| `tests/count_test.hex` / `tests/p1.hex` | 测试包（`count":1234...` / 样例包） |
| `build/build.bat` | 用 VS BuildTools x86 工具链编译三个产物 |
| `build/run13.bat` | 一键：判 War3.exe、注入 pktspy13.dll、打印日志尾 |
| `skills/pktspy-iat-hook/SKILL.md` | 这套工具链整理成的可复用技能（踩坑、参数、排查阶梯） |

---

## 快速开始

```bat
:: 1. 编译（可选，仓库已带 bin）
cd build && build.bat pktspy13.dll

:: 2. 注入（bin 目录下）
injector.exe --list
injector.exe War3.exe pktspy13.dll
:: 或按 pid：injector.exe 12345 pktspy13.dll

:: 3. 看日志（注入成功的前几行）
powershell -NoProfile -Command "Get-Content pktspy.log -Tail 8"
```

注入成功的三行判定：

```
[CFG] 重载规则 N 条 | iat_modules=main
[INIT] 目标函数 4 个（最小集：send/recv/WSASend/WSARecv，extra_hooks=0）
[HOOK] 第 1 轮，安装 2 处 IAT
```

面板（给不想敲命令的时候用）：

```bat
python panel\pkt_panel.py
```

面板的 DLL 下拉按文件 **mtime** 取最新的 `pktspy*.dll`，标题栏显示当前选的 dll 名；
`filters.ini` 保存时会**保留 `[main]` 段里面板不认识的键**（`extra_hooks`、`iat_modules`、
`dedup_ms`、`skip_mod` 等），不会一保存就被清掉。

### 端到端自测

```bat
cd tests
python test_e2e.py
```

会打印四行判分：`hook 装上 / send 解出 / recv 解出 / 明文可读`。

---

## 配置 `filters.ini`

DLL 每 250ms 检查一次文件 mtime，改完自动重载（规则表格不用重开游戏）。

```ini
[main]
capture=1            ; 1 = 原始密文落盘到 captures\（默认 0）
verify=1             ; 1 = 每条改写后重加密再解回来逐字节比对，不一致就原样透传
dedup_ms=3000        ; 同 socket 同内容 N 毫秒内只处理一次（0 = 关）；被抑制的包原样放行
skip_mod=crashhunter,anticheat,tenprotect,gameguard,xigncode,protect
                     ; 模块名子串黑名单：这些模块的 IAT 一律不碰
extra_hooks=0        ; 0 = 只钩 send/recv/WSASend/WSARecv（4 个）；1 = 加上 closesocket/shutdown/connect（7 个）
iat_modules=main     ; 空 = 扫进程里所有模块；main = 只补主 exe；否则逗号子串（如 war3,game）
nohook=0             ; 1 = 加载 DLL 但不装任何钩子（对照组）
passive=0            ; 1 = 钩子全装但零处理（对照组）
```

### `extra_hooks` 与 `iat_modules` 为什么存在（掉线排查的核心）

- **钩子数量**：`extra_hooks=1` 时目标 7 个、补丁点从 2~4 处涨到 7~9 处。实测中平台侧
  反作弊模块（`CrashHunter_PC3.dll` 等）会对自己进程的导入表做校验，`send` 指针一变就掉线。
- **模块作用域**：全扫会把 `CrashHunter_PC3.dll` 里的 `send` 也换掉（`[IAT] CrashHunter_PC3.dll: send @…`）。
  `skip_mod` 先挡住，`iat_modules=main` 再进一步：只改主 exe 自己导入表里的 `send/recv`（2 处补丁）。
- 掉线不一定由 DLL 引起：做了「零注入干跑」对照（A 组）后如果也掉，说明是平台/链路侧。

### 规则段 `[rN]`

```ini
[r1]
enable=1             ; 0 = 停用；只有 enable=1 的规则参与
dir=send             ; send / recv / both
action=modify        ; log / block / modify / inject / setnum
match=草药被采摘      ; 解密后 body 的原字节子串（中文直接写 UTF-8）
also=                ; 可选：第二个必须同时命中的子串
from=草药被采摘       ; modify / setnum 用；modify 要求 len(from)==len(to)
to=回春散
inject=              ; inject 用：整条密文十六进制（含 war3_data 信封与结尾 0x00）
count=1              ; inject 发几份；setnum 用第几处（1 = 第一个）
```

动作语义：

| action | 原始包 | 之后 |
| --- | --- | --- |
| `log` | 放行 | 日志多一条 `DIR=… RULE=r1 ACT=0 TEXT=<明文>` |
| `block` | 扔掉（send 伪装成功；recv 返回 `WSAEWOULDBLOCK`） | 两端都收不到 |
| `modify` | 等长改写后重封包再发 | `[MOD] r1 已改写并重封包：1234 → 9999` |
| `inject` | 丢弃 | `[INJ] r3 追加发送 N 字节 (ret=N)`，可 `count` 连发 |
| `setnum` | 重算长度后重封包再发（**可变长**） | `[SET] r1 count": 第 1 处数字 -> 9` |

匹配优先级：先在 `enable=1` 的规则里找第一条**动作类**（block/modify/inject/setnum）命中并执行；
没有动作规则命中时才退回第一条纯 `log` 规则做标注。所以「全记一条 log」不会挡住后面的改包规则。

`setnum`：`match` 写锚点（如 `count":`），引擎跳过空白把紧跟的整数（可带负号、任意位数）整段换成 `to`，
长度字段自动重算 —— `count":12345` 能变成 `count":9`。

`modify`：`from`/`to` 必须等长，原地覆盖不改长度；不等长会 `[WARN]` 并跳过该规则。
写回后默认 `verify=1` 会重加密再解回来逐字节比对，不一致（含 `body_sane` 检查）就退回原包。

---

## 手动伪造下发（等价 WPE 的 Send）

1. 面板：选模板 →「载入明文」→ 改 JSON →「加密并下发」→ 写 `queue\<毫秒>.pkt`；
2. DLL 250ms 内取到文件，用**最近一次处理过且仍活着的 socket** 发出后删文件；
3. 或者直接往 `queue\` 里丢 `<任意名>.pkt`（十六进制文本）。

改 body 长度会让长度字段（`bodyStart-4` 到 `bodyStart-1`）自动重算。
没有活连接时日志写 `[QUEUE] 无可用 socket 或内容为空`。

---

## 日志字段

```
[DIR=send SOCK=268 WIRE=189 BODY=89 RULE=r1 ACT=2 TEXT={"data":{…}}]
```

- `WIRE` 整包字节数，`BODY` 明文 body 长度，`RULE=-` 无规则命中，`ACT=0/1/2/3/4` 对应 log/block/modify/inject/setnum；
- `[PASSTHRU] 原样直发 …` 每 10 秒心跳统计：完全没动过的包计数（`verify` 退回、`dedup` 抑制都算透传）；
- `[QUEUE] 扫描 …` 队列轮询心跳（每 5 秒，无文件也会打）；
- `[WARN] … 定位失败` / `[WARN] … 找不到数字`：规则命中但改写失败，包已原样放行。

---

## 实现要点（踩过的坑）

- **IAT Hook 按函数地址比对，不按导入名**：有些导入表 `OriginalFirstThunk` 为 0，按名字只能命中 `mswsock.dll` 的 `WSARecv`。
- **recv 流重组**：TCP 会把多包合成一次 recv、也会送半个包。`handle_recv_stream` 按 socket 缓存（最多 24 个 socket × 70KB），凑齐 `bodyStart+bodyLen` 才处理，按 `consume = pktEnd + tail` 切走。
- **长度字段在 `plain[bodyStart-4 .. bodyStart-1]`**：写到 `bodyStart` 会让 body 前 4 字节变长度值，解出 `\x88\x00\x00\x00{"data"…` 这样的垃圾前缀。
- **INI 自己按字节解析**（`read_ini_raw`，跳 BOM、去引号）：`GetPrivateProfileStringA` 按 ANSI 读会把中文规则读坏。
- **日志 `TEXT` 只转义 `<0x20` 和 `0x7f`**，UTF-8 字节原样透传，中文可读、`\x00` 不截断。
- **重入保护用 `__declspec(thread)`**（`t_inHook`）：注入线程里调 `real_send` 不会再被自己钩住。
- **`verify` 自检**：改写后重加密→再解析→逐字节比对（`rebuild_selfcheck`），`body_sane` 卡控制字符比例；任一不过就退回原包并计 `PASSTHRU`。

## 已知边界

- 只处理走 `ws2_32.dll` / `wsock32.dll` **导入表**的 send/recv/WSASend/WSARecv。静态链接 ws2_32 或别的传输层要另加钩点。
- **recv 方向在这游戏上钩不到数据**：它用 overlapped / IOCP 的 `WSARecv`，调用立刻返回 `WSA_IO_PENDING`，数据由完成端口投递。要拿下发方向得钩 `GetQueuedCompletionStatus`（kernel32）或完成回调。
- `send` 侧不做重组（一次 send 一个包）；一个 send 里塞多个包会解不出来，日志留 `RAW`。
- `modify` 只做等长替换；变长用 `setnum` 或 `inject`。
- 数量上限：规则 ≤ 32 条；`inject` 单包 ≤ 8KB；body 改写上限 4000 字节。

## 版本史

| 版本 | 改动 |
| --- | --- |
| v1–v3 | 基础 IAT hook + 规则引擎 + 日志；`build.bat`/`swap.bat` |
| v4–v7 | 加 CrashHunter 等模块跳过（`skip_mod`）；`extra_hooks` 7 目标（closesocket/shutdown/connect）→ 掉线诱因 |
| v8–v11 | `dedup_ms`、`verify` 自检、`body_sane` 透传保证、面板保留未知 `[main]` 键、`capture` 落盘 |
| v12 | 重新加 `extra_hooks=0` 最小 4 钩子 |
| **v13** | 加 `iat_modules`（空/`main`/逗号子串）；`main` 时只补主 exe 2 处 IAT；`[CFG]` 日志带 `iat_modules` |

预编译产物对应的 DLL 名是 `pktspy13.dll`（SHA256 `a49011037d67e9c6a9bc66f9c5dd60df86ae28fdb90324f1b30123825be24d36`）。
