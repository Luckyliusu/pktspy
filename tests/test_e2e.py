"""端到端自测：起回显服务 -> 起 32 位客户端 -> 注入 pktspy.dll -> 看日志里有没有解密结果。

验证三件事：
  1. IAT hook 装上了（日志有 [HOOK] ... 安装 N 处）
  2. send 出去的信封被解开（DIR=send ... TEXT= 里有 JSON）
  3. recv 回来的同一包也被解开（DIR=recv ...）
"""
import os, sys, time, shutil, subprocess

HERE = os.path.dirname(os.path.abspath(__file__))
BIN = os.path.abspath(os.path.join(HERE, "..", "bin"))
LOG = os.path.join(BIN, "pktspy.log")
INI = os.path.join(BIN, "filters.ini")
if not os.path.exists(INI):
    open(INI, "w", encoding="utf-8").write("[main]\ncapture=1\nverify=1\nextra_hooks=0\niat_modules=main\n")

if os.path.exists(LOG):
    os.remove(LOG)

print("[1] 起回显服务")
srv = subprocess.Popen([sys.executable, os.path.join(HERE, "test_server.py")],
                       cwd=HERE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
time.sleep(1.0)

print("[2] 起 32 位客户端（连上后睡 6 秒）")
cli = subprocess.Popen([os.path.join(BIN, "test_client.exe"), os.path.join(HERE, "count_test.hex")], cwd=BIN,
                       stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
time.sleep(2.0)

print("[3] 注入 pktspy.dll")
inj = subprocess.run([os.path.join(BIN, "injector.exe"), "test_client.exe", "pktspy13.dll"],
                     cwd=BIN, capture_output=True, text=True)
print("   ", inj.stdout.strip().replace("\n", "\n    "))

print("[4] 等客户端发包 + 收包")
time.sleep(9)

try:
    cli.kill()
except Exception:
    pass
try:
    srv.kill()
except Exception:
    pass

print("\n[5] pktspy.log：")
if not os.path.exists(LOG):
    print("   !! 没生成日志，dll 没跑起来")
else:
    txt = open(LOG, encoding="utf-8", errors="replace").read()
    print(txt)

print("[6] 判定")
low = txt if os.path.exists(LOG) else ""
ok_hook = "安装" in low and "处 IAT" in low
ok_send = "DIR=send" in low and "count" in low
ok_dec = "TEXT=" in low
print("   hook 装上 :", ok_hook)
print("   send 解出 :", "DIR=send" in low)
print("   recv 解出 :", "DIR=recv" in low)
print("   明文可读  :", "1234" in low)
print("\n结果:", "通过" if all([ok_hook, "DIR=send" in low, "草药被采摘" in low]) else "看上面日志")
