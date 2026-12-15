import socket, sys, threading, time

PORT = 18080

def serve():
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", PORT))
    srv.listen(5)
    print("[server] listening %d" % PORT, flush=True)
    while True:
        try:
            c, a = srv.accept()
        except OSError:
            break
        def h(c=c):
            with c:
                while True:
                    try:
                        d = c.recv(65536)
                    except OSError:
                        break
                    if not d:
                        break
                    print("[server] recv %d bytes: %s" % (len(d), d[:16].hex().upper()), flush=True)
                    c.sendall(d)          # 原样回显，触发客户端的 recv 路径
        threading.Thread(target=h, daemon=True).start()

if __name__ == "__main__":
    serve()
