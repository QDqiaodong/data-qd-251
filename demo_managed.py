"""本地演示：托管模式的合并、排队、撤销与路由滚动切换。

两个 scripted 上游都只监听 127.0.0.1，不访问公网；线程同步点用 Event，
不使用 sleep。运行：python3 demo_managed.py
"""
import socket
import struct
import threading

from dns_cache import DNSCache, DNSBusyError, _name_end


def qname(name):
    return b"".join(bytes([len(x)]) + x for x in name.split(b".")) + b"\0"


def query(txid, name, udp_size=None):
    q = struct.pack("!HHHHHH", txid, 0x0100, 1, 0, 0, udp_size is not None)
    q += qname(name) + struct.pack("!HH", 1, 1)
    if udp_size is not None:
        q += b"\0" + struct.pack("!HHIH", 41, udp_size, 0, 0)
    return q


def question_of(packet):
    pos, name = _name_end(packet, 12)
    return name


def q_end(packet):
    pos, _ = _name_end(packet, 12)
    return pos + 4


def answer_ip(message):
    """First Answer A record's rdata (compressed owner = 2-byte pointer)."""
    start = q_end(message) + 2 + 10   # owner ptr + TYPE/CLASS/TTL/RDLENGTH
    return bytes(message[start:start + 4])


def answer(packet, ip, tc=False):
    end = q_end(packet)
    if tc:
        return packet[:2] + struct.pack("!HHHHH", 0x8380, 1, 0, 0, 0) + packet[12:end]
    return (packet[:2] + struct.pack("!HHHHH", 0x8180, 1, 1, 0, 0)
            + packet[12:end]
            + b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 300, 4) + ip)


class Upstream:
    """回环 UDP+TCP 上游；blue.test 走 TCP 回退并在演示中挂起。"""

    def __init__(self, ip, hold_tcp=False):
        self.ip = ip
        self._hold = threading.Event()
        self.hold_tcp = hold_tcp
        self.partial = threading.Event()
        self.udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.udp.bind(("127.0.0.1", 0))
        self.tcp = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.tcp.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.tcp.bind(("127.0.0.1", self.udp.getsockname()[1]))
        self.tcp.listen(8)
        self.address = self.udp.getsockname()
        self._stop = threading.Event()
        self.held = []
        for target in (self._udp_loop, self._tcp_loop):
            threading.Thread(target=target, daemon=True).start()

    def _udp_loop(self):
        while not self._stop.is_set():
            self.udp.settimeout(0.05)
            try:
                packet, addr = self.udp.recvfrom(65535)
            except socket.timeout:
                continue
            except OSError:
                return
            tc = question_of(packet) == b"live.blue.test"
            self.udp.sendto(answer(packet, self.ip, tc=tc), addr)

    def _tcp_loop(self):
        while not self._stop.is_set():
            self.tcp.settimeout(0.05)
            try:
                conn, _ = self.tcp.accept()
            except socket.timeout:
                continue
            except OSError:
                return
            threading.Thread(target=self._conn, args=(conn,), daemon=True).start()

    def _conn(self, conn):
        conn.settimeout(3)
        (length,) = struct.unpack("!H", conn.recv(2))
        message = conn.recv(length)
        response = answer(message, self.ip)
        framed = struct.pack("!H", len(response)) + response
        conn.sendall(framed[:7])          # 部分帧：等演示放行
        if self.hold_tcp:
            self.partial.set()
            self._hold.wait(5)
        conn.sendall(framed[7:])
        conn.close()

    def release_tcp(self):
        self._hold.set()

    def close(self):
        self._stop.set()
        for conn in self.held:
            try:
                conn.close()
            except OSError:
                pass
        self.udp.close()
        self.tcp.close()


def main():
    old = Upstream(b"\x0a\x00\x00\x01", hold_tcp=True)
    new = Upstream(b"\x0a\x00\x00\x02")
    cache = DNSCache(old.address, max_active=1, max_pending=2, timeout=2.0)
    try:
        cache.replace_routes(old.address, {"blue.test": old.address})
        # 合并：同名的两个调用只产生一次上游交换，各收各的响应。
        a = cache.submit(query(1, b"live.blue.test"))
        b = cache.submit(query(2, b"LIVE.BLUE.TEST", udp_size=1232))
        assert old.partial.wait(3), "旧 TCP 应已进入回退并停在部分帧"
        # 队列占满后，新问题得到 DNSBusyError；撤销自己的请求即可释放。
        queued = cache.submit(query(3, b"queued.blue.test"))
        doomed = cache.submit(query(4, b"cancel.blue.test"))
        try:
            cache.submit(query(5, b"overflow.blue.test"))
        except DNSBusyError:
            print("队列已满：submit() 抛出 DNSBusyError，稍后重试或撤销不需要的请求")
        assert doomed.cancel()
        print("撤销一个未交付调用：立即释放队列名额，该调用者 result() 抛 CancelledError")

        # 换表：正在 TCP 中的旧交换仍向原调用者交付；排空凭据等待其套接字关闭。
        drain = cache.replace_routes(new.address, {"blue.test": new.address})
        new_live = cache.submit(query(6, b"live.blue.test"))
        assert not drain.done(), "旧 TCP 未完成，凭据不应完成"
        print("换表后：旧 TCP 仍在进行，排空凭据仍未完成，旧交换仍占名额", cache.work_counts())
        old.release_tcp()
        for msg in (a.result(), b.result()):
            assert answer_ip(msg) == b"\x0a\x00\x00\x01"
        drain.result()
        print("旧 TCP 完成 -> 排空凭据完成：旧地址可以下线")
        assert answer_ip(new_live.result()) == b"\x0a\x00\x00\x02"
        print("切换后同一问题的请求改由新上游应答（不同答案）")
    finally:
        cache.close()
        old.close()
        new.close()
    print("close() 返回：所有已接收调用与已开始交换都已收尾")


if __name__ == "__main__":
    main()
