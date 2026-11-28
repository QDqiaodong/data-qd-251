"""本地演示：EDNS 上限、UDP 截断 -> TCP 回退、按调用截短、完整响应缓存。

fixture 全部监听 127.0.0.1，不访问公网。
"""
import socket
import struct
import threading
from dns_cache import DNSCache


def qname(name):
    return b"".join(bytes([len(x)]) + x for x in name.split(b".")) + b"\0"


def query(txid, name, udp_size=None):
    q = struct.pack("!HHHHHH", txid, 0x0100, 1, 0, 0, udp_size is not None)
    q += qname(name) + struct.pack("!HH", 1, 1)
    if udp_size is not None:
        q += b"\0" + struct.pack("!HHIH", 41, udp_size, 0, 0)
    return q


def txt_record(ttl, n):
    return b"\xc0\x0c" + struct.pack("!HHIH", 16, 1, ttl, n + 1) + bytes([n]) + b"x" * n


def response(query, answers, tc=False):
    end = 12
    while query[end]:
        end += query[end] + 1
    end += 5
    flags = 0x8180 | (0x0200 if tc else 0)
    return (query[:2] + struct.pack("!HHHHH", flags, 1, len(answers), 0, 0)
            + query[12:end] + b"".join(answers))


def main():
    udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    udp.bind(("127.0.0.1", 0))
    tcp = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    tcp.bind(("127.0.0.1", udp.getsockname()[1]))
    tcp.listen(4)
    stop = threading.Event()
    counts = {"udp": 0, "tcp": 0}
    answers = [txt_record(300, 200) for _ in range(4)]  # 完整答案 885 字节

    def udp_loop():  # UDP 一律回截断包（TC=1）
        while not stop.is_set():
            udp.settimeout(0.05)
            try:
                packet, addr = udp.recvfrom(65535)
            except socket.timeout:
                continue
            counts["udp"] += 1
            udp.sendto(response(packet, [], tc=True), addr)

    def tcp_loop():  # TCP 返回完整答案（两字节长度前缀帧）
        while not stop.is_set():
            tcp.settimeout(0.05)
            try:
                conn, _ = tcp.accept()
            except socket.timeout:
                continue
            with conn:
                conn.settimeout(2)
                (length,) = struct.unpack("!H", conn.recv(2))
                q = b""
                while len(q) < length:
                    q += conn.recv(length - len(q))
                counts["tcp"] += 1
                msg = response(q, answers)
                conn.sendall(struct.pack("!H", len(msg)) + msg)

    threads = [threading.Thread(target=f, daemon=True) for f in (udp_loop, tcp_loop)]
    for t in threads:
        t.start()
    try:
        cache = DNSCache(udp.getsockname())
        small = cache.resolve(query(1, b"service.example", 512))
        large = cache.resolve(query(2, b"SERVICE.EXAMPLE", 1232))
        assert counts == {"udp": 1, "tcp": 1}, counts
        assert small[2] & 0x02 and len(small) <= 512
        assert not large[2] & 0x02 and len(large) > 512
        assert b"SERVICE" in large
        print(f"UDP 截断 -> TCP 取回完整答案：上限 512 的调用收到 {len(small)} 字节（TC=1，按 RR 边界截短）；")
        print(f"同一问题换上限 1232、不同 ID 与大小写再查：命中同一缓存，收到完整 {len(large)} 字节；")
        print(f"上游 UDP/TCP 各请求 {counts['udp']}/{counts['tcp']} 次。")
    finally:
        stop.set()
        for t in threads:
            t.join()
        udp.close()
        tcp.close()


if __name__ == "__main__":
    main()
