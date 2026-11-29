"""本地演示：跨别名与直接查询复用终点事实、否定缓存、容量与上游失败。

fixture 仅监听 127.0.0.1，不访问公网；使用手动推进的假时钟，无 sleep。
运行：python3 demo_reuse.py
"""
import socket
import struct
import threading
from dns_cache import DNSCache, _name_end

A, AAAA = 1, 28
AAAA_OLD = bytes(range(16))
AAAA_NEW = bytes(range(16, 32))


def qname(name):
    return b"".join(bytes([len(x)]) + x for x in name.split(b".")) + b"\0"


def query(txid, name, qtype):
    return struct.pack("!HHHHHH", txid, 0x0100, 1, 0, 0, 0) + qname(name) + struct.pack("!HH", qtype, 1)


def ptr(off):
    return struct.pack("!H", 0xC000 | off)


def suffix_off(packet, label):
    pos = 12
    while packet[pos]:
        if packet[pos + 1:pos + 1 + packet[pos]] == label:
            return pos
        pos += 1 + packet[pos]
    raise ValueError(label)


def cname(packet, prefix, ttl):  # QNAME -> prefix.example，后缀用压缩指针
    rdata = bytes([len(prefix)]) + prefix + ptr(suffix_off(packet, b"example"))
    return b"\xc0\x0c" + struct.pack("!HHIH", 5, 1, ttl, len(rdata)) + rdata


def addr(packet, qtype, ttl, rdata, prefix=None):
    owner = b"\xc0\x0c" if prefix is None else bytes([len(prefix)]) + prefix + ptr(suffix_off(packet, b"example"))
    return owner + struct.pack("!HHIH", qtype, 1, ttl, len(rdata)) + rdata


def soa(packet, ttl, minimum):
    off = suffix_off(packet, b"example")
    rdata = b"\x03ns1" + ptr(off) + b"\x0ahostmaster" + ptr(off) + struct.pack("!IIIII", 1, 7200, 3600, 1209600, minimum)
    return ptr(off) + struct.pack("!HHIH", 6, 1, ttl, len(rdata)) + rdata


def reply(packet, answers=(), authorities=(), rcode=0):
    end = 12
    while packet[end]:
        end += packet[end] + 1
    end += 5
    return (packet[:2] + struct.pack("!HHHHH", 0x8180 | rcode, 1, len(answers), len(authorities), 0)
            + packet[12:end] + b"".join(answers) + b"".join(authorities))


def main():
    udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    udp.bind(("127.0.0.1", 0))
    stop = threading.Event()
    routes, queries = {}, []

    def loop():
        while not stop.is_set():
            udp.settimeout(0.05)
            try:
                packet, address = udp.recvfrom(65535)
            except socket.timeout:
                continue
            pos, name = _name_end(packet, 12)
            qtype = struct.unpack_from("!H", packet, pos)[0]
            queries.append((name, qtype))
            builder = routes.get((name, qtype))
            if builder:
                udp.sendto(builder(packet), address)

    thread = threading.Thread(target=loop, daemon=True)
    thread.start()

    class Clock:
        value = 0.0
        def __call__(self):
            return self.value

    clock = Clock()
    cache = DNSCache(udp.getsockname(), clock=clock, timeout=0.5)
    try:
        # t=0：两个别名回答各自只带来终点 edge.example 的一半事实
        routes[b"short.example", A] = lambda q: reply(q, [cname(q, b"edge", 40)], [soa(q, 20, 5)])
        routes[b"longalias.example", AAAA] = lambda q: reply(
            q, [cname(q, b"edge", 30), addr(q, AAAA, 60, AAAA_OLD, b"edge")])
        cache.resolve(query(1, b"short.example", A))       # CNAME + NODATA(min(20,5)=5)
        cache.resolve(query(2, b"longalias.example", AAAA))  # CNAME + AAAA(ttl 60)
        clock.value = 2
        cache.resolve(query(3, b"short.example", AAAA))     # 本地合成：CNAME 38 + AAAA 58
        cache.resolve(query(4, b"longalias.example", A))    # 本地合成：CNAME 28 + SOA 3
        cache.resolve(query(5, b"edge.example", AAAA))      # 直接查终点：AAAA 58，无 CNAME
        assert len(queries) == 2
        print("t=2  交叉查两个别名与终点：全部由共享事实本地合成，上游仍只有 2 次请求")

        # t=5：终点被上游撤掉（NXDOMAIN，min(20,8)=8），两个类型的旧结果同时失效
        clock.value = 5
        nx = lambda q: reply(q, authorities=[soa(q, 20, 8)], rcode=3)
        routes[b"edge.example", A] = routes[b"edge.example", AAAA] = nx
        cache.resolve(query(6, b"edge.example", A))
        clock.value = 6
        for i, name in enumerate((b"edge.example", b"short.example", b"longalias.example")):
            r = cache.resolve(query(10 + i, name, AAAA))    # 本地 NXDOMAIN，SOA 7
            assert r[3] & 0x0F == 3
        assert len(queries) == 3
        print("t=6  终点 NXDOMAIN：直接入口与两个别名都本地返回 NXDOMAIN（别名仍带各自 CNAME）")

        # t=13：否定到期，名字恢复；仍有效的别名立即复用新地址
        clock.value = 13
        routes[b"edge.example", AAAA] = lambda q: reply(q, [addr(q, AAAA, 60, AAAA_NEW)])
        cache.resolve(query(20, b"edge.example", AAAA))     # 否定过期 -> 回上游取新地址
        assert queries[-1] == (b"edge.example", AAAA)
        n = len(queries)
        r = cache.resolve(query(21, b"short.example", AAAA))
        assert AAAA_NEW in r                                 # 复用的是新地址，不是旧缓存
        assert len(queries) == n
        print("t=13 否定到期后重查取得新地址；仍有效的别名随即复用（上游次数未增加）")

        # 容量：capacity=1 存不下"别名关系 + 终点地址"两个事实
        small = DNSCache(udp.getsockname(), clock=clock, capacity=1, timeout=0.5)
        routes[b"aliasb.example", A] = lambda q: reply(
            q, [cname(q, b"edge", 40), addr(q, A, 60, b"\x0a\x00\x00\x01", b"edge")])
        small.resolve(query(30, b"aliasb.example", A))      # 答案照常交付
        small.resolve(query(31, b"edge.example", A))        # 终点地址仍在（本地命中）
        n = len(queries)
        small.resolve(query(32, b"aliasb.example", A))      # 别名关系已被淘汰 -> 回上游
        assert len(queries) == n + 1
        print("容量 1：别名关系被终点地址挤出后，别名查询重新回到上游")

        # 上游失败：异常原样抛给调用者，已有事实不受影响
        routes[b"edge.example", A] = None                   # 上游沉默
        try:
            cache.resolve(query(40, b"edge.example", A))
        except socket.timeout:
            print("上游超时：socket.timeout 原样抛给调用者，缓存状态不变")
        r = cache.resolve(query(41, b"short.example", AAAA))
        assert AAAA_NEW in r
        print("失败之后：仍有效的共享事实继续本地应答")
    finally:
        stop.set()
        thread.join()
        udp.close()


if __name__ == "__main__":
    main()
