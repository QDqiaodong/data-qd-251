import socket, struct, threading
from dns_cache import DNSCache


def main():
    upstream = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); upstream.bind(("127.0.0.1", 0))
    stop = threading.Event(); received = []
    def serve():
        while not stop.is_set():
            upstream.settimeout(.05)
            try: packet, address = upstream.recvfrom(512)
            except socket.timeout: continue
            received.append(packet); pos = 12
            while packet[pos]: pos += packet[pos] + 1
            end = pos + 5
            response = packet[:2] + struct.pack("!HHHHH", 0x8180, 1, 1, 0, 0) + packet[12:end]
            response += b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 30, 4) + b"\xc0\x00\x02\x07"
            upstream.sendto(response, address)
    thread = threading.Thread(target=serve); thread.start()
    try:
        cache = DNSCache(upstream.getsockname())
        def q(txid): return struct.pack("!HHHHHH", txid, 0x0100, 1, 0, 0, 0) + b"\x07service\x07example\0" + struct.pack("!HH", 1, 1)
        a, b = cache.resolve(q(1)), cache.resolve(q(2))
        assert len(received) == 1 and a[:2] == q(1)[:2] and b[:2] == q(2)[:2] and b[-4:] == b"\xc0\x00\x02\x07"
        print(f"两次 UDP DNS 查询 → 上游 {len(received)} 次；缓存回复 ID={int.from_bytes(b[:2], 'big')}，TTL={struct.unpack_from('!I', b, len(b)-10)[0]}")
    finally:
        stop.set(); thread.join(); upstream.close()

if __name__ == "__main__": main()
