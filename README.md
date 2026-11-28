# UDP DNS Response Cache

面向本地调用方的 DNS 转发缓存，支持 EDNS0 UDP 载荷协商与截断 TCP 回退。缓存键为标准问题名（大小写不敏感）、QTYPE、QCLASS 与 RD 位；不含事务 ID、QNAME 线缆大小写和 OPT CLASS，因此不同 UDP 上限的调用共享同一条目。只缓存通过校验的完整未截断响应；命中时按调用改写事务 ID 与 question，按单调时钟递减全部 RR 的 TTL，到期重查上游。

## 行为契约

- 查询：单问题标准查询，可不带附加记录或恰带一个 OPT（root owner、版本 0、无 options）。OPT CLASS 声明调用者可接收的 UDP 上限：低于 512 按协议下限 512 处理，高于 4096 拒绝；多个 OPT、非 OPT 附加记录、非空 options、长度不符、非 0 版本均在访问网络前以 `ValueError` 拒绝。
- 上游：转发时保留问题语义并附带 OPT CLASS=4096，以取回尽量完整的答案（无 EDNS 的旧调用同样如此，但其本地交付上限仍是 512）。上游响应须匹配事务 ID、问题名、QTYPE、QCLASS、opcode 且 QR 置位，结构必须完整，否则 `ValueError` 且不缓存。
- TCP 回退：UDP 响应 TC=1 时不转发也不缓存该截断包，对同一上游地址用 TCP 重试同一请求（两字节网络序长度前缀；零长度、截断帧、仍带 TC 的响应均 `ValueError`）。TCP 超时与 socket 错误原样传播，绝不回退到截断的 UDP 答案。
- 按调用交付：响应保留调用者的 question 大小写、事务 ID、RD 位与 EDNS 存在性（OPT 回显版本 0、无选项、CLASS 为调用者上限）。完整响应超过该调用上限时按 RR 边界截短：保留 header/question/OPT，依次保留完整的 Answer/Authority/Additional 记录，不留半条记录，更新各 section 计数并置 TC；未截短时清除 TC。截短只影响本次返回，不污染缓存内容或其他调用。
- 缓存与容量：条目寿命取完整响应全部 RR 的最小 TTL（小上限调用看不到低 TTL 记录不影响到期）。默认最多 16 条（`capacity` 参数可覆盖），缓存报文总量 ≤ 64 KiB（只计 DNS 报文字节，不计 Python 对象开销）。插入时先扣除同键旧载荷，再按"到期最早、并列按插入先后"依次淘汰，直到同时满足条目数与字节预算；单条响应超过字节预算则不缓存。零 TTL 与非 NOERROR 响应不缓存。
- 仅 IPv4、单上游、单问题；不做递归解析、DNSSEC、EDNS options、DNS Cookie、负缓存。格式错误抛 `ValueError`，超时与 socket 错误原样抛出。

## 本地示例

`python3 demo.py` 启动本地 UDP+TCP fixture（不访问公网）：UDP 一律回 TC 截断包，TCP 返回 4 条 TXT 记录的完整答案（885 字节）。

```python
cache = DNSCache(("127.0.0.1", PORT))
small = cache.resolve(edns_query(1, b"service.example", udp_size=512))
# UDP 响应 TC=1 -> 缓存改走 TCP 取回完整答案 -> 本调用收到按 RR 边界
# 截短、带 TC 的 470 字节（只含放得出的完整记录 + OPT）
large = cache.resolve(edns_query(2, b"SERVICE.EXAMPLE", udp_size=1232))
# 命中同一完整缓存条目：收到完整 896 字节，question 大小写与 ID 按本调用改写
# 上游 UDP/TCP 各只请求 1 次
```

## 测试

Python 3.9+，仅标准库，不访问公网：`python3 -m unittest discover -s tests -v`。
