# UDP DNS Response Cache

面向本地调用方的 DNS 转发缓存，支持 EDNS0 UDP 载荷协商与截断 TCP 回退。缓存键为标准问题名（大小写不敏感）、QTYPE、QCLASS 与 RD 位；不含事务 ID、QNAME 线缆大小写和 OPT CLASS，因此不同 UDP 上限的调用共享同一条目。只缓存通过校验的完整未截断响应；命中时按调用改写事务 ID 与 question，按单调时钟递减全部 RR 的 TTL，到期重查上游。

## 行为契约

- 查询：单问题标准查询，可不带附加记录或恰带一个 OPT（root owner、版本 0、无 options）。OPT CLASS 声明调用者可接收的 UDP 上限：低于 512 按协议下限 512 处理，高于 4096 拒绝；多个 OPT、非 OPT 附加记录、非空 options、长度不符、非 0 版本均在访问网络前以 `ValueError` 拒绝。
- 上游：转发时保留问题语义并附带 OPT CLASS=4096，以取回尽量完整的答案（无 EDNS 的旧调用同样如此，但其本地交付上限仍是 512）。上游响应须匹配事务 ID、问题名、QTYPE、QCLASS、opcode 且 QR 置位，结构必须完整，否则 `ValueError` 且不缓存。
- TCP 回退：UDP 响应 TC=1 时不转发也不缓存该截断包，对同一上游地址用 TCP 重试同一请求（两字节网络序长度前缀；零长度、截断帧、仍带 TC 的响应均 `ValueError`）。TCP 超时与 socket 错误原样传播，绝不回退到截断的 UDP 答案。
- 按调用交付：响应保留调用者的 question 大小写、事务 ID、RD 位与 EDNS 存在性（OPT 回显版本 0、无选项、CLASS 为调用者上限）。完整响应超过该调用上限时按 RR 边界截短：保留 header/question/OPT，依次保留完整的 Answer/Authority/Additional 记录，不留半条记录，更新各 section 计数并置 TC；未截短时清除 TC。截短只影响本次返回，不污染缓存内容或其他调用。
- 缓存与容量：整份回答的条目寿命取完整响应全部 RR 的最小 TTL（小上限调用看不到低 TTL 记录不影响到期）。默认最多 16 条（`capacity` 参数可覆盖），缓存报文总量 ≤ 64 KiB（只计 DNS 报文字节，不计 Python 对象开销）。插入时先扣除同键旧载荷，再按"到期最早、并列按插入先后"依次淘汰，直到同时满足条目数与字节预算；单条响应超过字节预算则不缓存。不属于可复用形状的零 TTL 或非 NOERROR 响应不缓存（可复用形状见下节）。
- 仅 IPv4、单上游、单问题；不做递归解析、DNSSEC、EDNS options、DNS Cookie。格式错误抛 `ValueError`，超时与 socket 错误原样抛出。

## 跨回答复用（IN 类 A/AAAA）

对 IN 类 A/AAAA 查询，通过完整校验且形状合格的上游回答不再按问题整份保存，而是分解为可独立复用的事实（作用域按 QCLASS 与 RD 位隔离，名字按不区分大小写的完整 DNS 名比较）：

- **别名关系**：Answer 中从问题名出发的一跳 CNAME。按 CNAME TTL 计时，A 与 AAAA 查询共用。
- **终点地址组**：同一终点名（问题名或该 CNAME 目标）、同一查询类型的 1–16 条地址记录，不带 Authority，Additional 至多一条 OPT。整组按最短 TTL 到期，各记录按收到时间分别递减。
- **否定结果**：Answer 除该一跳 CNAME 外为空，Authority 恰为一条 IN SOA（owner 按标签比较是终点本身或其祖先），Additional 至多一条 OPT。NOERROR 为 NODATA，只覆盖本类型；NXDOMAIN 覆盖两个类型。可用时长与对外 SOA TTL 均取 min(SOA TTL, MINIMUM)。

命中规则：直接查终点只交付终点结果；查别名需别名关系与对应终点结果同时有效，Answer 先放该别名的 CNAME；缺任何一部分就把调用者的原问题送往上游（不另查终点）。别名与终点分别老化，到达期限即过期；零 TTL 事实只用于本次返回（仍使冲突旧数据失效）。压缩名字在提取时解码、合成时重新编码，跨回答复用后解码出的名字、地址与 SOA 内容保持正确。合成响应 QR 置位、RCODE 与 RA 取自终点证据、不声称 AA/AD；事务 ID、question、RD、OPT 回显与按上限截短规则与整份回答一致。

更替规则（一次回答中的关系与终点变化对其他 `resolve()` 整体生效）：新终点证据替换同名同作用域的冲突旧数据——NODATA 只替换本类型肯定结果；NXDOMAIN 使终点两个类型的地址、NODATA 与按问题保存的旧回答同时失效，仍有效的入站别名保留，可继续用于交付 NXDOMAIN 或名字恢复后的新地址；别名回答带来的新地址/NODATA 同样使旧 NXDOMAIN 失效。名字在别名与终点角色间转换时退出旧角色，改指向只认新目标。无合格 SOA 的否定、SERVFAIL、多跳别名、其它类型或形状之外的回答不提取任何事实，沿用整份回答行为；上游失败无状态副作用，已有的有效结果仍可使用。

容量：一个别名关系、一组终点地址、一项否定结果、一份普通回答各占一个条目；事实按合成线缆长度（名字不压缩）与整份回答一起计入 64 KiB 预算。新条目总是准入（单条超过字节预算除外），按"到期最早、并列按插入先后"淘汰旧条目腾出空间。一次交换取得的答案照常交付，即使容量无法留存全部事实；必要事实被汰掉后，依赖它的别名查询回到上游。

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

`python3 demo_reuse.py` 演示跨回答复用（本地 fixture + 假时钟，不访问公网）：

```python
cache = DNSCache(("127.0.0.1", PORT), clock=clock)
cache.resolve(query(1, b"short.example", A))       # 上游：CNAME->edge + NODATA(min(20,5)=5)
cache.resolve(query(2, b"longalias.example", AAAA)) # 上游：CNAME->edge + AAAA(ttl 60)
clock.value = 2
cache.resolve(query(3, b"short.example", AAAA))     # 本地合成：CNAME 38 + AAAA 58
cache.resolve(query(4, b"edge.example", AAAA))      # 直接查终点：AAAA 58，无 CNAME
# 上游仍只有 2 次请求；t=5 上游撤掉名字后两个类型同时失效，
# t=13 否定到期重查取得新地址，仍有效的别名随即复用；
# capacity=1 存不下"别名+地址"两个事实时别名查询回到上游；
# 上游超时把 socket.timeout 原样抛给调用者，已有事实不受影响
```

## 测试

Python 3.9+，仅标准库，不访问公网：`python3 -m unittest discover -s tests -v`。
