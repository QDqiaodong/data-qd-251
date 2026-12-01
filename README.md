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

## 托管模式与路由滚动切换

省略 `max_active` 时行为与旧版完全一致（`resolve(query)` 直接转发与缓存）。传入 `max_active`（1–16）即启用托管模式，`max_pending`（0–64，默认 16）限制尚未开始的等待交换数：

```python
cache = DNSCache(default_addr, max_active=4, max_pending=32, clock=clock, timeout=2.0)
request = cache.submit(query)          # 立即返回，不阻塞
response = request.result(timeout=1.0) # 等待本调用者的响应；本地超时不撤销请求
```

- **合并与并行**：同一当前路由下、归一问题名 + QTYPE + QCLASS + RD 相同的未命中合并为一次上游交换（不同事务 ID、question 大小写、OPT 存在性与 UDP 上限各由调用方自行交付）。`max_active` 是全部路由共享的上游并发上限；有足够名额时相互独立的未命中并行前进。命中立即本地交付，不占任何名额。
- **队列与名额**：等待交换按首次进入的先后（FIFO）取用上游名额；轮到队首时先按当时路由重查缓存，能本地回答就不占名额。`work_counts()` 返回一致快照 `(active, pending)`。等待队列满或未交付调用者达到 128 时 `submit()` 抛模块公开的 `DNSBusyError`；本地可立即交付的命中不受影响。
- **撤销**：`request.cancel()` 只撤销这一个调用者（其余合并到同一交换的调用者不受影响），随后该调用者的 `result()` 抛 `concurrent.futures.CancelledError`。尚未开始的交换在最后一个调用者撤销时立刻释放队列名额且不出网；已开始的交换即使所有调用者都撤销也继续完成/失败、关闭套接字，再归还名额，其合格结果仍可更新仍有效路由的缓存。旧上游的失败照常传播给对应调用者。
- **换表**：`replace_routes(default, zones)` 一次替换整张表（`zones` 至多 32 条，后缀到 `(IPv4 字符串, 端口)`），返回排空凭据。后缀按普通 ASCII 标签、可带末尾点、大小写不敏感比较，按完整标签取最长匹配（也匹配后缀名本身），无匹配走默认路由。归一后重复规则、无效地址或端口以 `ValueError` 拒绝且原表保持可用。切换后排队者按新表处理并保留排队先后；切换瞬间已开始的交换沿用原规则与地址、可向原调用者完成交付，但其迟到结果不写入新缓存、也不交给切换后使用不同规则的新调用者。规则被替换/删除后其旧事实不再命中，即使日后重新加回相同地址。
- **排空**：凭据只覆盖本次退役的规则（按后缀 + 地址识别，别的规则仍在用同一地址不算在内）。其绑定的最后一个已开始交换关闭套接字后 `done()` 为真、`result(timeout=…)` 返回；无此类交换时立即完成。上一个排空未完成时再次换表抛 `RuntimeError`。判断"某地址可以下线"：等待该地址对应规则的凭据 `result()` 返回即可（相同地址若仍被其它规则使用，仍可能收到查询）。
- **关闭**：`close()` 停止接收提交与换表（此后二者抛 `RuntimeError`），等已接收且未撤销的调用处理完、已开始的交换关闭套接字后返回，可重复调用。

缓存容量与 64 KiB 预算、淘汰顺序、TTL 老化、报文校验与按调用截短在托管模式下同样适用；所有仍可命中的缓存（包括未变规则保留的旧事实）共用它们。

`python3 demo_managed.py` 在回环上演示滚动切换（不访问公网、无 sleep）：

```python
cache = DNSCache(old_addr, max_active=1, max_pending=2)
cache.replace_routes(old_addr, {"blue.test": old_addr})
live = cache.submit(query(1, b"live.blue.test"))   # 旧上游：UDP 截断 -> TCP 挂起
# 等 fixture 报出已进入 TCP 部分帧（demo 用 Event 同步，不用 sleep）
drain = cache.replace_routes(new_addr, {"blue.test": new_addr})  # 触发退役
# live 仍在旧 TCP 上完成交付；drain.done() 在旧套接字关闭前为 False
assert not drain.done()
drain.result()          # 旧交换清理完毕后返回 -> 旧地址可以下线
try:
    cache.submit(query(2, b"overflow.test"))        # 队列/名额满时
except DNSBusyError:
    ...                 # 稍后重试，或先 cancel() 掉不再需要的请求
cache.close()
```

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

托管模式另有端到端验收 `tests/test_dns_cache_managed.py`（回环 UDP/TCP、Event 同步、无 sleep）：覆盖合并交付、排队/忙碌/撤销、1–16 与 0–64 边界、最长后缀与标签边界、退役规则的事实隔离、排空凭据在旧 TCP 完成/失败前后的行为、`close()` 收尾，以及"别名回填让排队终点本地完成、随后把终点划给更具体规则仍各自出网"。

## 内部 DNS 区的权威辅助（SecondaryZone）

`SecondaryZone(origin, primary, *, clock=time.monotonic, timeout=2.0)` 在
`dns_cache` 中为一个非根 IN 区维护本地权威镜像，`DNSCache(..., secondary=...)`
通过可选关键字接入；普通模式（`resolve`）与托管模式（`submit`）的现有查询入口
都适用。

- **区同步**：`refresh()` 在 TCP 上发送单问题、不带 OPT 的 AXFR 查询，正确处理
  两字节长度帧的分段读取。首帧必须回显 AXFR 问题，后续帧可省略问题；逐帧校验
  事务 ID、标准权威完整响应（QR/AA、NOERROR）、Answer 非空且 Authority/Additional
  为空。开头与结尾必须是区顶点同一条 IN SOA（按解码后的 owner、TTL、RDATA
  比较），SOA 只允许出现在这两个位置；结束 SOA 必须是所在帧最后一条记录，读到
  即完成，无需等待对端关闭。报文错误、提前 EOF、区内容冲突或超限抛
  `ValueError`，网络异常原样传播。
- **记录规则**：支持 SOA、NS、A、AAAA、CNAME、TXT；owner 必须是区顶点或其后代，
  按不区分大小写的完整 ASCII 标签比较，最左标签可以是 `*`。TXT 为合法 DNS 字符串
  序列且单条 RDATA 不超过 512 字节。同一 owner/type 的记录 TTL 一致；完全重复的
  记录合并。CNAME owner 只能有一个目标且不能与其他类型共存；每个委派点只允许其
  NS 以及 owner 恰好是该委派 NS 目标的 A/AAAA 胶水，委派点不能嵌套、不能是通配符。
- **限额**：除闭合 SOA 外，每次传送最多 65536 条记录、去压缩后的完整 RR 长度合计
  最多 8 MiB、全程最多 1024 帧，两项上限均在去重前计量。
- **镜像与序号**：仅在完整传送并校验成功后才整体替换镜像，刷新期间旧镜像查询无需
  等待。序号按 32 位序号处理：`(new-old) mod 2^32` 在 1..2^31-1 才更新；差为 0 时
  只有等价区（忽略记录顺序、DNS 名大小写与合法压缩方式）才能重新确认有效期，
  其它差值拒绝。失败不改镜像或时间，过期后仍保留最后成功的 serial 用于比较。
  每次成功从完成时刻的 `clock()` 起算 SOA EXPIRE，边界到达即过期。
- **应用查询**：先判断区所有权，再查转发缓存或取得上游名额，区顶点和完整标签后代
  的 IN 问题由副本处理，区外或其他类别继续原路径。未同步、已过期或已关闭时返回无
  记录的 SERVFAIL，内部名字不会被转发到普通上游。
  - 委派点或其后代命中时返回 NOERROR 转介：AA 清零、Answer 为空、Authority 放该
    委派点的 NS、Additional 只放该委派范围内所列 NS 目标已有的 A/AAAA 胶水；缺某
    类地址不借用转发缓存或发新查询。直接问胶水 owner 也交付转介；区顶点 NS 仍是
    权威肯定回答。
  - 委派范围之外，精确存在的 owner 优先；仅因后代记录而存在的空非终端，问到没有
    的类型返回 NODATA。名字不存在时只在最近存在祖先下试它的 `*` owner；通配匹配
    成功按实际问题名回填 owner，通配 owner 缺该类型也是 NODATA；找不到对应通配
    owner 才返回 NXDOMAIN。CNAME owner 对任意类型返回该 CNAME，不继续追查目标。
  - 肯定、NODATA、NXDOMAIN 置 AA，SERVFAIL 清 AA；响应保留调用者事务 ID、原
    question、RD 与原 EDNS 交付约定（无 OPT 即无 OPT），标记 QR 与 RA，不声称 AD。
    NODATA/NXDOMAIN 的 Authority 附区顶点 SOA，对外 TTL 取 SOA TTL 与 MINIMUM 的
    较小值；权威记录 TTL 不因镜像驻留而老化。按现有 UDP 上限以完整 RR 为单位截短、
    修正各段计数并置 TC，剩余名字仍可解码。
- **资源**：并发再次调用 `refresh()` 抛 `RuntimeError` 且不开第二条连接；`close()`
  可在没有并行调用时由调用者释放实例资源，可重复调用，关闭后 `refresh()` 抛
  `RuntimeError`。`DNSCache.close()` 只管理缓存自身。
- **本地示例**：`python3 demo_secondary.py`（回环 AXFR 主、可控时钟，演示刷新、
  通配/转介回答以及"失效副本返回 SERVFAIL 而非转发"与资源释放时机）。
- **大区内存验收**：`python3 tests/acceptance_large_zone.py` 在独立进程运行 AXFR
  主（fixture 内存不计入产品进程），产品进程从导入模块并创建空副本、空转发缓存后的
  RSS 起，用 `resource.getrusage(RUSAGE_SELF).ru_maxrss` 测量两份各 65536 条记录、
  各接近 8 MiB 的镜像先后生效及抽查后的峰值增量，要求不超过 40 MiB。

### 入站增量追赶（refresh_incremental）与下游基线核对

- **入站 IXFR**：`refresh_incremental()` 在一条 TCP 连接上发送单问题、flags 为 0、
  Answer/Additional 为空、Authority 只带本地最后成功顶点 SOA（含其 TTL 与完整 RDATA）
  的 IXFR 请求，返回当前生效的无符号序号。首次安装仍用 `refresh()` 全量取区；没有
  成功镜像、区已关闭或任一刷新（全量或增量）正在进行时，本方法抛 `RuntimeError` 且
  不出网，两类刷新共用同一把互斥。过期镜像可以作为增量基线，成功的交换会让区重新
  可答。一次调用只允许这一条连接、这一个请求；socket 错误原样传播。
- **响应状态机**：响应支持分段到达、逐帧 DNS 压缩；首帧必须回显 IXFR 问题，后续帧
  可省略或回显问题。各帧须是权威、未截断的 NOERROR，Answer 非空、Authority/Additional
  为空，且事务 ID 与本事务一致、无尾随字节。首帧若只有一条与本地 SOA 完全等价（TTL
  与完整 RDATA 都相同）的记录即等价确认，立刻完成、无需等 EOF，只重开有效期时钟；
  同序号但内容不同、落后序号或恰好差半圈一律拒绝。更新序列先是目标 SOA，随后每步为
  旧 SOA、零或多条删除、新 SOA、零或多条新增，最后由与目标 SOA 等价的记录闭合，且
  闭合 SOA 必须是所在帧最后一条记录，完整 RR 可跨帧。对端的全量 AXFR 式回退（首条
  非 SOA、或该出现步骤旧 SOA 的位置出现普通记录）在本入口报 `ValueError`，由运维方
  另行调用 `refresh()` 处理。
- **记录身份与区规则**：owner、类型、TTL 与规范化 RDATA 共同决定身份，只比较解码后的
  DNS 语义，大小写与合法压缩不参与。每个删除必须精确命中当时存在的记录，每个新增在
  本步删除全部应用后必须尚不存在；同一段内重复操作拒绝。每步的旧 SOA 必须与应用该步
  前的实际 SOA 等价；中间步骤序号连续并严格前进，支持 `4294967295 → 0`，总跨度小于
  半圈。每步完成时形成的区都要满足既有约束：区顶点 NS、RRset TTL 一致、CNAME 互斥、
  委派与胶水规则。预算沿用全量区的 65536 条与去压缩后 8 MiB；入站更新最多 4 步、
  各步两条 SOA 与全部删除/新增完整 RR 合计最多 512 KiB、最多 1024 帧。报文、序号、
  删除前提、区内容或预算不符均为 `ValueError`。
- **失败原子性与发布**：只有确认或整轮更新校验成功后才刷新有效期（完成时钟 + SOA
  EXPIRE）并生效 SOA；任何失败都保留原镜像、有效期与下游可接续历史，已打开的两个
  下游流继续履行各自版本的承诺。成功的增量把实际收到并验证过的步骤（含中间序号）
  接到已有历史之后，沿用最多四步、512 KiB 与总跨度小于半圈的连续后缀规则，因此区的
  权威查询与新开的下游传送都能解释为同一次发布。增量镜像以父镜像为链：存活记录以
  紧凑引用共享上一版的整块存储，只有净新增 RR 进入自身的小 blob，避免把 8 MiB 区
  整体复制一份。
- **下游基线核对**：`open_transfer(query, match_base=False)` 保持原有序号规则——等序号、
  较新序号、半圈、AXFR、流名额与过期处理不变；默认仅按序号选择增量。置
  `match_base=True` 后，只有落后请求携带的顶点 SOA RDATA（解码后的全部字段）与可接续
  起点的历史 SOA 一致才交付增量；即使序号相同，RDATA 不符也改交当前全量区，但首帧
  仍保留该请求的 IXFR 问题。比较忽略请求 SOA 的 TTL 与等价的 DNS 名编码。
- **本地示例与验收**：`python3 demo_incremental.py` 演示首次全量安装、一次 IXFR 追赶、
  全量回退的处置以及 `match_base` 的严格/默认差异。`python3
  tests/acceptance_incremental_refresh.py` 在独立进程供数（期望区与逐记录摘要均在产品
  进程之外构造），产品进程以 AXFR 启用一个去压缩后 7.75–8 MiB 的区，打开并暂存一个旧
  AXFR 流，完成一次首尾记录增量并打开第二个流，再接收一次只在闭合 SOA 失败的更新、
  两轮同规模增量且全程无任何全量回退；随后逐帧核对两个旧流的 SOA 与逐记录摘要。初始
  AXFR 稳定后用 `/proc/self/clear_refs` 写 `5` 重置 VmHWM，到验证结束的峰值增量不得
  超过 12 MiB，并打印实际生效序号、旧流序号与峰值增量；关闭区、释放全部旧流后清理本
  实例使用的临时文件，失败候选不得残留。

