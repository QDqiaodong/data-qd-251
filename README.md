# UDP DNS Response Cache

面向本地调用方的 DNS UDP 转发缓存。按标准问题名（大小写不敏感）、类型、类别及 RD 位区分；上游响应须匹配事务 ID、问题和响应标志。只缓存至少含一个正 TTL 资源记录的响应；命中时改写事务 ID，并按单调时钟递减各记录 TTL，到期后重查上游。容量满时淘汰最早到期项。仅进程内缓存。

仅支持 IPv4 UDP、单问题标准查询和单上游；不是递归解析器，不支持 TCP 截断回退、DNSSEC 验证、EDNS 分片处理或负缓存。格式错误和超时向调用方抛出。演示通过本地真实 UDP socket，不访问公网。

Python 3.9+，仅标准库。运行：python3 -m unittest discover -s tests -v；python3 demo.py。
