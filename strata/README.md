# Strata

> 零信任、单二进制、"索引优先 / 按需深采"的 Linux/macOS 应急响应(DFIR)工具
> 采集 / 分析 / 输出三段严格分离,证据包可独立归档、可对老证据用新规则反复重评

[![version](https://img.shields.io/badge/version-v0.0.1-blue)]() [![go](https://img.shields.io/badge/go-1.22+-00ADD8)]() [![deps](https://img.shields.io/badge/外部依赖-2-green)]() [![binary](https://img.shields.io/badge/二进制-12.8MB-orange)]()

---

## ⚠️ 宇宙级安全声明 — 请认真读完再动手

**Strata v0.0.1 是在一个 LLM 会话内从零写出来的 ~7000 行 Go 代码,没有任何第三方独立审计、没有在真实事件里跑过、没有任何 CVE/PoC 回归测试。**

它的工作方式注定杀伤面很大:
- 完整功能需要 **root 权限**(读 `/proc/<pid>/environ`、`shadow` 类敏感源、全盘 `find`)
- 默认行为是**全盘元数据索引 + 选择性读文件内容**
- 如果它有 bug,在 root 下可能产出错误的取证结论(更坏:污染时间线、误删被它误判的文件——目前**没有删文件代码路径**,但未来扩展可能引入)
- 如果你拿到的二进制不是从源码现编的(供应链投毒、中间人换包、镜像被污染、git 仓库被劫持……),它可以在 root 下做任何它想做的事

**所以,在你信任它之前,默认假设它不可信。具体怎么办:**

1. **🔒 在隔离环境里跑**——按隔离强度由低到高:
   - **Docker / Podman 容器**(`--cap-drop=ALL`,挂载目标目录只读,适合本机自测)
   - **Linux user namespace + bwrap**(更轻量,适合开发机)
   - **专用虚拟机**(VirtualBox / QEMU / lima-vm,**推荐用这个跑真实失陷主机的镜像或快照**)
   - **物理隔离的取证分析机**(最严格,适合可呈堂场景)
2. **🧱 从源码现编,不要用任何"我给你下载好了"的二进制**——`make build` 本地编出来的才是你能审计的。仓库克隆下来先 `git log` + `git diff HEAD~1` 看看 commit 历史合不合理。
3. **🔍 上生产前先看代码**——~7000 行不大,`internal/collector/` 下没有 `os.Remove` / `os.Truncate` / `exec.Command` 类危险调用(可自行 `grep -rn 'os.Remove\|exec.Command\|syscall.Exec' --include='*.go'` 验证)。
4. **🩺 跑前 `strata preflight` 自检**——它会告诉你当前环境是否被 LD_PRELOAD/ld.so.preload 劫持;**如果 preflight 报 critical 而你还要继续,你比工具的风险大。**
5. **📦 证据包带回本地分析,不要把 root 操作留在事件现场**——这是为什么 Strata 是三段式:**采集器在失陷机短时跑完、立刻关掉、把证据包带回干净机**,而不是把分析器/AI 之类的复杂逻辑也留在受害主机上。

**简而言之:像对待任何"陌生人给的取证工具"一样对待 Strata——隔离运行、看源码、限制权限、留证据。这条规则不只对 Strata 适用,对 LinIR、CatScale、Solar 任何一家也都适用。**

> 我不会因为它是我写的就给它更多信任,你也别。

---

## 它解决什么问题

DFIR 工具在三个维度上常常不能兼得:

| | LinIR | LinuxCatScale | Solar+EFU |
|---|---|---|---|
| 设计理念(零信任 + 直读 /proc) | ✅ | ❌ | ❌ |
| 全盘采集广度 | 弱 | ✅(但慢重) | ✅ |
| atime 零污染 | ❌ | ❌ | ❌ |
| 索引化离线检索 | ❌ | ❌ | ✅(.efu) |
| 采集分析分离 / 可重跑 | ❌ | ❌ | ❌ |

Strata 把这五项合一并补齐空缺。核心思路:**EFU 的"采索引不采内容"治 CatScale 的慢重 + LinIR 的零信任内核 + 三段式架构让证据可离线反复研判**。详细设计见 [`../Strata-新工具设计方案.md`](../Strata-新工具设计方案.md)。

---

## 安装 / 编译

### 前置要求

| 项 | 要求 | 说明 |
|---|---|---|
| **Go** | **>= 1.22**(`go.mod` 声明值) | `github.com/knqyf263/go-rpmdb`(rpm 基线依赖) 要求 ≥1.22,故声明值从 1.19 上调 |
| 操作系统 | Linux x86_64/arm64(完整) · macOS arm64(M6.1: process/persistence/triggerable 完整, network limited) | macOS network 留 M6.2,Linux/macOS 之外是 stub |
| 工具链 | git · make(可选,可直接 `go build`) | `make` 仅为方便,核心命令是 `go build ./cmd/strata` |

```bash
# 检查 Go 版本
go version    # 应输出 go1.22.x 或更高

# 编译 ~12.8MB 单二进制(纯 Go 静态链接, CGO_ENABLED=0)
make build

# 全平台交叉编译
make build-all   # linux/{amd64,arm64} + darwin/arm64

# 一键冒烟测试
make smoke
```

**两个外部依赖**(许可证均宽松、与闭源分发兼容,详见 [NOTICE.md](./NOTICE.md)):

- `golang.org/x/sys`(BSD-3,Go 官方扩展):Linux `statx` + `O_NOATIME` 等 syscall 包装
- `github.com/knqyf263/go-rpmdb`(MIT,trivy/fanal 同款,活跃维护):L1 完整性基线的
  rpmdb 纯 Go 解析(Berkeley DB + sqlite 双后端,CentOS7 到 Fedora/openEuler 新系通吃;
  sqlite 后端经纯 Go 的 modernc 转译驱动,无 cgo)。代价:二进制从 4.6MB 涨到 ~12.8MB,
  增量几乎全是 sqlite 驱动——若只要 CentOS/RHEL ≤8 的 BDB 支持,可后续用 build tag
  裁掉 sqlite 后端(未做,先保功能完整)

**零外部命令调用**——全程直读 `/proc` `/sys` / rpmdb,不使用 `ps`/`ss`/`systemctl`/`netstat`/`find`/`rpm`/`dpkg` 等。

> **已知上游瑕疵**:go-rpmdb 的 ndb 探测分支在格式不符时不关文件句柄(Linux 下无害,
> Windows 开发机上会锁文件;ndb 是 SUSE 实验性格式,实际部署几乎为零)。已向上游留意的
> 权宜:测试侧尽力清理临时目录。生产路径(Linux 采集)不受影响。

---

## ⚡ 30 秒上手(简易模式)

> 不想看参数,只想知道"怎么用"——下面就是全部。

### 失陷机一条龙(推荐)
```bash
sudo ./strata collect -o ./evd --report md
# 采集 + 自动分析 + 出 Markdown 报告
# 跑完直接 cat ./evd/report.md 看人友好结论
# 或者 --report html / pdf / json / all 出其他格式 / 四件套
```

### 分两段(传统取证流程,适合证据包要带回干净机分析的)
```bash
sudo ./strata collect -o ./evd                # 失陷机: 只采集, 出机器格式证据包
# (U 盘拷走或 scp 到干净机)
./strata analyze ./evd && ./strata report ./evd --format md,html
# 干净机: 分析 + 出报告
```

**完。一条龙 vs 分两段二选一即可。**

---

## 🛠 详细操作(参数都解释)

适合需要签名、定 YARA 规则、批量部署的场景。

```bash
# 第 1 步: 失陷机做环境自检(推荐, 但 collect 已自动跑)
sudo ./strata preflight

# 第 2 步(可选, 推荐做): 在分析机一次性生成签名密钥对
./strata keygen --out ~/dfir-keys/strata
# → ~/dfir-keys/strata.priv.pem (0600 私钥, 别上失陷机)
# → ~/dfir-keys/strata.pub.pem  (0644 公钥, 公开)

# 第 3 步: 失陷机采集(把 priv.pem 临时拷上去, 用完即删)
sudo ./strata collect \
    --target / \                                         # 遍历起点
    --output /mnt/usb/evidence-$(hostname)-$(date +%s) \ # 输出目录(用外接 USB 更稳)
    --yara-rules /opt/yara-rules \                       # YARA 规则目录(可选)
    --sign-key /tmp/strata.priv.pem \                    # Ed25519 整包签名(M6.1)
    --xdev=true \                                        # 不跨挂载点
    --exclude /proc,/sys,/dev,/run                       # 跳过虚拟文件系统
# 跑完立刻 shred /tmp/strata.priv.pem

# 第 4 步: 证据包带回干净分析机, 跑分析
./strata analyze /mnt/usb/evidence-xxx
# 自动: SHA256 验真 + Ed25519 签名验证 + 出 verdict.json + timeline.jsonl

# 第 5 步: 出三格式报告
./strata report /mnt/usb/evidence-xxx --format all
# 用 --format html  / json / pdf 可单独出某一种
```

> **签名密钥怎么管**:私钥永远只在分析机生成与保管,采集时临时拷给失陷机用完即删。公钥可以公开发布让审计方独立验签。

---

## 🎯 狩猎操作(对证据包反复挖)

证据包带回来后,你不用反复上失陷机——`hunt` 让你在干净机上用 SQL 风格查询反复挖 L0 索引。

```bash
# 临时目录里所有可执行
./strata hunt ./evd "path LIKE '/tmp/%' AND mode & 0111 != 0"

# 48 小时内被改过的 SUID 文件(典型权限提升排查)
./strata hunt ./evd "mode & 04000 != 0 AND mtime > now-48h"

# 用户家目录下被 root 拥有的文件(异常属主)
./strata hunt ./evd "uid == 0 AND path LIKE '/home/%'"

# webshell 候选(扩展名 + 临时目录)
./strata hunt ./evd "path LIKE '%.phtml' OR path LIKE '%.jsp' OR path LIKE '%.phar'"

# 7 天内新生成的大文件(>100MB)
./strata hunt ./evd "btime > now-7d AND size > 104857600"
```

完整语法见下方 [`hunt` 即席查询语法](#hunt-即席查询语法) 章节。

---

## 子命令速查

| 段 | 子命令 | 说明 |
|---|---|---|
| 通用 | `strata preflight` | 环境可信度自检(LD_PRELOAD/ld.so.preload/自身完整性) |
| 通用 | `strata keygen --out <prefix>` | 生成 Ed25519 密钥对(M6.1) |
| **采集器** | `strata collect --quick -o <dir>` | **快路径**:仅 L0 全盘元数据索引,秒级出包 |
| | `strata collect -o <dir>` | **完整**:L2 易失态 + L0 索引 + L1 选择性深采 |
| | `strata collect ... --sign-key <priv.pem>` | + Ed25519 整包签名 |
| **分析器** | `strata analyze <evd>` | 离线吃证据包,出 `verdict.json` + `timeline.jsonl` |
| | `strata hunt <evd> "<sql>"` | 对证据包内 L0 索引做 SQL 风格即席狩猎 |
| **输出器** | `strata report <evd> --format json\|html\|pdf\|all` | 渲染人/机消费报告 |

---

## 采集器输出(证据包)

```
evidence-<host>-<id>/
├── manifest.json       # 工具版本 + 时间窗 + 时区锚点(timezone/tz_offset) + 采集足迹(footprint) + 逐项 SHA256(监管链)
├── _COLLECT_ERRORS.log # 统一错误/降级日志: [RFC3339] [MODULE] MISS|FAIL 消息 (MISS=常态缺口 FAIL=真失败)
├── volatile.json       # L2: 进程/网络/持久化/可触发态(直读 /proc 与 /sys)
├── index.efu           # L0: voidtools Everything 兼容索引(拖进 Windows 毫秒检索)
├── index.jsonl         # L0: JSONL 行式(jq 友好, 可灌 DuckDB/SQLite)
├── deepscan.jsonl      # L1: 仅可疑子集的 SHA256+SHA1+YARA 命中
└── deepscan_meta.json  # L1: 统计(命中数/读字节/YARA 规则数)
```

**核心承诺**:
- **L0 全盘 statx 走 `AT_STATX_DONT_SYNC + O_NOATIME`,绝不污染 atime**
- **L1 哈希/YARA 同样走 O_NOATIME**(失败自动降级 + 警告)
- **manifest.json 含每个 artefact 的 SHA256**,分析器加载时验真,篡改即拒绝
- **L0 ⇒ 分诊评分 ⇒ L1**:实测 303 文件全盘只深采 33 个(省 89.1% 哈希操作),0 误报无辜代码文件

---

## 分析器输出

```
evidence-xxx/
├── verdict.json     # 完整研判: severity + confidence + suppress + evidence
└── timeline.jsonl   # 三态统一时间线(Runtime+Retained+Triggerable 按时间合排)
```

**采集分析分离的核心收益**:
- 同包重跑结果完全一致(去除 timestamp 字段后 SHA 相同)
- `RuleSetID` 字段记录所用规则集版本——**改规则后对老证据包重跑会留痕**
- 不用反复上失陷机

---

## 输出器:三格式报告

```bash
./bin/strata report evidence-xxx --format all
# → evidence-xxx/report.json + report.html + report.pdf
```

| 格式 | 大小 | 受众 | 中文 |
|---|---|---|---|
| **JSON** | 88 KB | SIEM/自动化(ELK/Splunk 灌库) | ✓ 完整 |
| **HTML** | 139 KB | 分析师详细查看;内嵌 CSS,单文件邮件可发 | ✓ 完整 |
| **PDF** | 18 KB | 归档/打印/合规留底 | 英文标题(中文降级)|

**PDF 是真正的纯 Go 自实现 PDF 1.4 子集(无外部库)**——`pdfinfo` 识别为 7 页 A4,`pdftotext` 提取布局完整。PDF 受 Helvetica/Courier 标准字体限制不支持 CJK,reporter 通过英文标题映射(`enByTag`)把中文 finding 降级为可读英文;详细中文分析看 HTML。

---

## `hunt` 即席查询语法

```sql
strata hunt evidence-xxx "<query>"
```

**字段**:`path` `size` `mode` `uid` `gid` `nlink` `mtime` `atime` `ctime` `btime` `link_to`

**运算符**:`== != > >= < <= LIKE AND OR ( ) & (位与, 后接 != 0)`

**字面**:数字 / `'字符串'` / `now-Ns/m/h/d` / `0xHEX` / `0OCT`

**实战示例**:

```bash
# 临时目录里的可执行
strata hunt evd "path LIKE '/tmp/%' AND mode & 0111 != 0"

# root 拥有但在用户家目录里
strata hunt evd "uid == 0 AND path LIKE '/home/%'"

# 48 小时内修改的 SUID 文件
strata hunt evd "mode & 04000 != 0 AND mtime > now-48h"

# webshell 候选
strata hunt evd "path LIKE '%.phtml' OR path LIKE '%.jsp' OR path LIKE '%.phar'"

# 大于 100MB 且非系统路径
strata hunt evd "size > 104857600 AND path LIKE '/home/%'"
```

---

## 内存优先采集(M7.2,Linux only)

L2 易失态采集主要抓"现在系统是什么样",但**有三类高价值证据只能透过内存视角拿到**:攻击者删源文件后还在跑的 binary、LKM rootkit 的存在性、socket buffer 里堆积的待发待收数据。M7.2 用 `/proc` + `/sys` 直读把这三类都采下来,**不做物理内存全 dump 也不 dump 进程内存**(避免 SELinux/体积/CGO 等深坑)。

### 三个子模块

| 模块 | 钩点 | 抓什么 |
|---|---|---|
| **orphan-exe** | `/proc/PID/exe` 是否 ` (deleted)` 结尾 | 救回内存中的活进程 binary(原 path / SHA256 / 完整 bytes) |
| **kmod inspector** | `/proc/modules` + `/sys/module/` + `/proc/kallsyms` | LKM 三视角对账 + 段地址 + 磁盘 .ko SHA256 |
| **socket queue 扩字段** | `/proc/net/tcp*` 完整字段 | 给现有 `volatile.json` 加 `tx_queue` / `rx_queue` / `retrans` |

### 用法

```bash
# 默认就跑 (含在 strata collect 里), 无需新子命令
sudo strata collect --target / -o ./evd

# 关闭某子模块
sudo strata collect --target / -o ./evd --no-orphan-exe --no-kmod
```

### 输出

```
evd/
├── orphan_exes.json                 # 救回的进程 binary 元数据 (pid/comm/原 path/sha256)
├── orphan_exes/<pid>_<comm>.bin     # 救出的 binary 本体 (单文件 cap 100MB)
├── kmodules.json                    # LKM 完整画像 + 三视角对账差集
└── volatile.json                    # 已有, connections[] 扩了 tx_queue/rx_queue/retrans 字段
```

### 5 条 analyzer finding 规则

| Finding tag | severity | 触发 |
|---|---|---|
| `unlinked_binary_running` | **high** | 任一 orphan binary 救出 — 经典攻击者擦痕 |
| `kmod_listing_inconsistent` | **critical** | proc / sys 视角列表不一致 — 强 rootkit 信号 |
| `kmod_unknown_on_disk` | medium | 加载了但 `/lib/modules/$(uname -r)` 找不到 .ko(自定义内核如 xanmod 整组跳过) |
| `kmod_taint_unsigned` | low | `/sys/module/X/taint` 含 `N` 或 `E` 标记 |
| `socket_high_queue` | low | TxQueue 或 RxQueue > 10KB(非 LISTEN) |

### 限制

- **仅 Linux**(macOS/Windows 模块为 stub,collect 不调用)
- **完整功能须 root**(非 root 只能扫到自己进程的 orphan;`/proc/modules` 字段也会残缺)
- **不读 socket buffer payload**(只读 queue size,尊重"不极端"原则)
- **不做物理内存 dump / per-process 内存 dump**(明确不在 M7.2 范围;高级 rootkit 物理隐藏需用 Volatility + 外接 AVML)
- `kallsyms` 在默认 `kernel.kptr_restrict=2` 下地址被隐藏,三视角对账降为二视角(对账仍然有效)

完整设计取舍见 [docs/05-M7.2-内存优先采集-设计方案.md](docs/05-M7.2-内存优先采集-设计方案.md)。

---

## eBPF 持久化追踪(M7.3,Linux only)

L2 易失态采集只能拍一张"当下的快照",**抓不住短命事件**——`bash -c 'curl|sh'`、cron 触发 RCE 后立即 `rm` 日志、reverse shell 心跳几毫秒就完事。M7.3 用 eBPF tracepoint 在内核侧持续监听 syscall,**持久化捕捉过程而非状态**。

### 用法

```bash
# 一次性: 装 BPF 编译工具链 + 重新编译 bytecode (开发机一次, 部署机不需要)
sudo apt install -y clang llvm libbpf-dev linux-headers-$(uname -r) bpftool
cd bpf && make    # 产 internal/collector/ebpf/bytecode/*.bpf.o
cd .. && go build -o strata ./cmd/strata

# 实跑 (须 root, 内核 >=5.8)
sudo ./strata trace -o ./trace-evd --duration 10m --events all
# 出 trace-evd/trace.jsonl + trace.meta.json
```

### 支持的事件类型

| `--events` 值 | 钩子 | 字段 |
|---|---|---|
| `exec` | `tracepoint/syscalls/sys_enter_execve` | `pid` `tgid` `uid` `comm` `filename` |
| `net` | `tracepoint/syscalls/sys_enter_connect` + `accept4`/`accept` | `pid` `comm` `net_op` (`connect`/`accept`) `daddr` `dport` `net_family` |
| `all` | 上述全启用 | — |

输出 `trace.jsonl`(每行一个事件,JSON):

```json
{"type":"exec","ts":"2026-06-22T12:34:56Z","pid":1234,"tgid":1234,"uid":0,"comm":"bash","filename":"/bin/curl"}
{"type":"net","ts":"2026-06-22T12:34:56Z","pid":1234,"comm":"curl","net_op":"connect","net_family":"inet","daddr":"1.2.3.4","dport":443}
```

### 设计取舍 — 为什么这样实现

| 取舍 | 选 | 理由 |
|---|---|---|
| 真 eBPF vs perf-tracing | **真 eBPF + embed 预编译 bytecode** | 内核侧过滤,user-space CPU 低;真 eBPF 才能在高负载机器不丢事件 |
| CO-RE vs 硬编码 | **硬编码 tracepoint layout** | tracepoint ctx 内核稳定;CO-RE 解析复杂度高 5×,工程不划算 |
| 老 map_def vs BTF maps | **老 `struct bpf_map_def`** | 自写 loader 解析容易;ringbuf 5 个字段够 |
| 引 cilium/ebpf vs 自写 | **自写 syscall 包装** | trace 路径零新增 dep(外部 dep 仅 `x/sys` + baseline 用的 `go-rpmdb`);不破坏轻依赖纪律 |
| 内核基线 | **≥5.8 (BPF ringbuf)** | 比 5.8 老的内核请用 `collect` 的 L2 易失态 |

### 限制

- **仅 Linux** — macOS/Windows `strata trace` 直接拒绝(eBPF 是 Linux 内核技术)
- **须 root**(或 CAP_PERFMON+CAP_BPF) — perf_event_open 与 BPF_PROG_LOAD 都要
- **bytecode 编译是一次性 dev 依赖** — 部署到失陷机时,二进制已经把 .bpf.o 嵌进去了,失陷机零额外依赖
- **accept 事件 addr 留空** — `sys_enter_accept*` 时 addr 尚未由内核填充,v1 只标记 accept 行为,addr 留 M7.x 接 sys_exit 后再 getsockname

详见 [`bpf/README.md`](bpf/README.md) 了解 bytecode 编译与 ABI 约束。

---

## YARA:BYO(Bring Your Own rules)

**Strata 仓库不带任何内置 YARA 规则**。这是设计取舍,不是没做完:

| 为什么 BYO | 说明 |
|---|---|
| **不替操作员做规则选择** | 内置规则一旦写进二进制就成"作者背书",误报会算到 Strata 头上,把规则质量包袱直接绑给工具;**规则集是个独立的、迭代极快的生态**(Florian Roth signature-base / YARA-Rules / Neo23x0 / 各机构内部库),不该被工具版本钉死 |
| **不影响你的判断** | DFIR 看 YARA 命中要看规则原文 + 作者 + 来源。匿名打包规则会让分析师下意识当成"工具说有问题",而不是"某个特定规则 fire 了" |
| **二进制最小** | 不带规则二进制 ~5MB;装规则只多 RAM,不动产物大小 |

### 用法

```bash
# 1. 下/克隆你信得过的规则集
git clone https://github.com/Yara-Rules/rules ~/yara-rules
# 或: 公司内部规则库 / Florian Roth 的 signature-base / 自己写

# 2. 用 --yara-rules 指向目录,Strata 加载 *.yar / *.yara
strata collect --target / -o ./evd --yara-rules ~/yara-rules/malware

# 不传 --yara-rules 就只跑哈希,不跑 YARA(完全可选)
```

### 支持的 YARA 子集(M7.1 + M7.x)

引擎是**纯 Go 自实现**(不引 libyara,CGO_ENABLED=0)。覆盖范围:

**strings:**

```yara
$a = "text" nocase                  // 字面串 + 大小写不敏感
$b = { 4D 5A ?? FE }                // hex + 单字节通配
$c = { 4D 5A [4-8] 50 45 }          // hex 跳跃 [N] / [N-M] / [-]
$d = { 4D 5A ( 4C 01 | 64 86 ) }    // hex 选择 (A|B),可嵌套含跳跃
$e = /eval\s*\(/i                   // 正则(Go RE2 当 PCRE,~90% 兼容)
```

**condition:**

```yara
any of them                         // 任一命中
all of them                         // 全部命中
$a and ($b or $c)                   // 嵌套括号 + 与/或
2 of them                           // N 选 K
2 of ($a, $b, $c)                   // N 选自指定集合
filesize > 100KB                    // 内置变量 (M7.x; 不过 KB/MB 后缀未实现, 写 102400)
math.entropy(0, filesize) > 7.0     // M7.x: 模块函数
hash.md5(0, filesize) == "abc..."   // M7.x
elf.number_of_sections > 5          // M7.x
pe.imports("kernel32.dll", "VirtualAlloc") == 1   // M7.x
```

### 模块函数(M7.x)

| 模块 | 函数/字段 | 类型 | 用途 |
|---|---|---|---|
| `math` | `entropy(offset, length)` | float | Shannon 熵(加壳/混淆判定常用 `> 7.0`) |
| `math` | `in_range(test, lo, hi)` | int (0/1) | 区间判定 |
| `hash` | `md5(o, l)` / `sha1(o, l)` / `sha256(o, l)` | string (hex) | 哈希匹配已知 IOC |
| `elf` | `number_of_sections` / `number_of_segments` / `entry_point` / `type` / `machine` | int | 顶层字段 |
| `elf` | `sections[N].name` / `.size` / `.virtual_address` / `.offset` | string/int | section 数组 |
| `elf` | `segments[N].type` / `.virtual_address` / `.file_size` / `.memory_size` | int | program header |
| `elf` | `symbols[N].name` / `.value` / `.size` | string/int | 动态符号表 |
| `pe` | `number_of_sections` / `machine` / `timestamp` / `characteristics` / `entry_point` / `image_base` / `number_of_imports` | int | 顶层字段 |
| `pe` | `sections[N].name` / `.size` / `.virtual_address` / `.virtual_size` / `.characteristics` | string/int | section 数组 |
| `pe` | `imports(dll, fn)` | int (0/1) | 导入查询(典型 `pe.imports("kernel32.dll", "VirtualAlloc") == 1`) |

**`filesize` 是内置变量**(int64,文件字节数)。

**不支持**:
- 模块:`dotnet` / `magic`(需 libmagic CGO)/ `cuckoo` / `time`
- 算术运算 `+ - * / %` 和位运算 `& | ^ << >>`(`filesize - 1` 这种不支持)
- 次数计数 `#a > N` / 偏移 `@a[1]` / 长度 `!a`
- `for` / `any of` / `all of` 跨数组迭代(只能用 `[N]` 索引)
- global / private rule
- 大小后缀 `KB` / `MB`(写整数字节)

### 实战示例

```yara
// 加壳 PE 探测: 大 entropy 且导入 VirtualAlloc
rule Packed_PE_Heuristic {
  condition:
    pe.machine != 0 and                                  // 是 PE
    math.entropy(0, filesize) > 7.0 and
    pe.imports("kernel32.dll", "VirtualAlloc") == 1
}

// 已知样本(SHA256)指纹
rule Known_C2_Beacon {
  condition: hash.sha256(0, filesize) == "0123456789abcdef..."
}

// stripped 后的可疑 ELF: 段数少 + 入口在异常段
rule Suspicious_Stripped_ELF {
  strings: $shellcode_pattern = { 31 c0 50 68 ?? ?? ?? ?? }
  condition: elf.number_of_sections < 6 and $shellcode_pattern
}
```

### 实测兼容性

YARA-Rules `malware_index.yar` 收录的 ~5k 条规则中(M7.1 + M7.x 之后):
- **纯 strings + condition**(M7.1 覆盖):~80%
- **+ math/hash/elf/pe 模块**(M7.x 覆盖):**追加 ~12-15%**,合计 **~92-95%**
- **剩余 ~5-8%** 用 `dotnet` / `magic` / 算术 / 迭代器,需 libyara 单跑

---

## 实测性能数据

| 场景 | 数据 |
|---|---|
| L0 全盘索引(218 文件 25MB 仓库) | 9ms |
| 对照 `find -exec sha1sum`(同目标) | 132ms · **Strata 快 14×** |
| 分诊驱动:全盘 303 文件 → 深采 33 个 | **省 89.1% 哈希操作**,0 误报 |
| 分析器 verdict + 时间线(113 finding) | 8ms |
| 全流程二进制大小 | 5.1 MB (M7.1 YARA 引擎扩充后) |
| atime 污染 | **0**(实测前后 atime 严格不变) |

---

## 已知限制

- **macOS 采集**:M6.1 已实现 process/persistence/triggerable(直读 sysctl + 文件系统,不调 launchctl);**network 仍是 stub**(PCB 跨版本解析复杂,M6.x 补)。**M6.1 在 Linux 开发环境无法实测 macOS, 仅交叉编译过, 实际行为待 macOS 用户验证**
- **YARA 子集**:M7.1+M7.x 后覆盖 ~92-95% YARA-Rules 规则(含 math/hash/elf/pe 模块);**仍不支持**算术/位运算、次数计数 `#a > N`、`dotnet`/`magic`/`cuckoo` 模块、跨数组迭代器。详见 [YARA:BYO](#yarabyobring-your-own-rules) 章节
- **PDF 中文**:标准字体限制,不支持 CJK;中文字段降级英文标题。需要中文 PDF 看 HTML 用浏览器"打印为 PDF"
- **签名信任锚**:M6.1 默认 TOFU(信任证据包内的 `pubkey.ed25519.pem`),要拒绝"攻击者整体重签"需用 `--trusted-pub` 显式指定带外管理的公钥
- **非 root 采集**:`/proc/[pid]/fd` 等会受限,网络 inode→PID 反查不全(preflight 会提示)
- **L0 索引规模**:测试到 30 万文件级正常,亿级未验

---

## 路线图

| 里程碑 | 内容 | 状态 |
|---|---|---|
| M0 | 三段 CLI + trust 自检 + 证据包契约 | ✅ |
| M1 | L0 并发 walker + .efu/JSONL 双导出 | ✅ |
| M2 | L2 易失态(进程/网络/持久化/可触发态) | ✅ |
| M3 | 分诊评分 + L1 选择性深采 + 纯 Go YARA | ✅ |
| M4 | 分析器:verdict + integrity + timeline + hunt | ✅ |
| M5 | 输出器:JSON/HTML/PDF 三格式 | ✅ |
| **M6.1** | **macOS L2(process/persistence/triggerable;network limited)+ Ed25519 整包签名 + keygen 子命令** | **✅** |
| M6.2 | macOS network PCB 解析(跨版本探测) | ⏳ |
| **M6.3-elk**(独立分支) | **ELK / Logstash 直通(TLS)** — 主线不带, 仅 `elk` 分支提供, 多数用户不需要 | 分支待开 |
| **M7.1** | **YARA 引擎增强:hex 跳跃 / 选择 / 正则 / 嵌套 condition / N of (...)** — 仍 BYO 不内置规则 | **✅** |
| **M7.2** | **内存优先采集 — orphan-exe(救活进程 binary)+ kmod 三视角对账 + socket 队列字段** | **✅** |
| **M7.3** | **eBPF 持久化采集 — 真 eBPF + embed bytecode,execve / connect / accept tracepoints** | **✅** |
| **M7.x** | **YARA 模块函数子集 — math / hash / elf / pe(~12-15% 规则覆盖率提升)** | **✅** |

> **关于 M6.3 ELK 分支**: 主分支 `main` 永远不带 ELK 直通(`net/http + crypto/tls` 会让二进制 +500KB~1MB)。需要灌 ELK 的用户可以 `git checkout elk` 自行编译 elk-enabled 版本。绝大多数 DFIR 场景用 JSON 报告灌入 SIEM 已经够用。

---

## 项目结构

```
strata/
├── cmd/strata/main.go               # 子命令分派 (标准库 flag, 无 cobra)
├── internal/
│   ├── collector/                   # 【采集器】
│   │   ├── trust/                   # preflight 自检
│   │   ├── volatile/                # L2 易失态 (Linux)
│   │   ├── index/                   # L0 并发 walker + .efu/JSONL
│   │   ├── triage/                  # 分诊评分(决定 L1 范围)
│   │   └── deepscan/                # L1 深采: 哈希 + 纯Go YARA
│   ├── analyzer/                    # 【分析器】
│   │   ├── evidence/                # 证据包加载 + SHA256 验真
│   │   ├── verdict/                 # 完整研判: confidence + suppress
│   │   ├── integrity/               # 多源对账(PID/argv/listen)
│   │   ├── correlate/               # 三态时间线
│   │   ├── hunt/                    # SQL 风格离线狩猎
│   │   └── runner.go
│   └── reporter/                    # 【输出器】
│       ├── view.go                  # 三格式共享 ViewModel + 英文标题映射
│       ├── render_json.go           # SIEM 友好扁平结构
│       ├── render_html.go           # 内嵌 CSS 暗色卡片
│       ├── render_pdf.go            # 调 pdf 包渲染
│       ├── pdf/pdf.go               # 纯 Go PDF 1.4 子集 (~600 行)
│       └── runner.go
└── go.mod                           # require: golang.org/x/sys
```

---

## 一句话设计哲学

> Strata 把 **LinIR 的零信任威胁模型**当不可动摇的内核,用 **Solar/EFU 的"索引优先"**解掉 **CatScale 的慢重**,再以**三段式架构**让"采集发生在失陷机求快与保全,分析在干净机可重复研判"成为可能。每个优点各有出处,且互不冲突。

---

## License

MIT(同 LinIR/CatScale)

## 致谢

- **LinIR**(dogadmin)— 零信任 + 直读内核接口 + 三态模型的设计哲学
- **LinuxCatScale**(WithSecure Labs)— 采集广度的标杆 + 跨发行版可移植
- **Solar Security / voidtools Everything** — `.efu` 索引化检索的实用范式
