# LinuxinfoSC —— Linux 应急响应采集端（双轨）

> 私有仓库（暂）。Linux 主机取证采集端双轨制：
> **Strata（Go，deep tier）+ LinuxSC.sh（bash，baseline tier）**。
> 分析端：[沉默树庭](https://gitee.com/ye-mengwen/wininfosc-analyzer)（私有）。

## 双轨定位

| | `strata/`（Go） | `linuxsc/LinuxSC.sh`（bash） |
|---|---|---|
| 定位 | 主力采集（能跑二进制的环境） | 零依赖兜底（老内核/busybox/不许跑二进制的环境） |
| 形态 | 单静态二进制，三段式（collect/analyze/report） | 纯 POSIX bash 单文件 |
| 深度 | eBPF exec/net 追踪、全盘 EFU 索引、triage 驱动深采、内存优先、preflight 反劫持 | 快照采集（/proc/网络/日志/持久化/rootkit 检测/云代理日志） |
| 信任模型 | 零信任：源码现编、隔离运行、preflight 自检 | bash 是信任的地板（无可执行二进制引入） |

## 输出契约（分析端摄取零适配）

- **LinuxSC.sh**：四件套——`_HASH_MANIFEST.txt`（逐文件 SHA256）+
  `_COLLECTION_TIME.txt`（时刻+IANA 时区）+ `_COLLECT_FOOTPRINT.txt`（逐命令足迹）+
  `_COLLECT_ERRORS.log`（失败零静默）+ `_SYMLINKS.txt`（link→target）
- **Strata**：证据包 = `manifest.json`（逐产物 SHA256 + Ed25519 签名，分析端验真拒载）
  + index.efu（Everything 兼容）+ 各 JSON 采集结果 + verdict.json（机器研判，进树庭待审区）

## 快速使用

```bash
# LinuxSC.sh（bash,零依赖）
chmod +x linuxsc/LinuxSC.sh && sudo ./linuxsc/LinuxSC.sh [输出目录]
# 可选: LINUXSC_RPM_VA_ALL=1 追加全量 rpm -Va（分钟级;默认只校 openssh/pam/keyutils 关键包）
# v1.4: 持久化清单增补 /etc/ss5 /etc/openvpn /etc/sysconfig（代理/VPN/隧道类服务配置面）

# Strata(需 Go 1.22+ 现编)
cd strata && make build
sudo ./bin/strata collect -o /mnt/usb/evidence
./bin/strata analyze /mnt/usb/evidence
```

> Strata 完整性基线双系通吃：dpkg（md5sums 纯文本）+ rpm（rpmdb 经
> go-rpmdb 纯 Go 解析，BDB/sqlite 双后端，零 exec），依赖与许可证见 `strata/NOTICE.md`。

## 文档

- `strata/docs/`——Strata 设计/评价/路线图（01–09）
- 采集规格与云代理调研在分析端仓库：`LINUXSC_SPEC.md` / `CLOUD_AGENTS.md`

## License

开源（许可证待定），仓库暂为私有。
