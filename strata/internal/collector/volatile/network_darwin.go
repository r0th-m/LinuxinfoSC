//go:build darwin

// macOS 网络采集 — M6.1 最简版, 诚实标"limited"
//
// 实情:
//   - macOS 网络连接列表通常走 sysctl({CTL_NET,PF_INET,IPPROTO_TCP,TCPCTL_PCBLIST_N})
//     但 xinpcb_n / xtcpcb_n 结构在 10.x ~ 14.x 字节布局有多次变更, 偏移不稳
//   - LinIR README:200 也明示 "macOS 网络偏移: 多版本自动探测, 不可靠 PID 自动清零"
//   - 完整实现要 ~500 行版本探测代码; 留 M6.x
//
// 当前 M6.1 行为:
//   - 返回空连接列表 + 一条错误"L2 network on macOS: limited in M6.1, see roadmap"
//   - 不阻断 collect — 让进程/持久化/可触发态正常采到
//
// macOS 用户当前应该:
//   - 不依赖 Strata 出网络连接, 用 `sudo lsof -nP -iTCP -sTCP:LISTEN` 之类外部命令补
//   - 或等 M6.2 补完整 PCB 解析
package volatile

// CollectConnections — M6.1 macOS stub
func CollectConnections() ([]Connection, []string) {
	return nil, []string{
		"L2 network on macOS: limited in M6.1 (PCB list parsing TBD, see roadmap M6.2)",
	}
}
