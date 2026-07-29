# NOTICE —— 第三方依赖与许可证

Strata 直接外部依赖仅两个,均为宽松许可证,与闭源/商业分发兼容。

## golang.org/x/sys

- 许可证: **BSD-3-Clause**(Go 官方扩展库)
- 用途: Linux syscall 包装(`statx`、`O_NOATIME` 等)
- https://cs.opensource.google/go/x/sys/+/master:LICENSE

## github.com/knqyf263/go-rpmdb

- 许可证: **MIT**(Copyright (c) 2019 Teppei Fukuda)
- 用途: L1 完整性基线的 rpmdb 纯 Go 解析(Berkeley DB / sqlite 后端),
  trivy/fanal 同款,活跃维护(2026-07 仍有提交)
- https://github.com/knqyf263/go-rpmdb/blob/master/LICENSE
- 传递依赖(均为宽松许可证):
  - `github.com/glebarez/go-sqlite`(BSD-3,纯 Go sqlite 驱动,注册 `sqlite` driver
    供 go-rpmdb 读 Fedora 33+/openEuler 新系的 `rpmdb.sqlite`)
  - `modernc.org/sqlite` 及 `modernc.org/libc` 等(BSD-3,C 转 Go 的 sqlite 实现,无 cgo)
  - `github.com/hashicorp/go-multierror`(MPL-2.0,文件级弱 copyleft,动态/静态链接均兼容)
  - `golang.org/x/xerrors`(BSD-3)

> 已知上游瑕疵:go-rpmdb 的 ndb 探测分支(`pkg/ndb/ndb.go Open`)在格式不符时
> 不关闭文件句柄。Linux 生产路径无害(进程退出即释放),Windows 开发机上会
> 锁临时文件——测试侧已做尽力清理的权宜。ndb 为 SUSE 实验格式,部署面几乎为零。
