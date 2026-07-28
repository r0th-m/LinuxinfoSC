package accounts

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"text/tabwriter"
	"time"

	"strata/internal/collector/chainlog"
)

// Collect — L2 认证面采集入口, 写出 accounts.json (进 manifest 计哈希)。
// 返回产物文件名供 manifest 计 SHA256。纯文件解析, 任何平台都能跑;
// 非 Linux 上 /etc/passwd 可能不完整 (真实账号在目录服务), 仅作降级。
func Collect(outputDir string) (artefacts []string, err error) {
	r := CollectFrom("/")
	r.StartedUTC = time.Now().UTC().Format(time.RFC3339Nano)
	if h, e := os.Hostname(); e == nil {
		r.Host = h
	}
	r.EndedUTC = time.Now().UTC().Format(time.RFC3339Nano)

	// 模块错误汇总进统一日志 (降级点已在 parse 层 Note 留痕)
	for _, e := range r.Errors {
		chainlog.RecordAuto("ACCOUNTS", e)
	}

	path := filepath.Join(outputDir, "accounts.json")
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return nil, fmt.Errorf("打开 accounts.json: %w", err)
	}
	enc := json.NewEncoder(f)
	enc.SetIndent("", "  ")
	enc.SetEscapeHTML(false)
	if err := enc.Encode(r); err != nil {
		f.Close()
		return nil, err
	}
	if err := f.Close(); err != nil {
		return nil, err
	}
	return []string{"accounts.json"}, nil
}

// PrintSummary — stderr 人类可读摘要
func PrintSummary(outputDir string) {
	r, err := load(outputDir)
	if err != nil {
		return
	}
	var uid0, empty int
	for _, a := range r.Accounts {
		if a.UID == 0 {
			uid0++
		}
		if a.PasswdState == PasswdEmpty {
			empty++
		}
	}
	fmt.Fprintln(os.Stderr, "─── L2 账号/认证面采集完成 ───")
	shadow := "✅ 已采 (root)"
	if !r.ShadowReadable {
		shadow = "⚠ 未采 (非 root, 密码面缺失)"
	}
	fmt.Fprintf(os.Stderr, "  账号:        %d  (UID=0: %d)\n", len(r.Accounts), uid0)
	fmt.Fprintf(os.Stderr, "  shadow:      %s", shadow)
	if r.ShadowReadable {
		fmt.Fprintf(os.Stderr, "  空密码: %d", empty)
	}
	fmt.Fprintln(os.Stderr)
	fmt.Fprintf(os.Stderr, "  sudo 授权:   %d   authorized_keys: %d\n", len(r.Sudoers), len(r.AuthKeys))
	if n := len(r.Errors); n > 0 {
		fmt.Fprintf(os.Stderr, "  采集错误:    %d\n", n)
	}
}

// WriteReadable — 产 05-users.txt (Solar 风格人类可读视图, 取证人员直接读)。
// 这是派生视图 (真相源是 accounts.json), 不进 manifest。
// 只标"客观数据事实" (UID=0 非 root / 空密码 / 重复 UID / NOPASSWD), 不下研判结论
// —— 严重度/score 由 analyze 阶段的 verdict + reporter 给出, 这里只如实呈现 + 高亮事实。
func WriteReadable(outputDir string) error {
	r, err := load(outputDir)
	if err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(outputDir, "05-users.txt"), []byte(RenderReadable(r)), 0o600)
}

// RenderReadable — 渲染账号可读视图 (供 strata export 复用)
func RenderReadable(r *Report) string {
	var b strings.Builder
	fmt.Fprintln(&b, "===== 账号 / 认证面 =====")
	shadow := "✅ 已采 (root)"
	if !r.ShadowReadable {
		shadow = "⚠ 未采 (非 root, 密码面缺失)"
	}
	fmt.Fprintf(&b, "主机: %s    采集: %s    shadow: %s\n\n", r.Host, r.EndedUTC, shadow)

	// 重复 UID 集合 (客观统计)
	uidCount := map[uint32]int{}
	for _, a := range r.Accounts {
		uidCount[a.UID]++
	}

	fmt.Fprintln(&b, "----- 全部账号 (passwd) -----")
	tw := tabwriter.NewWriter(&b, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "FLAG\tNAME\tUID\tGID\tPASSWD\tSHELL\tHOME")
	for _, a := range r.Accounts {
		flag := ""
		switch {
		case a.UID == 0 && a.Name != "root":
			flag = "⚠UID0"
		case a.PasswdState == PasswdEmpty:
			flag = "⚠空密码"
		case uidCount[a.UID] > 1:
			flag = "⚠重复UID"
		}
		fmt.Fprintf(tw, "%s\t%s\t%d\t%d\t%s\t%s\t%s\n",
			flag, a.Name, a.UID, a.GID, a.PasswdState, a.Shell, a.Home)
	}
	tw.Flush()

	// 提权组成员
	fmt.Fprintln(&b, "\n----- 提权组 (sudo/wheel/admin/adm) -----")
	powGroups := map[string]bool{"sudo": true, "wheel": true, "admin": true, "adm": true, "root": true}
	for _, g := range r.Groups {
		if powGroups[g.Name] && len(g.Members) > 0 {
			fmt.Fprintf(&b, "%s: %s\n", g.Name, strings.Join(g.Members, ", "))
		}
	}

	// sudo 授权
	if len(r.Sudoers) > 0 {
		fmt.Fprintln(&b, "\n----- sudo 授权 -----")
		for _, s := range r.Sudoers {
			mark := ""
			if s.NoPasswd {
				mark = "  ⚠NOPASSWD"
			}
			fmt.Fprintf(&b, "%s\t(%s)%s\n", s.Raw, s.Source, mark)
		}
	}

	// authorized_keys
	if len(r.AuthKeys) > 0 {
		fmt.Fprintln(&b, "\n----- authorized_keys -----")
		kw := tabwriter.NewWriter(&b, 0, 4, 2, ' ', 0)
		fmt.Fprintln(kw, "ACCOUNT\tTYPE\tCOMMENT\tFINGERPRINT\tOPTIONS")
		keys := append([]AuthKey(nil), r.AuthKeys...)
		sort.Slice(keys, func(i, j int) bool { return keys[i].Account < keys[j].Account })
		for _, k := range keys {
			fmt.Fprintf(kw, "%s\t%s\t%s\t%s\t%s\n", k.Account, k.KeyType, k.Comment, k.Fingerprint, k.Options)
		}
		kw.Flush()
	}

	if len(r.Errors) > 0 {
		fmt.Fprintln(&b, "\n----- 采集错误 -----")
		for _, e := range r.Errors {
			fmt.Fprintln(&b, "  - "+e)
		}
	}

	return b.String()
}

func load(outputDir string) (*Report, error) {
	data, err := os.ReadFile(filepath.Join(outputDir, "accounts.json"))
	if err != nil {
		return nil, err
	}
	r := &Report{}
	if err := json.Unmarshal(data, r); err != nil {
		return nil, err
	}
	return r, nil
}
