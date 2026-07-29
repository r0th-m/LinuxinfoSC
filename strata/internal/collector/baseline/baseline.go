package baseline

import (
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// CollectFrom — 从 baseDir 为根做完整性基线对比 (baseDir="/" 为真实系统)。
// dirs 为要校验的目录前缀 (绝对路径, 相对 baseDir); 空则用 DefaultDirs。
func CollectFrom(baseDir string, dirs []string) *Report {
	if len(dirs) == 0 {
		dirs = DefaultDirs
	}
	r := &Report{CheckedDirs: dirs}

	dpkgInfo := filepath.Join(baseDir, "var/lib/dpkg/info")
	rpmDB := filepath.Join(baseDir, "var/lib/rpm")
	switch {
	case isDir(dpkgInfo):
		r.PkgSystem = "dpkg"
		baseline := parseDpkgMd5sums(dpkgInfo)
		if len(baseline) == 0 {
			r.Errors = append(r.Errors, "dpkg md5sums 基线为空 (无权限或无 .md5sums 文件)")
		}
		verifyAgainst(baseDir, baseline, dirs, r)
	case isDir(rpmDB):
		r.PkgSystem = "rpm"
		r.Errors = append(r.Errors, "rpm 基线对比暂未实现 (rpm 数据库非文本, 留后续)")
	default:
		r.PkgSystem = "unknown"
		r.Errors = append(r.Errors, "未识别包管理器 (无 dpkg/rpm), 跳过基线对比")
	}

	r.DevAnomalies = scanDevAnomalies(baseDir)
	return r
}

// parseDpkgMd5sums — 解析 /var/lib/dpkg/info/*.md5sums 为 path(绝对) -> md5
func parseDpkgMd5sums(infoDir string) map[string]string {
	m := map[string]string{}
	entries, err := os.ReadDir(infoDir)
	if err != nil {
		return m
	}
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".md5sums") {
			continue
		}
		data, err := os.ReadFile(filepath.Join(infoDir, e.Name()))
		if err != nil {
			continue
		}
		for _, line := range strings.Split(string(data), "\n") {
			// 格式: "<32位md5><空格(s)><相对路径>" (path 无前导 /; 标准为 2 空格)
			if len(line) < 34 || line[32] != ' ' {
				continue
			}
			md5 := line[:32]
			rel := strings.TrimLeft(line[32:], " ")
			if rel == "" {
				continue
			}
			m["/"+rel] = md5
		}
	}
	return m
}

// verifyAgainst — 对 baseline 中落在 dirs 内的文件算实际 md5 比对
func verifyAgainst(baseDir string, baseline map[string]string, dirs []string, r *Report) {
	for path, expMD5 := range baseline {
		if !inDirs(path, dirs) {
			continue
		}
		full := filepath.Join(baseDir, path)
		actual, err := md5File(full)
		if err != nil {
			if os.IsNotExist(err) {
				r.Missing = append(r.Missing, path)
			}
			continue // 权限/符号链接等静默跳过
		}
		r.Checked++
		if actual != expMD5 {
			r.Tampered = append(r.Tampered, TamperedFile{Path: path, ExpectedMD5: expMD5, ActualMD5: actual})
		} else {
			r.Verified = append(r.Verified, path)
		}
	}
	// map 遍历序随机, 排序保证 baseline.json 可跨次比对
	sort.Strings(r.Verified)
}

// scanDevAnomalies — /dev 顶层的普通文件 (rootkit 常把配置/数据藏 /dev)
// 保守: 只看 /dev 直接子项里的普通文件, 排除已知子目录树
func scanDevAnomalies(baseDir string) []string {
	devDir := filepath.Join(baseDir, "dev")
	entries, err := os.ReadDir(devDir)
	if err != nil {
		return nil
	}
	var out []string
	for _, e := range entries {
		info, err := e.Info()
		if err != nil {
			continue
		}
		// 设备节点/目录/符号链接/socket/pipe 都正常; 唯独"普通文件"在 /dev 顶层可疑
		if info.Mode().IsRegular() {
			out = append(out, "/dev/"+e.Name())
		}
	}
	return out
}

func inDirs(path string, dirs []string) bool {
	for _, d := range dirs {
		if path == d || strings.HasPrefix(path, strings.TrimRight(d, "/")+"/") {
			return true
		}
	}
	return false
}

func isDir(p string) bool {
	fi, err := os.Stat(p)
	return err == nil && fi.IsDir()
}
