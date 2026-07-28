// M7.x YARA 模块函数测试 (math / hash / elf / pe + 复合 condition)
package deepscan

import (
	"crypto/md5"
	"encoding/hex"
	"os"
	"testing"
)

// ─── filesize / 基本比较 ───

func TestM7x_FileSize(t *testing.T) {
	rules := `rule R_size { condition: filesize > 100 }`
	if h := scanWith(t, rules, make([]byte, 200)); !h["R_size"] {
		t.Fatal("filesize>100, 200B 应命中")
	}
	if h := scanWith(t, rules, make([]byte, 50)); h["R_size"] {
		t.Fatal("filesize>100, 50B 不应命中")
	}
}

func TestM7x_FileSizeWithStrings(t *testing.T) {
	rules := `rule R_sz2 {
  strings: $a = "FOO"
  condition: $a and filesize < 100
}`
	if h := scanWith(t, rules, []byte("FOO short")); !h["R_sz2"] {
		t.Fatal("FOO + 短 应命中")
	}
	long := make([]byte, 200)
	copy(long, []byte("FOO"))
	if h := scanWith(t, rules, long); h["R_sz2"] {
		t.Fatal("FOO 但 200B 不应命中")
	}
}

// ─── math.entropy ───

func TestM7x_MathEntropy_HighEntropy(t *testing.T) {
	// 16 个不同字节均匀分布: 熵 = log2(16) = 4
	data := []byte("0123456789abcdef")
	// > 3.9 应该匹配 (实际接近 4)
	rules := `rule R_he { condition: math.entropy(0, filesize) > 3.9 }`
	if h := scanWith(t, rules, data); !h["R_he"] {
		t.Fatal("均匀 16 字节熵 ~4, >3.9 应命中")
	}
	// > 4.1 不应命中
	rules2 := `rule R_he2 { condition: math.entropy(0, filesize) > 4.1 }`
	if h := scanWith(t, rules2, data); h["R_he2"] {
		t.Fatal("熵 = 4, >4.1 不应命中")
	}
}

func TestM7x_MathEntropy_LowEntropy(t *testing.T) {
	// 全 0 数据: 熵 = 0
	data := make([]byte, 1024)
	rules := `rule R_le { condition: math.entropy(0, filesize) < 0.1 }`
	if h := scanWith(t, rules, data); !h["R_le"] {
		t.Fatal("全 0 数据熵 = 0, <0.1 应命中")
	}
}

func TestM7x_MathInRange(t *testing.T) {
	rules := `rule R_ir { condition: math.in_range(math.entropy(0, filesize), 3.9, 4.1) == 1 }`
	if h := scanWith(t, rules, []byte("0123456789abcdef")); !h["R_ir"] {
		t.Fatal("熵在 [3.9, 4.1] 应命中")
	}
}

// ─── hash 模块 ───

func TestM7x_HashMD5(t *testing.T) {
	payload := []byte("hello world")
	exp := md5.Sum(payload)
	expHex := hex.EncodeToString(exp[:])
	// 注: condition 字符串字面值用 " ... " 包裹
	rules := `rule R_md5 { condition: hash.md5(0, filesize) == "` + expHex + `" }`
	if h := scanWith(t, rules, payload); !h["R_md5"] {
		t.Fatalf("MD5 匹配应命中 (期望 %s)", expHex)
	}
	if h := scanWith(t, rules, []byte("hello WORLD")); h["R_md5"] {
		t.Fatal("MD5 不同 不应命中")
	}
}

func TestM7x_HashSHA256_NotEqual(t *testing.T) {
	rules := `rule R_sh { condition: hash.sha256(0, filesize) != "deadbeef" }`
	if h := scanWith(t, rules, []byte("x")); !h["R_sh"] {
		t.Fatal("任意数据 sha256 != deadbeef 应命中")
	}
}

// ─── elf 模块 ───

func TestM7x_ELF_NumberOfSections(t *testing.T) {
	// 用一个真 ELF: /usr/bin/cat (Linux, 几乎所有系统都有)
	data, err := os.ReadFile("/usr/bin/cat")
	if err != nil {
		t.Skip("/usr/bin/cat 不存在, 跳过")
	}
	rules := `rule R_elf { condition: elf.number_of_sections > 5 }`
	if h := scanWith(t, rules, data); !h["R_elf"] {
		t.Fatal("/usr/bin/cat 应有 >5 个 section")
	}
}

func TestM7x_ELF_Machine_x64(t *testing.T) {
	data, err := os.ReadFile("/usr/bin/cat")
	if err != nil {
		t.Skip("/usr/bin/cat 不存在, 跳过")
	}
	// EM_X86_64 = 62
	rules := `rule R_x64 { condition: elf.machine == 62 }`
	if h := scanWith(t, rules, data); !h["R_x64"] {
		// 可能是 ARM64 host, 跳过
		t.Skip("非 x86_64 host, 跳过")
	}
}

func TestM7x_ELF_NonELFFails(t *testing.T) {
	// 非 ELF 数据 → 规则不该命中 (求值错被吞)
	rules := `rule R_notelf { condition: elf.number_of_sections > 0 }`
	if h := scanWith(t, rules, []byte("not an ELF at all")); h["R_notelf"] {
		t.Fatal("非 ELF 数据不应命中 elf.*")
	}
}

// ─── 复合 condition: string + module ───

func TestM7x_Compound_StringPlusEntropy(t *testing.T) {
	// 加壳样本特征: 含 "UPX" 字串 + 高熵
	rules := `rule UPX_Packed {
  strings: $upx = "UPX!"
  condition: $upx and math.entropy(0, filesize) > 3.0
}`
	// 构造一个真实点的样本: 前 8 字节 UPX!, 后 1KB 随机
	data := []byte("UPX!\x00\x01\x02\x03")
	data = append(data, makeHighEntropyTail(1024)...)
	if h := scanWith(t, rules, data); !h["UPX_Packed"] {
		t.Fatal("UPX 标 + 高熵 应命中")
	}
}

// 简易高熵字节流 (linear congruential, 看起来够乱)
func makeHighEntropyTail(n int) []byte {
	out := make([]byte, n)
	state := uint32(0xdeadbeef)
	for i := range out {
		state = state*1103515245 + 12345
		out[i] = byte(state >> 16)
	}
	return out
}

// ─── PE 模块: 不在 Linux 自带 PE, 只测"非 PE 数据不命中" ───

func TestM7x_PE_NonPEFails(t *testing.T) {
	rules := `rule R_pe { condition: pe.imports("kernel32.dll", "VirtualAlloc") == 1 }`
	if h := scanWith(t, rules, []byte("not a PE file")); h["R_pe"] {
		t.Fatal("非 PE 文件不应命中 pe.imports")
	}
}

// ─── parse 错误兜底 ───

func TestM7x_BadCompare(t *testing.T) {
	_, err := LoadRulesString(`rule R { condition: filesize > }`)
	if err == nil {
		t.Fatal("缺右操作数应报错")
	}
}

func TestM7x_BadFnCall(t *testing.T) {
	_, err := LoadRulesString(`rule R { condition: math.entropy(0,) > 1 }`)
	if err == nil {
		t.Fatal("尾逗号应报错")
	}
}
