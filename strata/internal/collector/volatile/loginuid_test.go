package volatile

import "testing"

// loginuid 哨兵归一: 内核 AUDIT_LOGINUID_UNSET (2^32-1) → -1, 其余原样
func TestNormalizeLoginUID(t *testing.T) {
	cases := []struct{ in, want int64 }{
		{4294967295, -1}, // 内核哨兵 (老内核无符号打印形态)
		{-1, -1},         // 新内核直接打印 -1
		{0, 0},           // root 登录
		{1000, 1000},     // 普通用户
	}
	for _, c := range cases {
		if got := normalizeLoginUID(c.in); got != c.want {
			t.Errorf("normalizeLoginUID(%d)=%d, 期望 %d", c.in, got, c.want)
		}
	}
}
