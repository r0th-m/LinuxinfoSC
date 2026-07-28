package index

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// drainOut — 起一个消费者把 out 排空, 避免 emit 阻塞干扰死锁判定
func drainOut(out <-chan *FileEntry, done chan<- int64) {
	var n int64
	for range out {
		n++
	}
	done <- n
}

// TestWalkerNoDeadlockSingleWorker — 回归: --workers 1 下宽目录 (子项 >64) 不再死锁
//
// 旧实现 jobs 容量 = workers*64 = 64, 单 worker 在 scanDir 内回送第 65 个子目录时
// 阻塞在有界 channel 写上, 无人消费 → 永久死锁 (现象: 进度心跳无限打印)。
// 新实现 push 永不阻塞, 此处必须在超时内正常返回。
func TestWalkerNoDeadlockSingleWorker(t *testing.T) {
	root := t.TempDir()
	const nDirs = 200 // 远超旧容量 64
	for i := 0; i < nDirs; i++ {
		d := filepath.Join(root, fmt.Sprintf("d%03d", i))
		if err := os.Mkdir(d, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(d, "f"), []byte("x"), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	out := make(chan *FileEntry, 8) // 小缓冲, 逼真反压
	consumed := make(chan int64, 1)
	go drainOut(out, consumed)

	w := NewWalker(&CollectOpts{Target: root, Workers: 1}, out)

	walkDone := make(chan Stats, 1)
	go func() { walkDone <- w.Walk(context.Background()) }()

	select {
	case stats := <-walkDone:
		close(out)
		<-consumed
		if stats.Dirs != nDirs {
			t.Fatalf("期望 %d 个目录, 实际 %d", nDirs, stats.Dirs)
		}
		if stats.Files != nDirs {
			t.Fatalf("期望 %d 个文件, 实际 %d", nDirs, stats.Files)
		}
	case <-time.After(15 * time.Second):
		t.Fatal("Walk 死锁: 15s 未返回 (workers=1, 宽目录)")
	}
}

// TestWalkerDeepTree — 多 worker + 深目录树, 验证无界队列正确收敛且计数准确
func TestWalkerDeepTree(t *testing.T) {
	root := t.TempDir()
	// 链式深目录 0/1/2/.../79, 每层 1 个文件
	const depth = 80
	cur := root
	for i := 0; i < depth; i++ {
		cur = filepath.Join(cur, fmt.Sprintf("lvl%02d", i))
		if err := os.Mkdir(cur, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(cur, "f"), []byte("y"), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	out := make(chan *FileEntry, 8)
	consumed := make(chan int64, 1)
	go drainOut(out, consumed)

	w := NewWalker(&CollectOpts{Target: root, Workers: 4}, out)

	walkDone := make(chan Stats, 1)
	go func() { walkDone <- w.Walk(context.Background()) }()

	select {
	case stats := <-walkDone:
		close(out)
		<-consumed
		if stats.Dirs != depth {
			t.Fatalf("期望 %d 个目录, 实际 %d", depth, stats.Dirs)
		}
		if stats.Files != depth {
			t.Fatalf("期望 %d 个文件, 实际 %d", depth, stats.Files)
		}
	case <-time.After(15 * time.Second):
		t.Fatal("Walk 死锁: 15s 未返回 (深目录树)")
	}
}

// TestWalkerCancel — ctx 取消后必须在超时内收敛退出, 不泄漏 goroutine
func TestWalkerCancel(t *testing.T) {
	root := t.TempDir()
	for i := 0; i < 100; i++ {
		d := filepath.Join(root, fmt.Sprintf("d%03d", i))
		_ = os.Mkdir(d, 0o755)
	}

	out := make(chan *FileEntry, 8)
	consumed := make(chan int64, 1)
	go drainOut(out, consumed)

	ctx, cancel := context.WithCancel(context.Background())
	cancel() // 立即取消

	w := NewWalker(&CollectOpts{Target: root, Workers: 4}, out)

	walkDone := make(chan Stats, 1)
	go func() { walkDone <- w.Walk(ctx) }()

	select {
	case <-walkDone:
		close(out)
		<-consumed
	case <-time.After(10 * time.Second):
		t.Fatal("Walk 取消后未收敛")
	}
}
