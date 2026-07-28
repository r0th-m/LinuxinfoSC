package index

import (
	"context"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
)

// Walker — 并发文件系统遍历器
// 设计: 目录工作池 (BFS), 每个 worker 自取目录、stat 全部子项、发现子目录回送
// 这避免了"先取全部子目录再分派"的延迟, 让 worker pool 自然平衡
//
// 工作队列用无界 slice + sync.Cond, 而非有界 channel:
// worker 既是消费者(取目录)又是生产者(回送子目录), 若队列有界, 一旦填满,
// 所有 worker 都会阻塞在"回送子目录"的写操作上, 没人再去消费 → 自喂死锁。
// 典型触发: --workers 1 (旧容量仅 workers*64=64) 下任一目录子项 >64 即锁死。
// 无界队列让 push 永不阻塞, 从根上消除该死锁。
type Walker struct {
	root     string
	workers  int
	xdev     bool
	rootDev  uint64
	excludes []string

	// 无界工作队列: mu 保护 queue/pending/closed, cond 唤醒空转的 worker
	mu      sync.Mutex
	cond    *sync.Cond
	queue   []string // 待处理目录 (LIFO, 深度优先省内存)
	pending int      // 已入队未完成的目录数, 归零即全部遍历完
	closed  bool     // 置位后唤醒所有 worker 退出

	out chan<- *FileEntry
	wg  sync.WaitGroup

	stats Stats
}

type Stats struct {
	Files       int64
	Dirs        int64
	Symlinks    int64
	Others      int64
	Errors      int64
	BytesLogged int64 // 元数据 size 累计, 非读取量
	Skipped     int64
}

// NewWalker
func NewWalker(opts *CollectOpts, out chan<- *FileEntry) *Walker {
	workers := opts.Workers
	if workers <= 0 {
		workers = runtime.NumCPU()
	}
	excludes := splitCSV(opts.Excludes)
	w := &Walker{
		root:     opts.Target,
		workers:  workers,
		xdev:     opts.XDev,
		excludes: excludes,
		out:      out,
	}
	w.cond = sync.NewCond(&w.mu)
	return w
}

// Walk — 阻塞直到全部遍历完成
func (w *Walker) Walk(ctx context.Context) Stats {
	// 取根的 dev 用于 xdev
	if rootEntry, err := statxEntry(w.root); err == nil {
		w.rootDev = rootEntry.Dev
		w.emit(rootEntry)
	}

	// 启 worker
	for i := 0; i < w.workers; i++ {
		w.wg.Add(1)
		go w.worker(ctx)
	}

	// 喂入根目录
	w.push(w.root)

	w.wg.Wait()
	return w.stats
}

// push — 入队一个目录, 永不阻塞 (无界 slice), 唤醒一个空转 worker
func (w *Walker) push(dir string) {
	w.mu.Lock()
	w.queue = append(w.queue, dir)
	w.pending++
	w.mu.Unlock()
	w.cond.Signal()
}

func (w *Walker) worker(ctx context.Context) {
	defer w.wg.Done()
	for {
		w.mu.Lock()
		for len(w.queue) == 0 && !w.closed {
			w.cond.Wait()
		}
		if w.closed && len(w.queue) == 0 {
			w.mu.Unlock()
			return
		}
		// LIFO 取队尾: 深度优先, 队列峰值更小
		dir := w.queue[len(w.queue)-1]
		w.queue = w.queue[:len(w.queue)-1]
		w.mu.Unlock()

		select {
		case <-ctx.Done():
			// 取消: 跳过扫描, 但仍要把这份 pending 减掉以正常收敛
		default:
			w.scanDir(dir) // 可能内部 push 子目录 (pending 在此期间净增)
		}

		w.mu.Lock()
		w.pending--
		if w.pending == 0 {
			// 全部目录处理完毕: 关队列并唤醒所有 worker 退出
			w.closed = true
			w.mu.Unlock()
			w.cond.Broadcast()
		} else {
			w.mu.Unlock()
		}
	}
}

func (w *Walker) scanDir(dir string) {
	names, err := readDirNames(dir)
	if err != nil {
		atomic.AddInt64(&w.stats.Errors, 1)
		w.emit(&FileEntry{Path: dir, Err: err.Error()})
		return
	}
	for _, name := range names {
		path := JoinPath(dir, name)
		if ShouldSkip(path, w.excludes) {
			atomic.AddInt64(&w.stats.Skipped, 1)
			continue
		}
		entry, err := statxEntry(path)
		if err != nil {
			atomic.AddInt64(&w.stats.Errors, 1)
			w.emit(&FileEntry{Path: path, Err: err.Error()})
			continue
		}
		// xdev: 跨挂载点剪枝
		if w.xdev && w.rootDev != 0 && entry.Dev != w.rootDev {
			atomic.AddInt64(&w.stats.Skipped, 1)
			w.emit(entry) // 仍记录该项, 但不递归
			continue
		}
		w.tally(entry)
		w.emit(entry)
		if IsDir(entry.Mode) {
			w.push(path)
		}
	}
}

func (w *Walker) emit(e *FileEntry) {
	// 阻塞写: 让 writer 的反压自然限流 walker
	w.out <- e
}

func (w *Walker) tally(e *FileEntry) {
	switch {
	case IsDir(e.Mode):
		atomic.AddInt64(&w.stats.Dirs, 1)
	case IsSymlink(e.Mode):
		atomic.AddInt64(&w.stats.Symlinks, 1)
	case e.Mode != 0:
		atomic.AddInt64(&w.stats.Files, 1)
		atomic.AddInt64(&w.stats.BytesLogged, e.Size)
	default:
		atomic.AddInt64(&w.stats.Others, 1)
	}
}

func splitCSV(s string) []string {
	if s == "" {
		return nil
	}
	parts := strings.Split(s, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}
