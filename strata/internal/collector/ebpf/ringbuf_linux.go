//go:build linux

// BPF Ringbuf user-space 消费器
//
// 实现要点 (参考 kernel/bpf/ringbuf.c + Documentation/bpf/ringbuf.rst):
//   - mmap consumer page (PROT_READ|WRITE, MAP_SHARED) — 1 个 page (4KB)
//   - mmap producer page + data area (PROT_READ, MAP_SHARED) — 1 page + max_entries
//   - 数据 = 8 字节 header + payload + 0..7 字节对齐填充 (8 字节倍数)
//     header.length: bit 31 = BUSY (尚未提交), bit 30 = DISCARD, 低 30 位 = payload size
//   - 消费者: 读 producer_pos, 从 consumer_pos 开始消费, 跳过 BUSY/DISCARD
//   - epoll_wait(ringbuf fd) 等内核唤醒
//
// 同步:
//   - producer_pos/consumer_pos 都是 8 字节, atomic; 内核侧用 memory barrier
//   - user-space 用 sync/atomic 的 Uint64.Load/Store
package ebpf

import (
	"encoding/binary"
	"errors"
	"fmt"
	"sync/atomic"
	"syscall"
	"unsafe"

	"golang.org/x/sys/unix"
)

const (
	ringbufBusyBit    uint32 = 1 << 31
	ringbufDiscardBit uint32 = 1 << 30
	ringbufHdrSize           = 8
)

// Ringbuf — 一个加载的 BPF_MAP_TYPE_RINGBUF 的 user-space handle
type Ringbuf struct {
	mapFD      int
	maxEntries int
	pageSize   int

	consumerMM []byte // 1 page, R/W
	producerMM []byte // 1 page + 2*max_entries, R only (data 镜像两次方便 wrap-around)

	consumerPos *uint64 // 指向 consumerMM[0]
	producerPos *uint64 // 指向 producerMM[0]
	dataPtr     uintptr // = &producerMM[pageSize]; 数据区起点

	epfd int
}

// NewRingbuf — 给定一个已 BPF_MAP_CREATE 的 ringbuf map fd, mmap 数据区并准备消费
func NewRingbuf(mapFD, maxEntries int) (*Ringbuf, error) {
	if mapFD <= 0 {
		return nil, errors.New("ringbuf: 无效 map fd")
	}
	if maxEntries <= 0 || (maxEntries&(maxEntries-1)) != 0 {
		return nil, fmt.Errorf("ringbuf: max_entries=%d 须为 2 的幂", maxEntries)
	}
	pageSize := unix.Getpagesize()

	// 1. consumer page: 4KB R/W, offset=0
	consumerMM, err := unix.Mmap(mapFD, 0, pageSize, unix.PROT_READ|unix.PROT_WRITE, unix.MAP_SHARED)
	if err != nil {
		return nil, fmt.Errorf("mmap consumer: %w", err)
	}
	// 2. producer page + data: pageSize + 2*maxEntries, R only, offset=pageSize
	producerMM, err := unix.Mmap(mapFD, int64(pageSize), pageSize+2*maxEntries, unix.PROT_READ, unix.MAP_SHARED)
	if err != nil {
		unix.Munmap(consumerMM)
		return nil, fmt.Errorf("mmap producer+data: %w", err)
	}

	rb := &Ringbuf{
		mapFD:       mapFD,
		maxEntries:  maxEntries,
		pageSize:    pageSize,
		consumerMM:  consumerMM,
		producerMM:  producerMM,
		consumerPos: (*uint64)(unsafe.Pointer(&consumerMM[0])),
		producerPos: (*uint64)(unsafe.Pointer(&producerMM[0])),
		dataPtr:     uintptr(unsafe.Pointer(&producerMM[pageSize])),
	}

	// 3. epoll 注册以便 Poll(timeout) 阻塞等内核唤醒
	epfd, err := unix.EpollCreate1(unix.EPOLL_CLOEXEC)
	if err != nil {
		rb.Close()
		return nil, fmt.Errorf("epoll_create1: %w", err)
	}
	ev := &unix.EpollEvent{
		Events: unix.EPOLLIN,
		Fd:     int32(mapFD),
	}
	if err := unix.EpollCtl(epfd, unix.EPOLL_CTL_ADD, mapFD, ev); err != nil {
		unix.Close(epfd)
		rb.Close()
		return nil, fmt.Errorf("epoll_ctl: %w", err)
	}
	rb.epfd = epfd
	return rb, nil
}

// Poll — 阻塞最多 timeoutMs 等事件, 然后 Read 所有就绪记录
// fn(record bytes) → 若返回 false 则中止本次 Poll
// 返回本次消费的记录数
func (rb *Ringbuf) Poll(timeoutMs int, fn func([]byte) bool) (int, error) {
	events := [1]unix.EpollEvent{}
	n, err := unix.EpollWait(rb.epfd, events[:], timeoutMs)
	if err != nil {
		if err == syscall.EINTR {
			return 0, nil
		}
		return 0, fmt.Errorf("epoll_wait: %w", err)
	}
	if n == 0 {
		return 0, nil
	}
	return rb.drain(fn), nil
}

// drain — 把当前可读的所有 record 取出
func (rb *Ringbuf) drain(fn func([]byte) bool) int {
	consumed := 0
	cons := atomic.LoadUint64(rb.consumerPos)
	prod := atomic.LoadUint64(rb.producerPos)
	for cons < prod {
		// header at (data + cons % maxEntries)
		off := uintptr(cons) % uintptr(rb.maxEntries)
		hdrPtr := unsafe.Add(unsafe.Pointer(rb.dataPtr), off)
		hdr := atomic.LoadUint32((*uint32)(hdrPtr))
		length := hdr &^ (ringbufBusyBit | ringbufDiscardBit)

		// BUSY: 生产者还没提交, 本轮不消费, 等下次
		if hdr&ringbufBusyBit != 0 {
			break
		}
		// 数据 + header 总 size, 8 字节对齐
		totalSize := uint64(roundUp8(uint64(length) + ringbufHdrSize))

		if hdr&ringbufDiscardBit == 0 {
			// 真有效记录, 取 payload
			payloadPtr := unsafe.Add(unsafe.Pointer(rb.dataPtr), off+ringbufHdrSize)
			payload := unsafe.Slice((*byte)(payloadPtr), length)
			// 必须拷贝出来再交给 fn (后续指针失效)
			rec := make([]byte, length)
			copy(rec, payload)
			if !fn(rec) {
				atomic.StoreUint64(rb.consumerPos, cons+totalSize)
				return consumed + 1
			}
			consumed++
		}

		cons += totalSize
		atomic.StoreUint64(rb.consumerPos, cons)
	}
	return consumed
}

func roundUp8(n uint64) uint64 {
	return (n + 7) &^ 7
}

// Close — 解 mmap, 关 epfd
func (rb *Ringbuf) Close() error {
	var firstErr error
	if rb.epfd > 0 {
		if err := unix.Close(rb.epfd); err != nil && firstErr == nil {
			firstErr = err
		}
		rb.epfd = 0
	}
	if rb.producerMM != nil {
		if err := unix.Munmap(rb.producerMM); err != nil && firstErr == nil {
			firstErr = err
		}
		rb.producerMM = nil
	}
	if rb.consumerMM != nil {
		if err := unix.Munmap(rb.consumerMM); err != nil && firstErr == nil {
			firstErr = err
		}
		rb.consumerMM = nil
	}
	return firstErr
}

// 抑制未使用 import (binary 在其他文件用)
var _ = binary.LittleEndian
