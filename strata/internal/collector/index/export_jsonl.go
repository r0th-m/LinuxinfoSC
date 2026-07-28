package index

import (
	"bufio"
	"encoding/json"
	"os"
)

// JSONLWriter — 流式写 JSONL (每行一个 FileEntry)
// 设计: jq 友好, 可灌 SQLite/DuckDB/ClickHouse, 0 外部依赖
type JSONLWriter struct {
	enc *json.Encoder
	bw  *bufio.Writer
	f   *os.File
}

func NewJSONLWriter(path string) (*JSONLWriter, error) {
	f, err := os.Create(path)
	if err != nil {
		return nil, err
	}
	bw := bufio.NewWriterSize(f, 256<<10)
	enc := json.NewEncoder(bw)
	enc.SetEscapeHTML(false)
	return &JSONLWriter{enc: enc, bw: bw, f: f}, nil
}

func (j *JSONLWriter) Write(e *FileEntry) error { return j.enc.Encode(e) }

func (j *JSONLWriter) Close() error {
	if err := j.bw.Flush(); err != nil {
		return err
	}
	return j.f.Close()
}
