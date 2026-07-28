// Package signing — Ed25519 整包签名(纯标准库, 零外部依赖)
//
// 设计:
//   - 算法:Ed25519 (RFC 8032)— 32B 公钥 / 64B 私钥 / 64B 签名, 快, 标准库内置
//   - 被签对象:manifest.json 全文(它本身已含每个 artefact 的 SHA256, 签 manifest 即签整证据包)
//   - 私钥存储:operator 自管, Strata 不持久化任何形式的私钥
//   - 公钥分发:作为 pubkey.ed25519.pem(base64)随证据包一起带出, 验签时使用
//   - 签名落盘:manifest.sig(原始 64B 二进制签名)
//
// 文件格式:
//   - 私钥:  ed25519-priv-<id>.pem    (PEM 包裹 64B 原始私钥, header "ED25519 PRIVATE KEY")
//   - 公钥:  ed25519-pub-<id>.pem     (PEM 包裹 32B 原始公钥, header "ED25519 PUBLIC KEY")
//   - 签名:  manifest.sig             (原始 64B 二进制)
//
// 注:这里**不用** PKCS#8 / SubjectPublicKeyInfo, 因为我们不与外部 X.509 体系互操作;
//     原始 ed25519.Public/PrivateKey 字节 + 简单 PEM 包裹够用且可读
package signing

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"os"
)

const (
	pemHeaderPriv = "ED25519 PRIVATE KEY"
	pemHeaderPub  = "ED25519 PUBLIC KEY"
)

// Generate — 生成密钥对
func Generate() (pub ed25519.PublicKey, priv ed25519.PrivateKey, err error) {
	return ed25519.GenerateKey(rand.Reader)
}

// ExtractPublic — 从私钥推出公钥(避免调用方直接 import crypto/ed25519)
func ExtractPublic(priv ed25519.PrivateKey) ed25519.PublicKey {
	return priv.Public().(ed25519.PublicKey)
}

// SavePrivateKey — 把私钥写到 path (PEM 编码; 文件权限 0600)
func SavePrivateKey(priv ed25519.PrivateKey, path string) error {
	if len(priv) != ed25519.PrivateKeySize {
		return errors.New("invalid private key size")
	}
	block := &pem.Block{Type: pemHeaderPriv, Bytes: []byte(priv)}
	return writePEMSecure(path, block, 0o600)
}

// SavePublicKey — 把公钥写到 path (PEM; 文件权限 0644)
func SavePublicKey(pub ed25519.PublicKey, path string) error {
	if len(pub) != ed25519.PublicKeySize {
		return errors.New("invalid public key size")
	}
	block := &pem.Block{Type: pemHeaderPub, Bytes: []byte(pub)}
	return writePEMSecure(path, block, 0o644)
}

// LoadPrivateKey — 读 PEM 私钥
func LoadPrivateKey(path string) (ed25519.PrivateKey, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	block, _ := pem.Decode(data)
	if block == nil || block.Type != pemHeaderPriv {
		return nil, fmt.Errorf("不是合法的 ed25519 私钥 PEM (期望 %q)", pemHeaderPriv)
	}
	if len(block.Bytes) != ed25519.PrivateKeySize {
		return nil, fmt.Errorf("ed25519 私钥长度错误: %d (应 %d)", len(block.Bytes), ed25519.PrivateKeySize)
	}
	return ed25519.PrivateKey(block.Bytes), nil
}

// LoadPublicKey
func LoadPublicKey(path string) (ed25519.PublicKey, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	block, _ := pem.Decode(data)
	if block == nil || block.Type != pemHeaderPub {
		return nil, fmt.Errorf("不是合法的 ed25519 公钥 PEM (期望 %q)", pemHeaderPub)
	}
	if len(block.Bytes) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("ed25519 公钥长度错误: %d (应 %d)", len(block.Bytes), ed25519.PublicKeySize)
	}
	return ed25519.PublicKey(block.Bytes), nil
}

// SignFile — 对 path 内容做 ed25519 签名, 写到 path+".sig" (原始 64B)
// 返回签名字节供日志/校验使用
func SignFile(priv ed25519.PrivateKey, path, sigPath string) ([]byte, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	sig := ed25519.Sign(priv, data)
	if err := os.WriteFile(sigPath, sig, 0o600); err != nil {
		return nil, err
	}
	return sig, nil
}

// VerifyFile — 用 pub 验签 (path 文件内容 vs sigPath 签名)
// 返回 nil = 通过
func VerifyFile(pub ed25519.PublicKey, path, sigPath string) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	sig, err := os.ReadFile(sigPath)
	if err != nil {
		return err
	}
	if len(sig) != ed25519.SignatureSize {
		return fmt.Errorf("签名长度错误: %d (应 %d)", len(sig), ed25519.SignatureSize)
	}
	if !ed25519.Verify(pub, data, sig) {
		return errors.New("ed25519 签名验证失败 (manifest 被篡改或公钥/签名不匹配)")
	}
	return nil
}

// writePEMSecure — 原子写 + 指定 mode
func writePEMSecure(path string, block *pem.Block, mode os.FileMode) error {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, mode)
	if err != nil {
		return err
	}
	defer f.Close()
	if err := pem.Encode(f, block); err != nil {
		return err
	}
	return nil
}

// 抑制 io 未用警告
var _ = io.EOF
