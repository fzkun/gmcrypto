package gmcrypto

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"math/big"

	"github.com/tjfoc/gmsm/sm2"
)

// GenerateSM2KeyPair 生成SM2密钥对
// 返回私钥hex、公钥hex(04开头未压缩格式)
func GenerateSM2KeyPair() (privateKeyHex string, publicKeyHex string, err error) {
	privKey, err := sm2.GenerateKey(rand.Reader)
	if err != nil {
		return "", "", fmt.Errorf("生成SM2密钥对失败: %w", err)
	}
	privateKeyHex = fmt.Sprintf("%064x", privKey.D)
	publicKeyHex = fmt.Sprintf("04%064x%064x", privKey.PublicKey.X, privKey.PublicKey.Y)
	return
}

// SM2Decrypt 使用SM2私钥解密数据
// privateKeyHex: 私钥D值的hex编码
// cipherBase64: base64编码的密文(C1C3C2格式)
func SM2Decrypt(privateKeyHex string, cipherBase64 string) ([]byte, error) {
	privKey, err := ParseSM2PrivateKey(privateKeyHex)
	if err != nil {
		return nil, fmt.Errorf("解析SM2私钥失败: %w", err)
	}

	cipherBytes, err := base64.StdEncoding.DecodeString(cipherBase64)
	if err != nil {
		return nil, fmt.Errorf("base64解码失败: %w", err)
	}

	plaintext, err := sm2.Decrypt(privKey, cipherBytes, sm2.C1C3C2)
	if err != nil {
		return nil, fmt.Errorf("SM2解密失败: %w", err)
	}

	return plaintext, nil
}

// SM2Encrypt 使用SM2公钥加密数据
// publicKeyHex: 公钥hex(04开头未压缩格式)
// plaintext: 明文
func SM2Encrypt(publicKeyHex string, plaintext []byte) (string, error) {
	pubKey, err := ParseSM2PublicKey(publicKeyHex)
	if err != nil {
		return "", fmt.Errorf("解析SM2公钥失败: %w", err)
	}

	cipherBytes, err := sm2.Encrypt(pubKey, plaintext, rand.Reader, sm2.C1C3C2)
	if err != nil {
		return "", fmt.Errorf("SM2加密失败: %w", err)
	}

	return base64.StdEncoding.EncodeToString(cipherBytes), nil
}

// ParseSM2PrivateKey 从hex编码的D值解析SM2私钥
func ParseSM2PrivateKey(hexStr string) (*sm2.PrivateKey, error) {
	dBytes, err := hex.DecodeString(hexStr)
	if err != nil {
		return nil, fmt.Errorf("hex解码失败: %w", err)
	}

	d := new(big.Int).SetBytes(dBytes)
	curve := sm2.P256Sm2()
	x, y := curve.ScalarBaseMult(d.Bytes())

	privKey := &sm2.PrivateKey{
		PublicKey: sm2.PublicKey{
			Curve: curve,
			X:     x,
			Y:     y,
		},
		D: d,
	}
	return privKey, nil
}

// ParseSM2PublicKey 从hex编码解析SM2公钥(04开头未压缩格式)
func ParseSM2PublicKey(hexStr string) (*sm2.PublicKey, error) {
	pubBytes, err := hex.DecodeString(hexStr)
	if err != nil {
		return nil, fmt.Errorf("hex解码失败: %w", err)
	}

	if len(pubBytes) != 65 || pubBytes[0] != 0x04 {
		return nil, fmt.Errorf("无效的SM2公钥格式(需04开头未压缩格式)")
	}

	curve := sm2.P256Sm2()
	x := new(big.Int).SetBytes(pubBytes[1:33])
	y := new(big.Int).SetBytes(pubBytes[33:65])

	return &sm2.PublicKey{Curve: curve, X: x, Y: y}, nil
}
