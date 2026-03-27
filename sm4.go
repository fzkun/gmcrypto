package gmcrypto

import (
	"bytes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"

	"github.com/tjfoc/gmsm/sm4"
)

// SM4CBCEncrypt SM4-CBC模式加密
// 随机生成IV，拼接在密文前面，PKCS7填充，返回base64编码
func SM4CBCEncrypt(key []byte, plaintext []byte) (string, error) {
	if len(key) != sm4.BlockSize {
		return "", errors.New("SM4密钥长度必须为16字节")
	}

	block, err := sm4.NewCipher(key)
	if err != nil {
		return "", fmt.Errorf("创建SM4 cipher失败: %w", err)
	}

	padded := pkcs7Pad(plaintext, sm4.BlockSize)

	iv := make([]byte, sm4.BlockSize)
	if _, err := rand.Read(iv); err != nil {
		return "", fmt.Errorf("生成随机IV失败: %w", err)
	}

	ciphertext := make([]byte, len(padded))
	mode := cipher.NewCBCEncrypter(block, iv)
	mode.CryptBlocks(ciphertext, padded)

	// IV + 密文
	result := append(iv, ciphertext...)
	return base64.StdEncoding.EncodeToString(result), nil
}

// SM4CBCDecrypt SM4-CBC模式解密
// 输入为base64编码的 IV+密文，返回去除PKCS7填充的明文
func SM4CBCDecrypt(key []byte, cipherBase64 string) ([]byte, error) {
	if len(key) != sm4.BlockSize {
		return nil, errors.New("SM4密钥长度必须为16字节")
	}

	data, err := base64.StdEncoding.DecodeString(cipherBase64)
	if err != nil {
		return nil, fmt.Errorf("base64解码失败: %w", err)
	}

	if len(data) < sm4.BlockSize*2 {
		return nil, errors.New("密文数据太短")
	}

	iv := data[:sm4.BlockSize]
	ciphertext := data[sm4.BlockSize:]

	if len(ciphertext)%sm4.BlockSize != 0 {
		return nil, errors.New("密文长度不是块大小的整数倍")
	}

	block, err := sm4.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("创建SM4 cipher失败: %w", err)
	}

	plaintext := make([]byte, len(ciphertext))
	mode := cipher.NewCBCDecrypter(block, iv)
	mode.CryptBlocks(plaintext, ciphertext)

	plaintext, err = pkcs7Unpad(plaintext)
	if err != nil {
		return nil, fmt.Errorf("PKCS7去填充失败: %w", err)
	}

	return plaintext, nil
}

func pkcs7Pad(data []byte, blockSize int) []byte {
	padding := blockSize - len(data)%blockSize
	padBytes := bytes.Repeat([]byte{byte(padding)}, padding)
	return append(data, padBytes...)
}

func pkcs7Unpad(data []byte) ([]byte, error) {
	if len(data) == 0 {
		return nil, errors.New("数据为空")
	}
	padding := int(data[len(data)-1])
	if padding == 0 || padding > sm4.BlockSize || padding > len(data) {
		return nil, errors.New("无效的PKCS7填充")
	}
	for i := len(data) - padding; i < len(data); i++ {
		if data[i] != byte(padding) {
			return nil, errors.New("无效的PKCS7填充")
		}
	}
	return data[:len(data)-padding], nil
}
