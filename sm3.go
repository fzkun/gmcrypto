package gmcrypto

import (
	"encoding/hex"
	"fmt"

	"github.com/tjfoc/gmsm/sm3"
)

// SM3Hash 计算SM3哈希值
func SM3Hash(data []byte) string {
	h := sm3.New()
	h.Write(data)
	return fmt.Sprintf("%x", h.Sum(nil))
}

// SM3Sign 使用SM3生成签名
// 签名内容: SM3(timestamp + data + hex(key))
func SM3Sign(timestamp string, data string, key []byte) string {
	h := sm3.New()
	h.Write([]byte(timestamp))
	h.Write([]byte(data))
	h.Write([]byte(hex.EncodeToString(key)))
	return fmt.Sprintf("%x", h.Sum(nil))
}

// SM3Verify 验证SM3签名
func SM3Verify(timestamp string, data string, key []byte, sign string) bool {
	return SM3Sign(timestamp, data, key) == sign
}
