package gmcrypto

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"net/http"
	"strconv"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/go-redis/redis/v8"
)

const (
	// SM4SessionKeyPrefix Redis中SM4会话密钥的前缀
	SM4SessionKeyPrefix = "sm4_session:"
	// SM4SessionTTL SM4会话密钥过期时间（与JWT一致）
	SM4SessionTTL = 7 * 24 * time.Hour
	// TimestampTolerance 时间戳容差（秒），防重放
	TimestampTolerance = 5 * 60
)

// EncryptedRequest 加密请求结构
type EncryptedRequest struct {
	EncryptedData string `json:"encrypted_data"`
	Timestamp     string `json:"timestamp"`
	Sign          string `json:"sign"`
}

// EncryptedResponse 加密响应结构
type EncryptedResponse struct {
	EncryptedData string `json:"encrypted_data"`
	Timestamp     string `json:"timestamp"`
	Sign          string `json:"sign"`
}

// bodyBufferWriter 自定义ResponseWriter，用于拦截响应body
type bodyBufferWriter struct {
	gin.ResponseWriter
	body *bytes.Buffer
}

func (w *bodyBufferWriter) Write(b []byte) (int, error) {
	return w.body.Write(b)
}

// SM4SessionRedisKey 根据token生成Redis key
func SM4SessionRedisKey(token string) string {
	return SM4SessionKeyPrefix + SM3Hash([]byte(token))
}

// StoreSM4SessionKey 存储SM4会话密钥到Redis
func StoreSM4SessionKey(rdb *redis.Client, token string, sm4Key []byte) error {
	redisKey := SM4SessionRedisKey(token)
	return rdb.Set(rdb.Context(), redisKey, hex.EncodeToString(sm4Key), SM4SessionTTL).Err()
}

// GetSM4SessionKey 从Redis获取SM4会话密钥
func GetSM4SessionKey(rdb *redis.Client, token string) ([]byte, error) {
	redisKey := SM4SessionRedisKey(token)
	hexKey, err := rdb.Get(rdb.Context(), redisKey).Result()
	if err != nil {
		return nil, err
	}
	return hex.DecodeString(hexKey)
}

// CopySM4SessionKey 复制SM4密钥到新token（token刷新时使用）
func CopySM4SessionKey(rdb *redis.Client, oldToken, newToken string) {
	oldKey := SM4SessionRedisKey(oldToken)
	ctx := rdb.Context()
	if hexVal, err := rdb.Get(ctx, oldKey).Result(); err == nil {
		newKey := SM4SessionRedisKey(newToken)
		rdb.Set(ctx, newKey, hexVal, SM4SessionTTL)
	}
}

// SM4EncryptMiddleware 国密SM4加密通信Gin中间件
// rdb: Redis客户端实例
// logger: 可选的日志函数(用于记录错误)，传nil则不记录
func SM4EncryptMiddleware(rdb *redis.Client, logger func(msg string, err error)) gin.HandlerFunc {
	if logger == nil {
		logger = func(msg string, err error) {}
	}

	return func(c *gin.Context) {
		token := c.Request.Header.Get("x-token")

		// 获取SM4会话密钥
		sm4Key, err := GetSM4SessionKey(rdb, token)
		if err != nil || len(sm4Key) == 0 {
			// 没有SM4密钥：客户端未升级或未进行密钥交换，放行（向后兼容）
			c.Next()
			return
		}

		// ======= 请求解密验签 =======
		bodyBytes, err := io.ReadAll(c.Request.Body)
		if err != nil {
			c.JSON(http.StatusBadRequest, gin.H{"code": 7, "msg": "读取请求body失败", "data": gin.H{}})
			c.Abort()
			return
		}

		var encReq EncryptedRequest
		if err := json.Unmarshal(bodyBytes, &encReq); err != nil || encReq.EncryptedData == "" {
			// 没有encrypted_data：可能是未加密请求（兼容模式），放行
			c.Request.Body = io.NopCloser(bytes.NewReader(bodyBytes))
			c.Next()
			return
		}

		// 验证时间戳（防重放攻击）
		ts, err := strconv.ParseInt(encReq.Timestamp, 10, 64)
		if err != nil {
			c.JSON(http.StatusBadRequest, gin.H{"code": 7, "msg": "无效的时间戳", "data": gin.H{}})
			c.Abort()
			return
		}
		now := time.Now().Unix()
		if math.Abs(float64(now-ts)) > float64(TimestampTolerance) {
			c.JSON(http.StatusBadRequest, gin.H{"code": 7, "msg": "请求已过期", "data": gin.H{}})
			c.Abort()
			return
		}

		// 验证SM3签名
		if !SM3Verify(encReq.Timestamp, encReq.EncryptedData, sm4Key, encReq.Sign) {
			c.JSON(http.StatusBadRequest, gin.H{"code": 7, "msg": "签名验证失败", "data": gin.H{}})
			c.Abort()
			return
		}

		// SM4解密请求body
		decrypted, err := SM4CBCDecrypt(sm4Key, encReq.EncryptedData)
		if err != nil {
			logger("SM4解密请求失败", err)
			c.JSON(http.StatusBadRequest, gin.H{"code": 7, "msg": "数据解密失败", "data": gin.H{}})
			c.Abort()
			return
		}

		// 替换request body为解密后的明文
		c.Request.Body = io.NopCloser(bytes.NewReader(decrypted))
		c.Request.ContentLength = int64(len(decrypted))

		// ======= 拦截响应body =======
		bufWriter := &bodyBufferWriter{
			ResponseWriter: c.Writer,
			body:           bytes.NewBuffer(nil),
		}
		c.Writer = bufWriter

		c.Next()

		// ======= 响应加密签名 =======
		responseBody := bufWriter.body.Bytes()
		if len(responseBody) == 0 {
			return
		}

		encryptedData, err := SM4CBCEncrypt(sm4Key, responseBody)
		if err != nil {
			logger("SM4加密响应失败", err)
			bufWriter.ResponseWriter.Write(responseBody)
			return
		}

		respTimestamp := fmt.Sprintf("%d", time.Now().Unix())
		respSign := SM3Sign(respTimestamp, encryptedData, sm4Key)

		encResp := EncryptedResponse{
			EncryptedData: encryptedData,
			Timestamp:     respTimestamp,
			Sign:          respSign,
		}
		respJSON, _ := json.Marshal(encResp)

		bufWriter.ResponseWriter.Header().Set("Content-Type", "application/json; charset=utf-8")
		bufWriter.ResponseWriter.Header().Set("Content-Length", strconv.Itoa(len(respJSON)))
		bufWriter.ResponseWriter.WriteHeader(http.StatusOK)
		bufWriter.ResponseWriter.Write(respJSON)
	}
}
