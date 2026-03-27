package main

import (
	"fmt"
	"os"

	gmc "github.com/fzkun/gmcrypto"
)

func main() {
	privKeyHex, pubKeyHex, err := gmc.GenerateSM2KeyPair()
	if err != nil {
		fmt.Fprintf(os.Stderr, "生成SM2密钥对失败: %v\n", err)
		os.Exit(1)
	}

	fmt.Printf("SM2 Private Key (hex): %s\n", privKeyHex)
	fmt.Printf("SM2 Public Key  (hex): %s\n", pubKeyHex)

	// 验证密钥对
	testData := "test"
	encrypted, err := gmc.SM2Encrypt(pubKeyHex, []byte(testData))
	if err != nil {
		fmt.Fprintf(os.Stderr, "加密测试失败: %v\n", err)
		os.Exit(1)
	}
	decrypted, err := gmc.SM2Decrypt(privKeyHex, encrypted)
	if err != nil {
		fmt.Fprintf(os.Stderr, "解密测试失败: %v\n", err)
		os.Exit(1)
	}
	if string(decrypted) != testData {
		fmt.Fprintf(os.Stderr, "密钥对验证失败\n")
		os.Exit(1)
	}
	fmt.Println("密钥对验证通过!")

	fmt.Println("\n使用说明:")
	fmt.Println("1. 将 Private Key 配置到 config.yaml 的 wechat_mini_program.sm2_private_key")
	fmt.Println("2. 将 Public Key 配置到小程序端 utils/sm-crypto.js 的 SM2_PUBLIC_KEY")
}
