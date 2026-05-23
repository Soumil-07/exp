package main

import (
	"encoding/base64"
	"fmt"
	"os"

	"golang.org/x/crypto/argon2"
)

func main() {
	if len(os.Args) != 2 {
		fmt.Println("expecting exactly 1 argument: password")
		os.Exit(1)
	}

	password := os.Args[1]

	hashMemory := 19 * 1024 // 19MiB memory according to https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html
	hashParallelism := 1
	hashIter := 2
	hashSalt := os.Getenv("ARGON2ID_SALT")

	key := argon2.IDKey([]byte(password), []byte(hashSalt), uint32(hashIter), uint32(hashMemory), uint8(hashParallelism), 32)
	fmt.Println(base64.RawStdEncoding.EncodeToString(key))
}
