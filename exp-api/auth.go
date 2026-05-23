package main

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/labstack/echo/v5"
	"golang.org/x/crypto/argon2"
)

type LoginRequest struct {
	Username string `json:"username"`
	Password string `json:"password"`
}

type LoginResponse struct {
	Token string `json:"token"`
}

func hashPassword(password string) []byte {
	// TODO(v0.1): read this from config file
	hashMemory := 19 * 1024 // 19MiB memory according to https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html
	hashParallelism := 1
	hashIter := 2
	hashSalt := os.Getenv("ARGON2ID_SALT")

	key := argon2.IDKey([]byte(password), []byte(hashSalt), uint32(hashIter), uint32(hashMemory), uint8(hashParallelism), 32)
	return key
}

func makeJWT() string {
	jwtSigningKey, _ := hex.DecodeString(os.Getenv("JWT_SIGNING_KEY"))
	t := jwt.NewWithClaims(jwt.SigningMethodHS256,
		jwt.MapClaims{
			"iss":  "exp-v2",
			"role": "superuser",
			"exp":  time.Now().Add(time.Hour * 24).Unix(),
		})
	s, err := t.SignedString(jwtSigningKey)
	if err != nil {
		fmt.Printf("err creating jwt: %v\n", err)
	}

	return s
}

func validateJWT(tokenString string) (bool, error) {
	jwtSigningKey, _ := hex.DecodeString(os.Getenv("JWT_SIGNING_KEY"))
	token, err := jwt.Parse(tokenString, func(t *jwt.Token) (any, error) {
		return jwtSigningKey, nil
	})

	if err != nil {
		return false, err
	}

	return token.Valid, nil
}

func AuthorizeJWTMiddleware(next echo.HandlerFunc) echo.HandlerFunc {
	return func(c *echo.Context) error {
		authHeader := c.Request().Header["Authorization"]
		if len(authHeader) == 0 || authHeader[0] == "" {
			return forbiddenResponse(c, "unauthorized")
		}

		authHeaderSplit := strings.Split(authHeader[0], " ")
		if len(authHeaderSplit) != 2 || authHeaderSplit[0] != "Bearer" {
			return forbiddenResponse(c, "unauthorized")
		}

		jwtString := authHeaderSplit[1]
		valid, err := validateJWT(jwtString)
		if err != nil {
			c.Logger().Error("error validating jwt", "err", err)
			return forbiddenResponse(c, "unauthorized")
		}

		if !valid {
			return forbiddenResponse(c, "unauthorized")
		}

		return next(c)
	}
}

func LoginRoute(c *echo.Context) error {
	var body LoginRequest
	err := echo.BindBody(c, &body)
	if err != nil || body.Password == "" {
		// TODO(v0.1): better error handling
		return c.String(http.StatusBadRequest, "bad request")
	}

	refPassword := make([]byte, 32)
	base64.RawStdEncoding.Decode(refPassword, []byte(os.Getenv("PASSWORD_HASH")))
	hashedPassword := hashPassword(body.Password)
	if !bytes.Equal(refPassword, hashedPassword) {
		return c.String(http.StatusBadRequest, "incorrect credentials")
	}

	resp := &LoginResponse{Token: makeJWT()}
	return c.JSON(http.StatusOK, resp)
}
