package main

import (
	"net/http"

	"github.com/labstack/echo/v5"
)

func forbiddenResponse(c *echo.Context, msg string) error {
	return c.String(http.StatusForbidden, msg)
}
