package config

import (
	"os"
)

type Config struct {
	Port       string
	MySQLDSN   string
	JWTSecret  string
	CORSOrigin string
}

func Load() Config {
	return Config{
		Port:       envOrDefault("APP_PORT", "8080"),
		MySQLDSN:   envOrDefault("MYSQL_DSN", "root:root@tcp(127.0.0.1:3306)/vendor_api?parseTime=true"),
		JWTSecret:  envOrDefault("JWT_SECRET", "change-me-in-production"),
		CORSOrigin: envOrDefault("CORS_ORIGIN", "http://localhost:5173"),
	}
}

func envOrDefault(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}
