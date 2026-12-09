package main

import (
	"path/filepath"
	"testing"

	"github.com/azzurrotech/shepherd/internal/config"
)

func TestInitGeneratesConfig(t *testing.T) {
	path := filepath.Join(t.TempDir(), "shepherd.json")
	if err := initConfig(path); err != nil {
		t.Fatalf("initConfig: %v", err)
	}
	cfg, err := config.Load(path)
	if err != nil {
		t.Fatalf("generated config should load and validate: %v", err)
	}
	if len(cfg.Secret) < 32 {
		t.Error("secret should be auto-generated with >= 32 chars")
	}
}
