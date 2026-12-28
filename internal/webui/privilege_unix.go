// Copyright (c) 2026 Terry PASSAVE. Tous droits réservés.

//go:build !windows

package webui

import "os"

func privilegie() bool { return os.Geteuid() == 0 }
