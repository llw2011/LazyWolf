//go:build !windows

package client

import "lazywolf/internal/folderhelper"

func enableServiceChecks(*folderhelper.Config) {}
