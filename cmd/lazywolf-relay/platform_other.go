//go:build !windows

package main

func platformCommand(_ []string) (int, bool) { return 0, false }
