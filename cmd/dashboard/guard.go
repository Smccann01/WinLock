package main

import "winlock/internal/operations"

func guard(root string) (string, error) { return operations.Installed(root) }
