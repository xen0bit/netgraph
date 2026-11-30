package tui

import "github.com/xen0bit/netgraph/internal/model"

// The TUI reads and writes the filter box's grammar as the web UI does.
func parseFilter(s string) (model.Filter, error) { return model.ParseFilterText(s) }

func filterString(f model.Filter) string { return f.Text() }
