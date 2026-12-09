// Package ui embeds and serves the shepherd dashboard: a card-based,
// responsive, dependency-free interface rendered with Go templates and
// vanilla HTML/CSS/JavaScript.
package ui

import (
	"embed"
	"html/template"
	"net/http"
)

// FS holds the dashboard template and static assets.
//
//go:embed templates static
var FS embed.FS

// Data is what the dashboard template needs.
type Data struct {
	Version string
}

var page = template.Must(template.ParseFS(FS, "templates/index.html"))

// Render writes the dashboard HTML to w.
func Render(w http.ResponseWriter, d Data) error {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	return page.ExecuteTemplate(w, "index.html", d)
}
