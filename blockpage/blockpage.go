// Package blockpage holds the block page, and the design that it shares with
// the filter's other pages. Pages carry their styles and logo with them, as
// they are shown in place of other sites.
package blockpage

import (
	"embed"
	"encoding/base64"
	"html/template"
	"path/filepath"
)

//go:embed design
var files embed.FS

func read(name string) []byte {
	data, err := files.ReadFile("design/" + name)
	if err != nil {
		panic(err) // embedded, so it can't be missing
	}
	return data
}

func design() *template.Template {
	css := template.CSS(read("canopy.css"))
	logo := template.URL("data:image/png;base64," + base64.StdEncoding.EncodeToString(read("logo.png")))
	return template.Must(template.New("design").Funcs(template.FuncMap{
		"canopyCSS":  func() template.CSS { return css },
		"canopyLogo": func() template.URL { return logo },
	}).Parse(string(read("design.html"))))
}

// Load reads the block page at path. It may use the templates "canopy-top",
// which takes a title, and "canopy-bottom", or be a complete page of its own.
func Load(path string) (*template.Template, error) {
	t, err := design().ParseFiles(path)
	if err != nil {
		return nil, err
	}
	return t.Lookup(filepath.Base(path)), nil
}

// Message is a page with a heading and a sentence.
type Message struct {
	Title, Text string
	Username    string // if set, shown with a button to sign out
}

// MessagePage renders a Message.
var MessagePage = design().Lookup("canopy-message")
