package logview

import tm "github.com/tangine/tangine/go/pkg/tangine"

var Funcs = tm.Registry{
	"Open":   {Fn: Open, Usage: "in: {}\nout: {}\n"},
	"Close":  {Fn: Close, Usage: "in: {}\nout: {}\n"},
	"Render": {Fn: Render, Usage: "in: {email: string, asset: string}\nout: {content: string, mime: string}\n"},
}
