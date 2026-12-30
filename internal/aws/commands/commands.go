// Package commands knows every command of the AWS CLI. It says what kind of
// command it is, which options it takes and which response fields are secret.
// It has no host I/O and never forwards text it did not recognize.
package commands

import (
	"crypto/sha256"
	_ "embed"
	"fmt"
	"strings"
	"sync"
)

//go:generate go run ./generate -cli $AWSCLI -reference $REFERENCE -out .

//go:embed commands.txt
var data string

// Class decides who may run a command and how.
type Class string

const (
	Read          Class = "read"
	Data          Class = "data"
	Credential    Class = "credential"
	Operation     Class = "operation"
	Configuration Class = "configuration"
	Access        Class = "access"
	Delete        Class = "delete"
	Local         Class = "local"
	Unknown       Class = "unknown"
)

// Changes reports whether a command can change something in AWS. A command
// that Permit does not know counts as a change.
func (c Class) Changes() bool {
	switch c {
	case Read, Data, Credential, Local:
		return false
	}
	return true
}

// Meaning completes the sentence "This command ...".
func (c Class) Meaning() string {
	switch c {
	case Read:
		return "reads settings or status"
	case Data:
		return "returns stored content or personal data"
	case Credential:
		return "returns something that grants access"
	case Operation:
		return "acts on running resources"
	case Configuration:
		return "changes a lasting setting"
	case Access:
		return "changes who has access"
	case Delete:
		return "deletes something"
	case Local:
		return "works on this computer's files, login or network"
	}
	return "is unknown to this version of Permit, so it counts as a change"
}

type kind byte

const (
	single kind = iota
	flag
	optional // takes one value or none
	list
)

type Option struct {
	Name       string
	Required   bool
	kind       kind
	positional bool
}

type Command struct {
	Name    string // such as "ecs describe-services" or "ecs wait services-stable"
	Class   Class
	Options []Option // for reads only
	Masks   []string // response fields that hold secrets, for reads only
	// Label is AWS's own opinion: r, w, p for permission management, ? for
	// none and - for commands that exist only in the CLI. Upper case marks a
	// reviewed exception.
	Label byte
}

var sections = sync.OnceValue(func() map[string]string {
	found := map[string]string{}
	for _, part := range strings.Split(data, "\n@")[1:] {
		name, body, _ := strings.Cut(part, "\n")
		found[name] = "\n" + body + "\n"
	}
	return found
})

// Version names the AWS CLI release that the catalog describes.
func Version() string {
	_, rest, _ := strings.Cut(data, "Generated from ")
	version, _, _ := strings.Cut(rest, " ")
	return version
}

// Digest identifies the exact set of commands and classes.
var Digest = sync.OnceValue(func() string { return fmt.Sprintf("%x", sha256.Sum256([]byte(data)))[:12] })

// Reads lists the service operations that a session can run.
func Reads(service string) []string {
	var names []string
	for _, line := range strings.Split(sections()[service], "\n") {
		if words := strings.Fields(line); len(words) > 2 && Class(words[1]) == Read && words[2] != "-" {
			names = append(names, service+" "+words[0])
		}
	}
	return names
}

// Syntax shows how to call a read.
func (c Command) Syntax() string {
	text := c.Name
	for _, o := range c.Options {
		arg := "--" + o.Name
		switch {
		case o.positional:
			arg = strings.ToUpper(o.Name)
		case o.kind == single:
			arg += " VALUE"
		case o.kind == optional:
			arg += " [VALUE]"
		case o.kind == list:
			arg += " VALUE ..."
		}
		if !o.Required {
			arg = "[" + arg + "]"
		}
		text += " " + arg
	}
	return text
}

// Services lists the first words and groups that have commands.
func Services() []string {
	var names []string
	for name := range sections() {
		names = append(names, name)
	}
	return names
}

// Lookup finds the command at the start of words and the number of words that
// name it. A known service with an unknown operation is an Unknown command.
func Lookup(words []string) (Command, int) {
	for n := min(len(words), 4); n > 0; n-- {
		parent := strings.Join(words[:n-1], " ")
		if n == 1 {
			parent = "aws"
		}
		if c, ok := find(parent, words[n-1]); ok {
			c.Name = strings.Join(words[:n], " ")
			return c, n
		}
	}
	n := min(len(words), 2)
	return Command{Name: strings.Join(words[:n], " "), Class: Unknown, Label: '-'}, n
}

func find(parent, name string) (Command, bool) {
	if name == "" || strings.ContainsAny(name, " \n@#") {
		return Command{}, false
	}
	body := sections()[parent]
	_, rest, ok := strings.Cut(body, "\n"+name+" ")
	if !ok {
		return Command{}, false
	}
	line, _, _ := strings.Cut(rest, "\n")
	fields := strings.Fields(line)
	c := Command{Class: Class(fields[0]), Label: fields[1][0]}
	for _, field := range fields[2:] {
		if mask, ok := strings.CutPrefix(field, "!"); ok {
			c.Masks = append(c.Masks, mask)
			continue
		}
		if field[0] == '~' {
			continue // a reviewed note that AWS hides this field
		}
		c.Options = append(c.Options, option(field))
	}
	return c, true
}

func option(field string) Option {
	var o Option
	field, o.Required = strings.CutSuffix(field, "+")
	switch {
	case strings.HasPrefix(field, "<"):
		o.positional = true
		field = strings.Trim(field, "<>")
	case strings.HasSuffix(field, "?") && !strings.HasSuffix(field, "=?"):
		o.kind, field = flag, strings.TrimSuffix(field, "?")
	case strings.HasSuffix(field, "*"):
		o.kind, field = list, strings.TrimSuffix(field, "*")
	case strings.HasSuffix(field, "=?"):
		o.kind, field = optional, strings.TrimSuffix(field, "=?")
	case strings.Contains(field, "="):
		field, _, _ = strings.Cut(field, "=")
	}
	o.Name = field
	return o
}
