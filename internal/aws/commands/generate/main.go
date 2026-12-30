// Command generate rebuilds commands.txt from the installed AWS CLI and AWS's
// public service reference. Run it from the repository root and review the
// difference before committing.
//
//	go run ./internal/aws/commands/generate -cli DIR -reference DIR
//
// DIR for -cli is the awscli directory that contains data/ac.index. The
// reference directory holds one downloaded JSON file per service.
package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
)

type model struct {
	Metadata   struct{ SigningName, EndpointPrefix string }
	Operations map[string]struct {
		Output   struct{ Shape string }
		Readonly bool
	}
	Shapes map[string]shape
}

type member struct {
	Shape     string
	Sensitive bool
	Streaming bool
}

type shape struct {
	Type      string
	Sensitive bool
	Streaming bool
	Members   map[string]member
	Member    member
	Value     member
	Payload   string
}

type label struct{ write, permission bool }

type option struct {
	Arg      string `json:"argname"`
	Type     string `json:"type_name"`
	Command  string `json:"command"`
	Parent   string `json:"parent"`
	Nargs    string `json:"nargs"`
	Position string `json:"positional_arg"`
	Required int    `json:"required"`
}

// The CLI names a few services differently from their models.
var renamed = map[string]string{"s3": "s3api", "config": "configservice", "codedeploy": "deploy"}

// These exist on every operation. Permit never forwards them.
var dropped = []string{"cli-input-json", "cli-input-yaml", "generate-cli-skeleton"}

func main() {
	cli := flag.String("cli", "", "awscli package directory")
	reference := flag.String("reference", "", "directory with service reference JSON")
	out := flag.String("out", "internal/aws/commands", "package directory")
	flag.Parse()
	labels, authorized := readReference(*reference)
	overrides, extra, open := readOverrides(filepath.Join(*out, "overrides.txt"))
	models := readModels(filepath.Join(*cli, "botocore", "data"))
	options := readOptions(filepath.Join(*cli, "data", "ac.index"))

	type line struct{ parent, text string }
	var lines []line
	used := map[string]bool{}
	for _, c := range readCommands(filepath.Join(*cli, "data", "ac.index")) {
		key := strings.TrimPrefix(c.Parent+"."+c.Command, "aws.")
		class, mark := "unknown", "-"
		var masks []string
		if op, ok := models[strings.TrimPrefix(c.Parent, "aws.")+"."+squash(c.Command)]; ok {
			class, mark = classify(op, labels, authorized)
			masks = op.masks
		} else if strings.HasSuffix(c.Parent, ".wait") {
			class = "read" // a waiter repeats one describe call
		}
		service := strings.TrimPrefix(c.Parent, "aws.")
		if o, ok := overrides[service+".*"]; ok && class == "read" {
			class, used[service+".*"] = o, true
		}
		if o, ok := overrides[key]; ok {
			class, used[key] = o, true
			// A golden test compares this mark with the reviewed list.
			mark = strings.ToUpper(mark)
		}
		for _, m := range extra[key] {
			masks, used["mask."+key] = append(masks, m), true
		}
		var shown []string
		for _, m := range open[key] {
			i := slices.Index(masks, m)
			if i < 0 {
				log.Fatalf("%s does not hide %s", key, m)
			}
			masks, shown, used["unmask."+key] = slices.Delete(slices.Clone(masks), i, i+1), append(shown, m), true
		}
		text := c.Command + " " + class + " " + mark
		if class == "read" {
			for _, o := range options[c.Parent+"."+c.Command] {
				text += " " + o
			}
			for _, m := range masks {
				text += " !" + m
			}
			for _, m := range shown {
				text += " ~" + m // compared with the reviewed list by a golden test
			}
		}
		lines = append(lines, line{strings.TrimPrefix(c.Parent, "aws."), text})
	}
	for key := range extra {
		overrides["mask."+key] = "mask"
	}
	for key := range open {
		overrides["unmask."+key] = "unmask"
	}
	for key := range overrides {
		if !used[key] {
			log.Fatalf("override for unknown command %s", key)
		}
	}
	slices.SortFunc(lines, func(a, b line) int {
		if a.parent != b.parent {
			return strings.Compare(a.parent, b.parent)
		}
		return strings.Compare(a.text, b.text)
	})
	var file bytes.Buffer
	version, err := exec.Command(cliBinary(*cli), "--version").Output()
	check(err)
	name, _, _ := strings.Cut(string(version), " ")
	fmt.Fprintf(&file, "# Generated from %s by internal/aws/commands/generate. Do not edit.\n", name)
	parent := ""
	for _, l := range lines {
		if l.parent != parent {
			parent = l.parent
			fmt.Fprintf(&file, "@%s\n", strings.ReplaceAll(parent, ".", " "))
		}
		fmt.Fprintln(&file, l.text)
	}
	check(os.WriteFile(filepath.Join(*out, "commands.txt"), file.Bytes(), 0644))
}

func cliBinary(dir string) string {
	for d := dir; len(d) > 1; d = filepath.Dir(d) {
		if _, err := os.Stat(filepath.Join(d, "bin", "aws")); err == nil {
			return filepath.Join(d, "bin", "aws")
		}
	}
	return "aws"
}

type operation struct {
	model, name string
	signing     string
	streams     bool
	readonly    bool // stated in the service model
	masks       []string
}

var (
	readVerb   = regexp.MustCompile(`^(BatchGet|BatchDescribe|Describe|Filter|Get|Head|List|Lookup|Query|Scan|Search|Select)([A-Z0-9]|$)`)
	runVerb    = regexp.MustCompile(`^(Abort|Cancel|Complete|Continue|Execute|Failover|Invoke|Pause|Promote|Publish|Reboot|Rebuild|Redrive|Rerun|Reset|Restart|Resume|Retry|Rollback|Rotate|Run|Send|Signal|Start|Stop|Submit|Switchover|Trigger)([A-Z0-9]|$)`)
	deleteVerb = regexp.MustCompile(`^(Batch)?(Delete|Deregister|Destroy|Purge|Remove|Terminate|ScheduleKeyDeletion)([A-Z0-9]|$)`)
	// Settings are described and listed. A get can return the secret itself.
	fetchVerb   = regexp.MustCompile(`^(BatchGet|Filter|Get|Lookup|Query|Scan|Select)`)
	secretName  = regexp.MustCompile(`(ApiKey|Credential|Decrypt|LoginUrl|OAuth|Pass(word|code)|Presigned|PrivateKey|Secret|Signed|SigninUrl|Token|CloneUrl|AuthenticationUrl)`)
	contentName = regexp.MustCompile(`(^(Filter|Query|Scan|Select)|(Answers?|Archive|Asset|Attachments?|Blob|Bod(y|ies)|Chunk|Clip|Contents?|Conversation|Documents?|Download.*|Entit(y|ies)|Events?|Export|Files?|Items?|Logs?|LogObject|Media|Messages?|Objects?|Pages?|Payload|Queries|Query|QueryResultsV2|Records?|Results?|Rows|Samples?|Statement|Text|Transcripts?|Data)$)`)
	metricName  = regexp.MustCompile(`(Metric|Metrics|Performance|Forecast|Usage|Catalog|Meta|Metadata)Data$|Metadata$`)
)

// A read needs two signs: AWS labels it as one and its name says so. AWS
// labels some grants, deletions and model calls as reads.
func classify(op operation, labels map[string]label, authorized map[string][]string) (string, string) {
	actions, ok := authorized[op.model+"."+op.name]
	if !ok {
		actions = []string{op.signing + "." + strings.ToLower(op.name)}
	}
	known, write, permission := len(actions) > 0, false, false
	for _, a := range actions {
		l, ok := labels[a]
		known = known && ok
		write = write || l.write
		permission = permission || l.permission
	}
	// An upload may also set an ACL. The operation's own action decides.
	for _, a := range actions {
		if _, name, _ := strings.Cut(a, "."); name == strings.ToLower(op.name) {
			permission = labels[a].permission
		}
	}
	mark := "r"
	switch {
	case !known && op.readonly:
	case !known:
		mark = "?"
	case permission:
		mark = "p"
	case write:
		mark = "w"
	}
	reads := readVerb.MatchString(op.name)
	switch {
	case mark == "r" && reads:
		fetches := fetchVerb.MatchString(op.name)
		switch {
		case fetches && secretName.MatchString(op.name):
			return "credential", mark
		case op.streams || fetches && contentName.MatchString(op.name) && !metricName.MatchString(op.name):
			return "data", mark
		}
		return "read", mark
	case deleteVerb.MatchString(op.name):
		return "delete", mark
	case permission:
		return "access", mark
	case runVerb.MatchString(op.name):
		return "operation", mark
	}
	return "configuration", mark
}

func readReference(dir string) (map[string]label, map[string][]string) {
	labels, authorized := map[string]label{}, map[string][]string{}
	files, err := filepath.Glob(filepath.Join(dir, "*.json"))
	check(err)
	if len(files) < 400 {
		log.Fatal("incomplete service reference")
	}
	for _, name := range files {
		var service struct {
			Name    string
			Actions []struct {
				Name        string
				Annotations struct {
					Properties struct{ IsWrite, IsPermissionManagement, IsTaggingOnly bool }
				}
			}
			Operations []struct {
				Name              string
				AuthorizedActions []struct{ Name, Service string }
				SDK               []struct{ Name string }
			}
		}
		decode(name, &service)
		for _, a := range service.Actions {
			p := a.Annotations.Properties
			labels[service.Name+"."+strings.ToLower(a.Name)] = label{p.IsWrite || p.IsTaggingOnly, p.IsPermissionManagement}
		}
		for _, o := range service.Operations {
			var actions []string
			for _, a := range o.AuthorizedActions {
				actions = append(actions, a.Service+"."+strings.ToLower(a.Name))
			}
			for _, sdk := range o.SDK {
				authorized[sdk.Name+"."+o.Name] = actions
			}
		}
	}
	return labels, authorized
}

// Models are indexed by the CLI's name for each operation.
func readModels(dir string) map[string]operation {
	files, err := filepath.Glob(filepath.Join(dir, "*", "*", "service-2.json"))
	check(err)
	found := map[string]operation{}
	for _, name := range files {
		var m model
		decode(name, &m)
		service := filepath.Base(filepath.Dir(filepath.Dir(name)))
		command := service
		if r, ok := renamed[service]; ok {
			command = r
		}
		signing := m.Metadata.SigningName
		if signing == "" {
			signing = m.Metadata.EndpointPrefix
		}
		for op, spec := range m.Operations {
			o := operation{model: service, name: op, signing: signing, readonly: spec.Readonly}
			if spec.Output.Shape != "" {
				root := m.Shapes[spec.Output.Shape]
				payload := root.Members[root.Payload]
				o.streams = payload.Streaming || m.Shapes[payload.Shape].Streaming
				m.masks(spec.Output.Shape, "", nil, &o.masks)
				slices.Sort(o.masks)
			}
			found[command+"."+squash(op)] = o
		}
	}
	return found
}

// masks lists the fields that AWS marks as sensitive in a response.
func (m model) masks(name, path string, seen []string, out *[]string) {
	if slices.Contains(seen, name) || len(seen) > 12 {
		return
	}
	seen = append(slices.Clone(seen), name)
	s := m.Shapes[name]
	visit := func(next member, path string) {
		if next.Sensitive || m.Shapes[next.Shape].Sensitive {
			*out = append(*out, path)
		} else {
			m.masks(next.Shape, path, seen, out)
		}
	}
	for field, next := range s.Members {
		visit(next, strings.TrimPrefix(path+"."+field, "."))
	}
	switch s.Type {
	case "list":
		visit(s.Member, path+"[]")
	case "map":
		visit(s.Value, path+"{}")
	}
}

func squash(name string) string { return strings.ToLower(strings.ReplaceAll(name, "-", "")) }

func query(index, sql string, target any) {
	data, err := exec.Command("/usr/bin/sqlite3", "-readonly", "-json", index, sql).Output()
	check(err)
	check(json.Unmarshal(data, target))
}

type command struct{ Command, Parent string }

func readCommands(index string) []command {
	var list []command
	query(index, `select command, parent from command_table where parent like 'aws%'
		and not exists (select 1 from command_table c where c.parent = command_table.parent || '.' || command_table.command)`, &list)
	return list
}

func readOptions(index string) map[string][]string {
	var list []option
	query(index, `select argname, type_name, command, parent, coalesce(nargs, '') nargs, positional_arg, required from param_table order by param_id`, &list)
	found := map[string][]string{}
	for _, o := range list {
		if slices.Contains(dropped, o.Arg) {
			continue
		}
		text := o.Arg
		switch {
		case o.Position != "0":
			text = "<" + o.Arg + ">"
		case o.Type == "boolean" && o.Nargs == "":
			text += "?"
		case o.Nargs == "*" || o.Nargs == "+":
			text += "*"
		case o.Nargs != "":
			text += "=" + o.Nargs
		}
		if o.Required == 1 {
			text += "+"
		}
		key := o.Parent + "." + o.Command
		found[key] = append(found[key], text)
	}
	return found
}

func readOverrides(name string) (classes map[string]string, extra, open map[string][]string) {
	f, err := os.Open(name)
	check(err)
	defer f.Close()
	found, masks, unmasked := map[string]string{}, map[string][]string{}, map[string][]string{}
	lines := bufio.NewScanner(f)
	for lines.Scan() {
		text, _, _ := strings.Cut(lines.Text(), "#")
		words := strings.Fields(text)
		if len(words) == 0 {
			continue
		}
		class := words[0]
		if (class == "mask" || class == "unmask") && len(words) > 2 {
			key, into := strings.Join(words[1:len(words)-1], "."), masks
			if class == "unmask" {
				into = unmasked
			}
			into[key] = append(into[key], words[len(words)-1])
			continue
		}
		key := strings.Join(words[1:], ".")
		if len(words) < 2 || found[key] != "" {
			log.Fatalf("bad override %q", lines.Text())
		}
		found[key] = class
	}
	check(lines.Err())
	return found, masks, unmasked
}

func decode(name string, target any) {
	data, err := os.ReadFile(name)
	check(err)
	check(json.Unmarshal(data, target))
}

func check(err error) {
	if err != nil {
		log.Fatal(err)
	}
}
