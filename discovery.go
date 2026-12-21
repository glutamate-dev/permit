package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"time"
)

const observeUsage = `permit observe [--since DURATION] SESSION.jsonl [...]
permit observe --since DURATION
Without files, --since 24h searches ~/.claude/projects and ~/.codex/sessions.`

type selection struct {
	paths         []string
	start, end    time.Time
	discovered    bool
	claude, codex int
}

func observe(args []string, out io.Writer) error {
	return observeAt(args, out, time.Now().UTC())
}

func observeAt(args []string, out io.Writer, now time.Time) error {
	flags := flag.NewFlagSet("observe", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	since := flags.Duration("since", 0, "lookback duration")
	if err := flags.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			_, err = fmt.Fprintln(out, observeUsage)
			return err
		}
		return errors.New(observeUsage)
	}
	s := selection{paths: flags.Args()}
	if flags.NFlag() > 0 {
		if *since <= 0 {
			return errors.New("--since requires a positive duration such as 24h")
		}
		s.start, s.end = now.Add(-*since), now
	} else if len(s.paths) == 0 {
		return errors.New(observeUsage)
	}
	if len(s.paths) == 0 {
		home, err := os.UserHomeDir()
		if err != nil || !filepath.IsAbs(home) {
			return errors.New("cannot locate home directory")
		}
		s.discovered = true
		for _, root := range []struct {
			dir, sub string
			count    *int
		}{
			{".claude", "projects", &s.claude}, {".codex", "sessions", &s.codex},
		} {
			files, err := discover(home, root.dir, root.sub)
			if err != nil {
				return fmt.Errorf("cannot scan ~/%s/%s", root.dir, root.sub)
			}
			*root.count = len(files)
			s.paths = append(s.paths, files...)
		}
	}
	return report(s, out)
}

// WalkDir skips symlinks in the tree. Check its parent separately.
func discover(home, dir, sub string) ([]string, error) {
	parent := filepath.Join(home, dir)
	info, err := os.Lstat(parent)
	if errors.Is(err, fs.ErrNotExist) || (err == nil && info.Mode()&fs.ModeSymlink != 0) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	root := filepath.Join(parent, sub)
	var files []string
	err = filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if path == root && errors.Is(err, fs.ErrNotExist) {
			return nil
		}
		if err != nil {
			return err
		}
		if d.Type().IsRegular() && filepath.Ext(path) == ".jsonl" {
			files = append(files, path)
		}
		return nil
	})
	return files, err
}
