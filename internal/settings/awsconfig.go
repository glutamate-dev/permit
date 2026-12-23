package settings

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"syscall"
	"text/tabwriter"

	"github.com/glutamate-dev/permit/internal/aws"
)

// Discovery supplies editable hints only. It never follows source_profile,
// runs a credential provider, or grants access based on a file.
type ProfileHint struct {
	Name    string
	Region  string
	Account string
}

var (
	ErrAWSConfig = errors.New("cannot scan ~/.aws/config safely. Enter the profile manually")
	roleAccount  = regexp.MustCompile(`^arn:aws:iam::([0-9]{12}):role/[A-Za-z0-9+=,.@_/-]+$`)
)

func ScanAWSConfig(home string) ([]ProfileHint, error) {
	if !filepath.IsAbs(home) {
		return nil, ErrAWSConfig
	}
	f, err := os.OpenFile(filepath.Join(home, ".aws", "config"), os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, ErrAWSConfig
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() {
		return nil, ErrAWSConfig
	}
	return ParseAWSConfig(f)
}

func profileSection(header string) string {
	section, ok := strings.CutPrefix(header, "[")
	if !ok {
		return ""
	}
	section, ok = strings.CutSuffix(section, "]")
	if !ok {
		return ""
	}
	section = strings.TrimSpace(section)
	if section == "default" {
		return section
	}
	parts := strings.Fields(section)
	if len(parts) != 2 || parts[0] != "profile" {
		return ""
	}
	name := parts[1]
	if len(name) > 1 && (name[0] == '"' || name[0] == '\'') && name[0] == name[len(name)-1] {
		name = name[1 : len(name)-1]
	}
	if !aws.ValidProfile(name) {
		return ""
	}
	return name
}

func ParseAWSConfig(r io.Reader) ([]ProfileHint, error) {
	const limit = 1 << 20
	input := &io.LimitedReader{R: r, N: limit + 1}
	scan := bufio.NewScanner(input)
	profiles := map[string]ProfileHint{}
	var p ProfileHint
	var indent int
	var duplicate, seenRegion, seenAccount bool
	flush := func() {
		if p.Name != "" {
			if duplicate {
				p = ProfileHint{Name: p.Name}
			}
			profiles[p.Name] = p
		}
	}
	for scan.Scan() {
		raw := strings.TrimPrefix(scan.Text(), "\ufeff")
		line := strings.TrimSpace(raw)
		if line == "" || line[0] == '#' || line[0] == ';' {
			continue
		}
		if line[0] == '[' {
			flush()
			p = ProfileHint{Name: profileSection(line)}
			_, duplicate = profiles[p.Name]
			indent = -1
			seenRegion, seenAccount = false, false
			continue
		}
		if p.Name == "" || duplicate {
			continue
		}
		// Ignore nested service settings and continuation lines.
		depth := len(raw) - len(strings.TrimLeft(raw, " \t"))
		if indent >= 0 && depth > indent {
			continue
		}
		indent = depth
		key, value, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		value = strings.TrimSpace(value)
		key = strings.ToLower(strings.TrimSpace(key))
		switch key {
		case "region":
			if !seenRegion && len(value) <= 64 && aws.RegionName.MatchString(value) {
				p.Region = value
			} else {
				p.Region = ""
			}
			seenRegion = true
		case "role_arn", "sso_account_id":
			if key == "role_arn" {
				match := roleAccount.FindStringSubmatch(value)
				if match == nil {
					value = ""
				} else {
					value = match[1]
				}
			}
			if !seenAccount && aws.AccountID.MatchString(value) {
				p.Account = value
			} else {
				p.Account = ""
			}
			seenAccount = true
		}
	}
	if scan.Err() != nil || input.N == 0 {
		return nil, ErrAWSConfig
	}
	flush()
	result := make([]ProfileHint, 0, len(profiles))
	for _, hint := range profiles {
		result = append(result, hint)
	}
	slices.SortFunc(result, func(a, b ProfileHint) int { return strings.Compare(a.Name, b.Name) })
	return result, nil
}

func (p ProfileHint) Masked() string {
	if p.Account == "" {
		return ""
	}
	return "…" + p.Account[8:]
}

func PrintScan(w io.Writer, profiles []ProfileHint, asJSON bool) error {
	type row struct {
		Profile string `json:"profile"`
		Region  string `json:"region,omitempty"`
		Account string `json:"maskedAccount,omitempty"`
	}
	rows := make([]row, 0, len(profiles))
	for _, p := range profiles {
		rows = append(rows, row{p.Name, p.Region, p.Masked()})
	}
	if asJSON {
		return json.NewEncoder(w).Encode(rows)
	}
	if len(rows) == 0 {
		_, err := fmt.Fprintln(w, "No supported profiles in ~/.aws/config. Run permit setup to enter one manually.")
		return err
	}
	table := tabwriter.NewWriter(w, 0, 4, 3, ' ', 0)
	fmt.Fprintln(table, "PROFILE\tREGION\tACCOUNT")
	for _, r := range rows {
		fmt.Fprintf(table, "%s\t%s\t%s\n", r.Profile, r.Region, r.Account)
	}
	if err := table.Flush(); err != nil {
		return err
	}
	_, err := fmt.Fprintln(w, "Unverified suggestions from ~/.aws/config · run permit setup to review")
	return err
}
