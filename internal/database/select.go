package database

import (
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/glutamate-dev/permit/internal/policy"
)

// Shared by request validation, the rule view and the host result reader.
const (
	MaxRows        = 100
	MaxColumns     = 32
	MaxSQL         = 4096
	MaxResultBytes = 256 << 10
)

type Views map[string][]string

var (
	identifier   = regexp.MustCompile(`^[a-z_][a-z0-9_]{0,62}$`)
	sqlToken     = regexp.MustCompile(`^[a-zA-Z_][a-zA-Z_0-9]*|^-?[0-9]+(\.[0-9]+)?|^'[a-zA-Z0-9 ._:@+/%-]*'|^<=|^>=|^<>|^!=|^[,.*()=<>;]`)
	errAnalytics = policy.Denied("Use one supported SELECT on an approved relation. Check the session SQL help")
)

func (v Views) valid() bool {
	if len(v) == 0 || len(v) > 16 {
		return false
	}
	for path, cols := range v {
		schema, table, _ := strings.Cut(path, ".")
		if !identifier.MatchString(schema) || !identifier.MatchString(table) ||
			strings.HasPrefix(schema, "pg_") || schema == "information_schema" || len(cols) == 0 || len(cols) > 128 {
			return false
		}
		for i, col := range cols {
			if !identifier.MatchString(col) || slices.Contains(cols[:i], col) {
				return false
			}
		}
	}
	return true
}

type selectParser struct {
	mysql  bool
	quote  string
	tokens []string
	used   []string
}

func (p *selectParser) peek() string {
	if len(p.tokens) == 0 {
		return ""
	}
	return p.tokens[0]
}

func (p *selectParser) take(s string) bool {
	if p.peek() != s || s == "" {
		return false
	}
	p.tokens = p.tokens[1:]
	return true
}

func (p *selectParser) name() string {
	s := p.peek()
	if !identifier.MatchString(s) {
		return ""
	}
	p.take(s)
	return p.quote + s + p.quote
}

func (p *selectParser) column() string {
	s := p.peek()
	p.used = append(p.used, s)
	return p.name()
}

func (p *selectParser) expression() string {
	fn := p.peek()
	if len(p.tokens) < 2 || p.tokens[1] != "(" {
		return p.column()
	}
	p.take(fn)
	p.take("(")
	var arg string
	switch fn {
	case "count", "min", "max", "sum", "avg":
		if fn == "count" && p.take("*") {
			arg = "*"
		} else {
			distinct := p.take("distinct")
			arg = p.column()
			if arg == "" {
				return ""
			}
			if distinct {
				arg = "DISTINCT " + arg
			}
		}
	case "date":
		if !p.mysql {
			return ""
		}
		arg = p.column()
		if arg == "" {
			return ""
		}
	case "date_trunc":
		if p.mysql {
			return ""
		}
		part := p.peek()
		if !slices.Contains([]string{"'hour'", "'day'", "'week'", "'month'", "'quarter'", "'year'"}, part) {
			return ""
		}
		p.take(part)
		if !p.take(",") {
			return ""
		}
		col := p.column()
		if col == "" {
			return ""
		}
		arg = part + ", " + col
	default:
		return ""
	}
	if !p.take(")") {
		return ""
	}
	return fn + "(" + arg + ")"
}

func (p *selectParser) predicate() string {
	col := p.column()
	if col == "" {
		return ""
	}
	if p.take("is") {
		if p.take("not") {
			col += " IS NOT"
		} else {
			col += " IS"
		}
		if !p.take("null") {
			return ""
		}
		return col + " NULL"
	}
	if p.mysql && p.take("in") {
		if !p.take("(") {
			return ""
		}
		var values []string
		for {
			val := p.literal()
			if val == "" || len(values) >= 100 {
				return ""
			}
			values = append(values, val)
			if !p.take(",") {
				break
			}
		}
		if !p.take(")") {
			return ""
		}
		return col + " IN (" + strings.Join(values, ", ") + ")"
	}
	if p.mysql && p.take("like") {
		if !strings.HasPrefix(p.peek(), "'") {
			return ""
		}
		return col + " LIKE " + p.literal()
	}
	op := p.peek()
	if !slices.Contains([]string{"=", "<>", "!=", "<", ">", "<=", ">="}, op) {
		return ""
	}
	p.take(op)
	val := p.literal()
	if val == "" {
		return ""
	}
	return col + " " + op + " " + val
}

// The lexer has already restricted literal tokens to decimal numbers and
// simple quoted ASCII strings with no escaping or quote characters inside.
func (p *selectParser) literal() string {
	val := p.peek()
	if val == "" || !(val[0] == '\'' || val[0] >= '0' && val[0] <= '9' || p.mysql && val[0] == '-' || val == "true" || val == "false") {
		return ""
	}
	p.take(val)
	return val
}

func (p *selectParser) number(max int) int {
	n, err := strconv.Atoi(p.peek())
	if err != nil || n < 1 || n > max {
		return 0
	}
	p.tokens = p.tokens[1:]
	return n
}

func (v Views) Compile(input string) (string, error) {
	return v.CompileSelect(input, "")
}

// Redshift requires fully qualified names. MySQL may omit its one pinned
// database. Always emit a qualified, dialect-quoted relation.
func (v Views) CompileSelect(input, mysqlDatabase string) (string, error) {
	q, err := v.compile(input, mysqlDatabase)
	return q.Statement, err
}

func (v Views) compile(input, mysqlDatabase string) (Query, error) {
	if len(input) > MaxSQL || !v.valid() {
		return Query{}, errAnalytics
	}
	p := selectParser{quote: `"`}
	if mysqlDatabase != "" {
		p.mysql = true
		p.quote = "`"
	}
	for {
		input = strings.TrimLeft(input, " \t\r\n")
		if input == "" {
			break
		}
		tok := sqlToken.FindString(input)
		if tok == "" || len(p.tokens) >= 512 {
			return Query{}, errAnalytics
		}
		input = input[len(tok):]
		if tok[0] != '\'' {
			tok = strings.ToLower(tok)
		}
		p.tokens = append(p.tokens, tok)
	}
	if !p.take("select") {
		return Query{}, errAnalytics
	}
	sql := "SELECT "
	if p.take("distinct") {
		sql += "DISTINCT "
	}
	var fields []string
	positionsByName := map[string]int{}
	for {
		field := p.expression()
		if field == "" || len(fields) >= MaxColumns {
			return Query{}, errAnalytics
		}
		var name string
		if strings.HasPrefix(field, p.quote) {
			name = strings.Trim(field, p.quote)
		}
		if p.take("as") {
			alias := p.name()
			if alias == "" {
				return Query{}, errAnalytics
			}
			name = strings.Trim(alias, p.quote)
			field += " AS " + alias
		}
		fields = append(fields, field)
		if name != "" {
			if _, exists := positionsByName[name]; exists {
				return Query{}, errAnalytics
			}
			positionsByName[name] = len(fields)
		}
		if !p.take(",") {
			break
		}
	}
	if !p.take("from") {
		return Query{}, errAnalytics
	}
	schema, table := mysqlDatabase, p.peek()
	if !identifier.MatchString(table) || !p.take(table) {
		return Query{}, errAnalytics
	}
	if p.take(".") {
		schema, table = table, p.peek()
		if !identifier.MatchString(table) || !p.take(table) {
			return Query{}, errAnalytics
		}
	}
	cols, ok := v[schema+"."+table]
	if !ok || mysqlDatabase != "" && schema != mysqlDatabase {
		return Query{}, policy.ScopeError("Relation outside the approved database scope")
	}
	q := p.quote
	sql += strings.Join(fields, ", ") + " FROM " + q + schema + q + "." + q + table + q
	if p.take("where") {
		var filters []string
		for {
			f := p.predicate()
			if f == "" {
				return Query{}, errAnalytics
			}
			filters = append(filters, f)
			if !p.take("and") {
				break
			}
		}
		sql += " WHERE " + strings.Join(filters, " AND ")
	}
	for _, col := range p.used {
		if !slices.Contains(cols, col) {
			return Query{}, policy.ScopeError("Column outside the approved database scope")
		}
	}
	for _, clause := range []string{"group", "order"} {
		if !p.take(clause) {
			continue
		}
		if !p.take("by") {
			return Query{}, errAnalytics
		}
		var positions []string
		for {
			// Resolve output names locally. Sorting and grouping cannot
			// introduce additional columns or SQL expressions.
			n := positionsByName[p.peek()]
			if n != 0 {
				p.take(p.peek())
			} else {
				n = p.number(len(fields))
			}
			if n == 0 {
				return Query{}, errAnalytics
			}
			pos := strconv.Itoa(n)
			if clause == "order" {
				if p.take("desc") {
					pos += " DESC"
				} else if p.take("asc") {
					pos += " ASC"
				}
			}
			positions = append(positions, pos)
			if !p.take(",") {
				break
			}
		}
		sql += " " + strings.ToUpper(clause) + " BY " + strings.Join(positions, ", ")
	}
	limit := MaxRows + 1 // one extra row detects truncation
	if p.take("limit") {
		limit = p.number(MaxRows)
		if limit == 0 {
			return Query{}, errAnalytics
		}
	}
	p.take(";")
	if len(p.tokens) != 0 {
		return Query{}, errAnalytics
	}
	return Query{Statement: sql + " LIMIT " + strconv.Itoa(limit), Relation: schema + "." + table}, nil
}
