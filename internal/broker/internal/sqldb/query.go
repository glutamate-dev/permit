package sqldb

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"regexp"
	"time"
	"unicode/utf8"

	"github.com/glutamate-dev/permit/internal/database"
)

var hostLabel = regexp.MustCompile(`^[a-z0-9]{1,63}$`)

var ErrDB = errors.New("Database read failed. Check host connectivity, IAM login, database grants, query types and timeout")

var ErrResult = errors.New("Database result exceeded bounds or contained unsupported data")

func queryReadOnly(ctx context.Context, db *sql.DB, statement string, timeout time.Duration, commands ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	conn, err := db.Conn(ctx)
	if err != nil {
		return nil, ErrDB
	}
	defer conn.Close()
	for _, setup := range commands {
		if _, err = conn.ExecContext(ctx, setup); err != nil {
			return nil, ErrDB
		}
	}
	tx, err := conn.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return nil, ErrDB
	}
	defer tx.Rollback()
	rows, err := tx.QueryContext(ctx, statement)
	if err != nil {
		return nil, ErrDB
	}
	defer rows.Close()
	return analyticsResult(rows)
}

// Text plus null preserves exact decimal and 64-bit values through JSON.
func analyticsResult(rows *sql.Rows) ([]byte, error) {
	cols, err := rows.Columns()
	if err != nil || len(cols) == 0 || len(cols) > database.MaxColumns {
		return nil, ErrResult
	}
	out := struct {
		Columns   []string    `json:"columns"`
		Rows      [][]*string `json:"rows"`
		Truncated bool        `json:"_permitTruncated,omitempty"`
	}{Columns: cols, Rows: [][]*string{}}
	size := 0
	for rows.Next() {
		if len(out.Rows) == database.MaxRows {
			out.Truncated = true
			break
		}
		values := make([]*string, len(cols))
		dest := make([]any, len(cols))
		for i := range values {
			dest[i] = &values[i]
		}
		if rows.Scan(dest...) != nil {
			return nil, ErrDB
		}
		for _, v := range values {
			if v == nil {
				continue
			}
			size += len(*v)
			if size > database.MaxResultBytes || !utf8.ValidString(*v) {
				return nil, ErrResult
			}
		}
		out.Rows = append(out.Rows, values)
	}
	if rows.Close() != nil || rows.Err() != nil {
		return nil, ErrDB
	}
	data, err := json.Marshal(out)
	if err != nil || len(data) > database.MaxResultBytes {
		return nil, ErrResult
	}
	return data, nil
}
