package database

import (
	"errors"
	"strings"
	"testing"

	"github.com/glutamate-dev/permit/internal/policy"
)

func TestAnalytics(t *testing.T) {
	v := Views{"reports.orders": {"country", "amount", "ts"}}
	for raw, want := range map[string]string{
		"select country, sum(amount) as revenue from reports.orders group by country order by revenue desc":                                                                                            `SELECT "country", sum("amount") AS "revenue" FROM "reports"."orders" GROUP BY 1 ORDER BY 2 DESC LIMIT 101`,
		"SELECT country, count(*) FROM reports.orders GROUP BY 1 ORDER BY 2 DESC LIMIT 10":                                                                                                             `SELECT "country", count(*) FROM "reports"."orders" GROUP BY 1 ORDER BY 2 DESC LIMIT 10`,
		"select distinct COUNTRY from reports.orders where country='DE' and amount >= 1.50;":                                                                                                           `SELECT DISTINCT "country" FROM "reports"."orders" WHERE "country" = 'DE' AND "amount" >= 1.50 LIMIT 101`,
		"select date_trunc('month',ts) as month, sum(amount) as total, count(distinct country) from reports.orders\nwhere ts >= '2026-01-01' and country is not null group by 1 order by 1 asc,2 desc": `SELECT date_trunc('month', "ts") AS "month", sum("amount") AS "total", count(DISTINCT "country") FROM "reports"."orders" WHERE "ts" >= '2026-01-01' AND "country" IS NOT NULL GROUP BY 1 ORDER BY 1 ASC, 2 DESC LIMIT 101`,
	} {
		got, err := v.Compile(raw)
		if err != nil || got != want {
			t.Errorf("%q => %q, %v", raw, got, err)
		}
	}
	for _, raw := range []string{"", "update reports.orders set amount=0", "select * from reports.orders",
		"select country into temp t from reports.orders", "select private from reports.orders",
		"select count(*) from reports.orders where private is null", "select amount from other.orders",
		"select count(*) from orders", "select count(*) from reports.orders; drop table t",
		"select count(*) from reports.orders union select count(*) from reports.orders",
		"select count(*) from reports.orders where country='DE' or true",
		"select count(*) from reports.orders where country='x\\' or true --'",
		"select count(*) from reports.orders where country=$$opaque$$",
		"select count(*) from reports.orders where ts>current_timestamp",
		"select count(*) from reports.orders where ts=(select ts from reports.orders)",
		"select count(*) from reports.orders join other.orders on true",
		"select count(*) from reports.orders order by 2", "select country from reports.orders order by private",
		"select country, amount as country from reports.orders", "select count(*) from reports.orders limit 101",
		"select count(*) from reports.orders limit 1.5", "select count(*) from reports.orders offset 2",
		"select count(*) from reports.orders --comment", "select /**/country from reports.orders",
		"select evil(country) from reports.orders", "select date_trunc('secret', ts) from reports.orders",
		"select " + strings.Repeat("country,", 32) + "country from reports.orders",
		"select count(*) from reports.orders" + strings.Repeat(" ", MaxSQL),
	} {
		if got, err := v.Compile(raw); got != "" || !errors.Is(err, policy.ErrDenied) {
			t.Errorf("accepted %q", raw)
		}
	}
}
