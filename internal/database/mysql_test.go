package database_test

import (
	"errors"
	"strings"
	"testing"

	"github.com/glutamate-dev/permit/internal/database"
	"github.com/glutamate-dev/permit/internal/policy"
	"github.com/glutamate-dev/permit/internal/testfixture"
)

func TestMySQLPolicy(t *testing.T) {
	g := testfixture.MySQL(t, false)
	for _, tc := range []struct{ input, want string }{
		{"select id from orders where id in (1,2,3) and amount > -2.50 and status like 'P%'", "SELECT `id` FROM `app`.`orders` WHERE `id` IN (1, 2, 3) AND `amount` > -2.50 AND `status` LIKE 'P%' LIMIT 101"},
		{"SELECT id, status FROM orders WHERE id = 42", "SELECT `id`, `status` FROM `app`.`orders` WHERE `id` = 42 LIMIT 101"},
		{"select date(created_at) as day, count(*), SUM(amount) as total from app.orders where status='Paid' and amount>=3.25 group by day order by total desc limit 10", "SELECT date(`created_at`) AS `day`, count(*), sum(`amount`) AS `total` FROM `app`.`orders` WHERE `status` = 'Paid' AND `amount` >= 3.25 GROUP BY 1 ORDER BY 3 DESC LIMIT 10"},
		{"select count(distinct city) from users where city is not null", "SELECT count(DISTINCT `city`) FROM `app`.`users` WHERE `city` IS NOT NULL LIMIT 101"},
	} {
		got, err := g.Views.CompileSelect(tc.input, g.Database)
		if got != tc.want || err != nil {
			t.Error(got, err)
		}
	}
	for _, input := range []string{
		"select id from orders where id in ()", "select id from orders where id in (1,id)", "select id from orders where status like city", "select id from orders where id = --1",
		"select * from orders", "select city from orders", "select id from orders where email='private'",
		"select id from users order by amount", "select id from other.orders", "select id from mysql.user",
		"select id from orders into outfile '/tmp/output'", "select id from orders for update",
		"select id from orders;delete from orders", "select id from orders /*!50000 for update */",
		"select id from orders where id=1 #", "select id from orders where id=0x31",
		"select sleep(1) from orders", "select load_file(id) from users", "select @@version from orders",
		"select date_trunc('month',created_at) from orders", "select id from orders where status='a\\' OR 1=1'",
		"select id from orders where id in (select id from users)", "select id from orders limit 101",
	} {
		if got, err := g.Views.CompileSelect(input, g.Database); got != "" || !errors.Is(err, policy.ErrDenied) {
			t.Errorf("accepted %q", input)
		}
	}
	for _, bad := range []string{"", "--instance shop --database app --table orders=id", "--instance shop --cluster shop --database app --db-user user --table orders=id", "--instance shop --database mysql --db-user user --table user=host", "--cluster shop --database app --db-user user --table other.orders=id", "--instance shop --database app --db-user user --table orders=*", "--instance shop --database app --db-user user --table orders=id --password secret"} {
		if _, err := database.MySQL.ParseGrant("name", g.AWS, strings.Fields(bad)); err == nil {
			t.Error(bad)
		}
	}
}
