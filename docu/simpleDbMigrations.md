# simpleDbMigrations

Runs numbered SQL files (`0.sql`, `1.sql`, …) from a directory up to a required version and
records each applied version in `simple_db_migrations`.

```go
version, err := simpledbmigrations.NewMigration(pool).RunMigrations("db/migrations", 28)
```

## Transactions

Each file runs in one transaction together with the insert of its version. A failure or a
dropped connection leaves either both or neither, so the next start re-runs the file from a
clean state. A file must not contain its own `COMMIT`: it would end that transaction early.

Some statements Postgres refuses inside a transaction, e.g. `CREATE INDEX CONCURRENTLY`.
Put the marker below as the first line of such a file:

```sql
-- simpledbmigrations:no-transaction
CREATE INDEX CONCURRENTLY orders_customer_idx ON orders (customer_id);
```

The file then runs on its own and its version is recorded afterwards. A crash between the two
re-runs the file on the next start, so write such a file to be idempotent (`IF NOT EXISTS`).
Keep it to one statement: Postgres runs several statements sent at once as one implicit
transaction anyway.

`ALTER TYPE … ADD VALUE` needs no marker on Postgres 12+, as long as the same file does not use
the new value.
