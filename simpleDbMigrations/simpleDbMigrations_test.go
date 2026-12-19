package simpledbmigrations_test

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"os"
	"path/filepath"
	"strconv"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	simpledbmigrations "github.com/blueyellowstudio/goose-base/simpleDbMigrations"
)

func TestRunMigrations_AppliesFilesAndRecordsEachVersion(t *testing.T) {
	pool := scratchDatabase(t)
	dir := migrationFiles(t,
		"CREATE TABLE first (id INT);",
		"CREATE TABLE second (id INT); INSERT INTO second VALUES (1);",
	)

	version, err := simpledbmigrations.NewMigration(pool).RunMigrations(dir, 1)

	require.NoError(t, err)
	assert.Equal(t, 1, version)
	assert.Equal(t, []int{0, 1}, recordedVersions(t, pool))
	assert.True(t, tableExists(t, pool, "first"))
	assert.True(t, tableExists(t, pool, "second"))
}

func TestRunMigrations_FailureAfterFileRanRollsBackFileAndRecord(t *testing.T) {
	pool := scratchDatabase(t)
	// The file records its own version, so recording it again fails after the file ran.
	dir := migrationFiles(t,
		"CREATE TABLE applied (id INT); INSERT INTO simple_db_migrations (id) VALUES (0);",
	)

	_, err := simpledbmigrations.NewMigration(pool).RunMigrations(dir, 0)

	require.Error(t, err)
	assert.False(t, tableExists(t, pool, "applied"), "file must not stay applied without its record")
	assert.Empty(t, recordedVersions(t, pool))
}

func TestRunMigrations_RetryAfterRolledBackFileSucceeds(t *testing.T) {
	pool := scratchDatabase(t)
	dir := migrationFiles(t,
		"CREATE TYPE mood AS ENUM ('ok'); INSERT INTO simple_db_migrations (id) VALUES (0);",
	)
	_, err := simpledbmigrations.NewMigration(pool).RunMigrations(dir, 0)
	require.Error(t, err)

	writeMigrationFile(t, dir, 0, "CREATE TYPE mood AS ENUM ('ok');")
	version, err := simpledbmigrations.NewMigration(pool).RunMigrations(dir, 0)

	require.NoError(t, err)
	assert.Equal(t, 0, version)
}

func TestRunMigrations_FailedFileStopsBeforeLaterFiles(t *testing.T) {
	pool := scratchDatabase(t)
	dir := migrationFiles(t,
		"CREATE TABLE first (id INT);",
		"CREATE TABLE broken (id INT); SELECT no_such_column FROM broken;",
		"CREATE TABLE third (id INT);",
	)

	_, err := simpledbmigrations.NewMigration(pool).RunMigrations(dir, 2)

	require.Error(t, err)
	assert.Equal(t, []int{0}, recordedVersions(t, pool))
	assert.False(t, tableExists(t, pool, "broken"))
	assert.False(t, tableExists(t, pool, "third"))
}

func TestRunMigrations_AddsEnumValueInsideTransaction(t *testing.T) {
	pool := scratchDatabase(t)
	dir := migrationFiles(t,
		"CREATE TYPE job_state AS ENUM ('available', 'discarded');",
		"ALTER TYPE job_state ADD VALUE IF NOT EXISTS 'pending' AFTER 'discarded';",
	)

	version, err := simpledbmigrations.NewMigration(pool).RunMigrations(dir, 1)

	require.NoError(t, err)
	assert.Equal(t, 1, version)
}

func TestRunMigrations_NoTransactionMarkerRunsFileOutsideTransaction(t *testing.T) {
	pool := scratchDatabase(t)
	dir := migrationFiles(t,
		"CREATE TABLE indexed (id INT);",
		simpledbmigrations.NoTransactionMarker+"\nCREATE INDEX CONCURRENTLY indexed_id_idx ON indexed (id);",
	)

	version, err := simpledbmigrations.NewMigration(pool).RunMigrations(dir, 1)

	require.NoError(t, err)
	assert.Equal(t, 1, version)
	assert.Equal(t, []int{0, 1}, recordedVersions(t, pool))
}

func TestRunMigrations_ConcurrentIndexWithoutMarkerFailsUnrecorded(t *testing.T) {
	pool := scratchDatabase(t)
	dir := migrationFiles(t,
		"CREATE TABLE indexed (id INT);",
		"CREATE INDEX CONCURRENTLY indexed_id_idx ON indexed (id);",
	)

	_, err := simpledbmigrations.NewMigration(pool).RunMigrations(dir, 1)

	require.Error(t, err)
	assert.Equal(t, []int{0}, recordedVersions(t, pool))
}

// scratchDatabase creates an empty database on the server named by TEST_DATABASE_URL and
// drops it when the test ends.
func scratchDatabase(t *testing.T) *pgxpool.Pool {
	t.Helper()
	serverURL := os.Getenv("TEST_DATABASE_URL")
	if serverURL == "" {
		t.Skip("TEST_DATABASE_URL not set")
	}
	ctx := context.Background()
	admin, err := pgx.Connect(ctx, serverURL)
	require.NoError(t, err)
	t.Cleanup(func() { _ = admin.Close(context.Background()) })

	name := "simpledbmigrations_" + randomSuffix(t)
	_, err = admin.Exec(ctx, "CREATE DATABASE "+name)
	require.NoError(t, err)

	config, err := pgxpool.ParseConfig(serverURL)
	require.NoError(t, err)
	config.ConnConfig.Database = name
	pool, err := pgxpool.NewWithConfig(ctx, config)
	require.NoError(t, err)
	t.Cleanup(func() {
		pool.Close()
		_, _ = admin.Exec(context.Background(), "DROP DATABASE "+name+" WITH (FORCE)")
	})
	return pool
}

func migrationFiles(t *testing.T, contents ...string) string {
	t.Helper()
	dir := t.TempDir()
	for version, content := range contents {
		writeMigrationFile(t, dir, version, content)
	}
	return dir
}

func writeMigrationFile(t *testing.T, dir string, version int, content string) {
	t.Helper()
	path := filepath.Join(dir, strconv.Itoa(version)+".sql")
	require.NoError(t, os.WriteFile(path, []byte(content), 0o600))
}

func recordedVersions(t *testing.T, pool *pgxpool.Pool) []int {
	t.Helper()
	rows, err := pool.Query(context.Background(), "SELECT id FROM simple_db_migrations ORDER BY id")
	require.NoError(t, err)
	versions, err := pgx.CollectRows(rows, pgx.RowTo[int])
	require.NoError(t, err)
	return versions
}

func tableExists(t *testing.T, pool *pgxpool.Pool, name string) bool {
	t.Helper()
	var exists bool
	err := pool.QueryRow(context.Background(), "SELECT to_regclass($1) IS NOT NULL", name).Scan(&exists)
	require.NoError(t, err)
	return exists
}

func randomSuffix(t *testing.T) string {
	t.Helper()
	b := make([]byte, 6)
	_, err := rand.Read(b)
	require.NoError(t, err)
	return hex.EncodeToString(b)
}
