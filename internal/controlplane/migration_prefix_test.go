package controlplane

import (
	"context"
	"slices"
)

// migrateFirst migrates s to its first n migrations only. The durable tables
// that later migrations create are not expected yet (no test of the package
// runs in parallel).
func migrateFirst(ctx context.Context, s *Store, n int) error {
	later := map[string]bool{}
	for _, m := range controlPlaneMigrations[n:] {
		for _, match := range createdTable.FindAllStringSubmatch(m.sql, -1) {
			later[match[1]] = true
		}
	}
	all := durableTables
	durableTables = slices.DeleteFunc(slices.Clone(all), func(table string) bool { return later[table] })
	defer func() { durableTables = all }()
	return s.migrate(ctx, controlPlaneMigrations[:n])
}
