package auth

import (
	// The pure-Go SQLite driver, registered as database/sql driver "sqlite". Only one package in the binary
	// may register that name, so the whole program must agree on which driver provides it.
	_ "modernc.org/sqlite"
)

const sqliteDriver = "sqlite"
