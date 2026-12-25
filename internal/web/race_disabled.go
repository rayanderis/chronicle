//go:build !race

package web

// c06RaceEnabled is false in native builds; see race_enabled.go.
const c06RaceEnabled = false
