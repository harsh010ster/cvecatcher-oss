// Go reference order: golang.org/x/mod/semver (copy semver.go from $(go env GOROOT)/src/cmd/vendor/golang.org/x/mod/semver
// into ./semver first; it is not committed). Usage: cd go && go run . ../../inputs/go.txt > ../../go.json
package main

import (
	"encoding/json"
	"os"
	"runtime"
	"sort"
	"strings"

	"wp68/record/go/semver"
)

func main() {
	seen := map[string]bool{}
	var ok, bad []string
	for _, p := range os.Args[1:] {
		b, err := os.ReadFile(p)
		if err != nil {
			panic(err)
		}
		for _, l := range strings.Split(string(b), "\n") {
			if l == "" || strings.HasPrefix(l, "#") || seen[l] {
				continue
			}
			seen[l] = true
			if semver.IsValid(l) {
				ok = append(ok, l)
			} else {
				bad = append(bad, l)
			}
		}
	}
	sort.SliceStable(ok, func(i, j int) bool { return semver.Compare(ok[i], ok[j]) < 0 })
	var order [][]string
	for _, v := range ok {
		if n := len(order); n > 0 && semver.Compare(order[n-1][0], v) == 0 {
			order[n-1] = append(order[n-1], v)
		} else {
			order = append(order, []string{v})
		}
	}
	sort.Strings(bad)
	if bad == nil {
		bad = []string{}
	}
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", " ")
	enc.SetEscapeHTML(false)
	_ = enc.Encode(map[string]any{
		"ecosystems":   []string{"go"},
		"reference":    "golang.org/x/mod/semver (vendored in " + runtime.Version() + ") (semver.Compare)",
		"recordedWith": "record/go/main.go",
		"order":        order,
		"rejected":     bad,
	})
}
