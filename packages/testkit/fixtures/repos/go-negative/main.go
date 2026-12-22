// Command greeter title-cases a name. It imports golang.org/x/text/language (affected by
// GO-2022-1059 / CVE-2022-32149) but never calls language.ParseAcceptLanguage or
// language.MatchStrings, so the vulnerable code is not reachable (negative case).
package main

import (
	"fmt"
	"os"

	"golang.org/x/text/cases"
	"golang.org/x/text/language"
)

func main() {
	name := "world"
	if len(os.Args) > 1 {
		name = os.Args[1]
	}
	caser := cases.Title(language.English)
	fmt.Printf("Hello, %s!\n", caser.String(name))
}
