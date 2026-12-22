module github.com/acme/payments

go 1.22.0

toolchain go1.22.4

require (
	github.com/BurntSushi/toml v1.2.1
	golang.org/x/text v0.3.7
	"github.com/quoted/mod" v0.1.0
	github.com/stretchr/testify v1.8.4 // test only
)

require github.com/google/uuid v1.6.0

require (
	github.com/davecgh/go-spew v1.1.1 // indirect
	golang.org/x/net v0.17.0 // indirect; pinned for CVE-2023-44487
	gopkg.in/yaml.v3 v3.0.1 // indirect
)

replace golang.org/x/net v0.17.0 => golang.org/x/net v0.23.0

replace github.com/google/uuid => ../uuid

exclude golang.org/x/text v0.3.6

retract v0.9.0 // published by mistake
