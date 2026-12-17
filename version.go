package masktunnel

import "runtime"

var (
	Version  = "v1.1.7"
	Platform = runtime.GOOS + "/" + runtime.GOARCH
)
