package version

import "fmt"

const (
	Major byte = 1
	Minor byte = 0
	Patch byte = 6
)

func String() string {
	return fmt.Sprintf("%d.%d.%d", Major, Minor, Patch)
}
