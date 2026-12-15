//go:build !unix

package fouinerun

import (
	"context"
	"errors"
)

// The managed worker requires Unix process groups to stop the entire
// subprocess tree on cancellation. Other hosts can still run the CLI.
func Run(context.Context, RunConfig) (*RunResult, error) {
	return nil, errors.New("managed Fouine execution requires Unix process groups")
}
