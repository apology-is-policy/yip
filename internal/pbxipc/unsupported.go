//go:build !darwin && !linux

package pbxipc

import (
	"context"
	"errors"
	"net"
)

// Network relay clients remain usable on platforms without the local carrier.
const Engine = "engine.sock"

func Dial(context.Context, string) (net.Conn, error) {
	return nil, errors.New("the local PBX carrier requires Linux or macOS")
}
