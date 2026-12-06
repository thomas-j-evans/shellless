package main

import (
	"context"
	"fmt"
	"os"
	"strconv"
	"time"

	"github.com/tailscale/tailcat"
)

func main() {
	if len(os.Args) != 4 || (os.Args[3] != "direct" && os.Args[3] != "relay") {
		fmt.Fprintln(os.Stderr, "usage: tailcat-path-probe ADDRESS PORT direct|relay")
		os.Exit(2)
	}
	portValue, err := strconv.ParseUint(os.Args[2], 10, 16)
	if err != nil || portValue == 0 {
		fmt.Fprintln(os.Stderr, "invalid port")
		os.Exit(2)
	}
	client := tailcat.NewClient(tailcat.Addr(os.Args[1]))
	client.Logf = func(string, ...any) {}
	defer client.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 35*time.Second)
	defer cancel()
	conn, err := client.DialTCPPort(ctx, uint16(portValue))
	if err != nil {
		fmt.Fprintln(os.Stderr, "Tailcat TCP connection failed")
		os.Exit(1)
	}
	_ = conn.Close()
	sawRelay := false
	for {
		pingCtx, cancelPing := context.WithTimeout(ctx, 5*time.Second)
		result, err := client.DiscoPing(pingCtx)
		cancelPing()
		if err == nil {
			if result.Endpoint != "" {
				fmt.Println("direct")
				return
			}
			if result.DERPRegionID != 0 {
				sawRelay = true
				if os.Args[3] == "relay" {
					fmt.Println("derp")
					return
				}
			}
		}
		select {
		case <-ctx.Done():
			if sawRelay {
				fmt.Println("derp")
				return
			}
			fmt.Fprintln(os.Stderr, "Tailcat path probe timed out")
			os.Exit(1)
		case <-time.After(time.Second):
		}
	}
}
