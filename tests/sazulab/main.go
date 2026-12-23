// Command sazulab holds the helpers of the SAZU lab test: a private, signed
// DNS root with two TLDs, their "registrar", a sink for alerts, and senders
// of messages sazuctl wouldn't send.
package main

import (
	"fmt"
	"os"
)

func main() {
	commands := map[string]func([]string) error{
		"parent":    runParent,
		"registrar": runRegistrar,
		"certs":     runCerts,
		"sink":      runSink,
		"attack":    runAttack,
		"send":      runSend,
		"badzone":   runBadZone,
	}
	if len(os.Args) < 2 || commands[os.Args[1]] == nil {
		fmt.Fprintln(os.Stderr, "usage: sazulab parent|registrar|certs|sink|attack|send|badzone [flags]")
		os.Exit(2)
	}
	if err := commands[os.Args[1]](os.Args[2:]); err != nil {
		fmt.Fprintln(os.Stderr, "sazulab:", err)
		os.Exit(1)
	}
}
