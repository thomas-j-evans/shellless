package main

import (
	"flag"
	"fmt"
	"log"
	"os"

	"github.com/thomas-j-evans/shellless/internal/protocol"
	"github.com/thomas-j-evans/shellless/internal/transport"
)

func main() {
	if len(os.Args) > 1 {
		var err error
		switch os.Args[1] {
		case "propose":
			err = propose(os.Args[2:])
		case "receipt":
			err = receipt(os.Args[2:])
		case "monitor":
			err = openMonitor(os.Args[2:])
		case "submit":
			err = submit(os.Args[2:])
		case "enroll":
			err = enroll(os.Args[2:])
		case "inspect":
			err = inspect(os.Args[2:])
		case "audit-checkpoint":
			err = auditCheckpoint(os.Args[2:])
		case "audit-verify":
			err = auditVerify(os.Args[2:])
		case "policy-sign":
			err = signPolicy(os.Args[2:])
		case "bootstrap":
			err = bootstrap(os.Args[2:])
		case protocol.Approve, protocol.Reject:
			err = decide(os.Args[1], os.Args[2:])
		default:
			probe()
		}
		if err != nil {
			log.Fatal(err)
		}
		return
	}
	probe()
}

func probe() {
	options := registerConnection(flag.CommandLine)
	flag.Parse()
	if options.identity == "" || options.hosts == "" || flag.NArg() != 0 {
		log.Fatal("usage: shellless -identity PRIVATE_KEY -known-hosts FILE [-address HOST:PORT]")
	}
	conn, config, err := options.connect()
	if err != nil {
		log.Fatal(err)
	}
	if err := transport.Probe(conn, config, options.address); err != nil {
		log.Fatal(err)
	}
	fmt.Println("Shellless agent authenticated")
}
