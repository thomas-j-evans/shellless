package main

import (
	"encoding/json"
	"errors"
	"flag"
	"os"
	"time"

	"github.com/thomas-j-evans/shellless/internal/authorization"
	"github.com/thomas-j-evans/shellless/internal/localfiles"
)

func signPolicy(args []string) error {
	flags := flag.NewFlagSet("policy-sign", flag.ContinueOnError)
	policyPath := flags.String("policy", "", "unsigned endpoint policy JSON")
	keyPath := flags.String("key", "", "offline Ed25519 policy authority private key")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if *policyPath == "" || *keyPath == "" || flags.NArg() != 0 {
		return errors.New("usage: shellless policy-sign -policy UNSIGNED_POLICY -key AUTHORITY_KEY > policy.signed.json")
	}
	var policy authorization.Policy
	if err := localfiles.LoadJSON(*policyPath, &policy); err != nil {
		return err
	}
	if policy.Realm == "" || policy.Target == "" || policy.Epoch == 0 || policy.ExpiresAt <= time.Now().Unix() {
		return errors.New("policy scope, epoch or expiry is invalid")
	}
	for _, operation := range policy.Operations {
		if err := authorization.ValidateOperation(operation); err != nil {
			return err
		}
	}
	key, err := localfiles.SigningKey(*keyPath)
	if err != nil {
		return err
	}
	document, err := authorization.SignPolicy(policy, key)
	if err != nil {
		return err
	}
	encoder := json.NewEncoder(os.Stdout)
	encoder.SetIndent("", "  ")
	return encoder.Encode(document)
}
