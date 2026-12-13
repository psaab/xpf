package main

import (
	"encoding/json"
	"errors"
	"os"
)

func main() {
	if err := Dispatch(argsFromEnv(), os.Stdin, os.Stdout, NewLinuxBackend()); err != nil {
		ver := "1.0.0"
		code := uint(100)
		var ce *CNIError
		if errors.As(err, &ce) {
			if ce.CNIVersion != "" {
				ver = ce.CNIVersion
			}
			if ce.Code != 0 {
				code = ce.Code
			}
		}
		_ = json.NewEncoder(os.Stdout).Encode(ErrorResult{
			CNIVersion: ver,
			Code:       code,
			Msg:        err.Error(),
		})
		os.Exit(1)
	}
}
