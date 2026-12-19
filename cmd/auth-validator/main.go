// SPDX-FileCopyrightText: 2023-Present Algolia
//
// SPDX-License-Identifier: MPL-2.0
//
// Copyright 2023-Present Algolia
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

/*
CLI tool to test/request MFA validation against the configured provider
*/
package main

import (
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"

	"gopkg.in/algolia/openvpn-auth-okta.v3/pkg/validator"
)

var (
	debug          *bool
	deferred       *bool
	pluginEnvStdin *bool
	detach         *bool
)

type OpenVPNValidator = validator.OpenVPNValidator

func main() {
	logLevel := "INFO"
	debug = flag.Bool("d", false, "enable debugging")
	trace := flag.Bool("dd", false, "enable heavy debugging")
	deferred = flag.Bool("deferred", false, "does this run as a deferred OpenVPN plugin")
	pluginEnvStdin = flag.Bool("plugin-env-stdin", false, "read the deferred plugin environment as JSON from stdin")
	detach = flag.Bool("detach", false, "start the authentication worker in the background and exit")
	flag.Parse()
	args := flag.Args()

	if *debug {
		logLevel = "DEBUG"
	}
	if *trace {
		logLevel = "TRACE"
	}
	if *pluginEnvStdin && !*deferred {
		fmt.Fprintln(os.Stderr, "--plugin-env-stdin requires --deferred")
		os.Exit(1)
	}
	if *detach {
		if !*deferred || !*pluginEnvStdin {
			fmt.Fprintln(os.Stderr, "--detach requires --deferred and --plugin-env-stdin")
			os.Exit(1)
		}
		detachWorker()
		return
	}

	var pluginEnv *validator.PluginEnv
	if *pluginEnvStdin {
		pluginEnv = &validator.PluginEnv{}
		if err := json.NewDecoder(os.Stdin).Decode(pluginEnv); err != nil {
			fmt.Fprintf(os.Stderr, "Failed to decode plugin environment: %s\n", err)
			if *deferred && pluginEnv.ControlFile != "" {
				// Fail closed: force a negative result in the control file.
				v := validator.New(logLevel)
				_ = v.Setup(true, nil, &validator.PluginEnv{ControlFile: pluginEnv.ControlFile})
			}
			os.Exit(1)
		}
	}

	authValidator := validator.New(logLevel)
	if res := authValidator.Setup(*deferred, args, pluginEnv); !res {
		if *deferred {
			os.Exit(0)
		} else {
			os.Exit(1)
		}
	}

	err := authValidator.Authenticate()
	if *deferred {
		authValidator.WriteControlFile()
		os.Exit(0)
	}
	// from here, in "Script Plugins" mode
	if err == nil {
		os.Exit(0)
	}
	os.Exit(1)
}

// detachWorker reads the plugin environment from stdin, starts a detached
// auth-validator worker with that environment, and exits without waiting.
// This mirrors the historical double-fork so the OpenVPN process has no child
// to reap and credentials never touch the process environment or disk.
func detachWorker() {
	payload, err := io.ReadAll(os.Stdin)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Failed to read plugin environment: %s\n", err)
		os.Exit(1)
	}
	executable, err := os.Executable()
	if err != nil {
		fmt.Fprintf(os.Stderr, "Failed to locate auth-validator executable: %s\n", err)
		os.Exit(1)
	}

	pr, pw, err := os.Pipe()
	if err != nil {
		fmt.Fprintf(os.Stderr, "Failed to create stdin pipe: %s\n", err)
		os.Exit(1)
	}
	cmd := exec.Command(executable, "--deferred", "--plugin-env-stdin")
	cmd.Stdin = pr
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	if err := cmd.Start(); err != nil {
		_ = pr.Close()
		_ = pw.Close()
		fmt.Fprintf(os.Stderr, "Failed to start detached worker: %s\n", err)
		os.Exit(1)
	}
	_ = pr.Close()
	if _, err := io.Copy(pw, bytes.NewReader(payload)); err != nil {
		_ = pw.Close()
		fmt.Fprintf(os.Stderr, "Failed to send plugin environment to worker: %s\n", err)
		os.Exit(1)
	}
	_ = pw.Close()
	// Intentionally do not wait: the worker is reparented to init and will
	// write the result to the OpenVPN control file.
}
