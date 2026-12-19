// SPDX-FileCopyrightText: 2026-Present Algolia
//
// SPDX-License-Identifier: MPL-2.0
//
// Copyright 2026-Present Algolia
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

// Command openvpn-plugin builds the OpenVPN shared-object plugin directly as a
// Go c-shared library. Authentication runs asynchronously in the
// auth-validator helper process, preserving per-request isolation and keeping
// OpenVPN's event loop non-blocking.
package main

/*
#cgo CFLAGS: -I${SRCDIR}/../..
#include <stddef.h>
#include <stdlib.h>
#include <string.h>
#include "openvpn-plugin.h"

typedef const struct openvpn_plugin_args_open_in ovpn_open_args_in;
typedef const struct openvpn_plugin_args_func_in ovpn_func_args_in;

static const char *
oav_get_env(const char *name, const char **envp)
{
  if (envp)
  {
    const size_t namelen = strlen(name);
    for (size_t i = 0; envp[i]; ++i)
    {
      if (!strncmp(envp[i], name, namelen))
      {
        const char *cp = envp[i] + namelen;
        if (*cp == '=')
        {
          return cp + 1;
        }
      }
    }
  }
  return "";
}

static const char *
oav_get_arg(const char **argv, int idx)
{
  if (argv && idx >= 0)
  {
    for (int i = 0; i <= idx; ++i)
    {
      if (!argv[i])
      {
        return "";
      }
    }
    return argv[idx];
  }
  return "";
}

static int
oav_auth_type_mask(void)
{
  return OPENVPN_PLUGIN_MASK(OPENVPN_PLUGIN_AUTH_USER_PASS_VERIFY);
}

static int
oav_func_type(ovpn_func_args_in *args)
{
  return args ? args->type : -1;
}

static openvpn_plugin_handle_t
oav_alloc_handle(void)
{
  return calloc(1, 1);
}

static void
oav_free_handle(openvpn_plugin_handle_t handle)
{
  free(handle);
}

static void
oav_log(struct openvpn_plugin_callbacks *callbacks, int flags,
        const char *module, const char *msg)
{
  if (callbacks && callbacks->plugin_log)
  {
    callbacks->plugin_log((openvpn_plugin_log_flags_t) flags, module, "%s", msg);
  }
}
*/
import "C"

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"sync"
	"unsafe"
)

const (
	moduleName              = "openvpn-plugin-auth"
	minPluginVersion        = 3
	minPluginStructVersion  = 5
	defaultHelperBinaryName = "auth-validator"
)

type pluginEnv struct {
	ControlFile string
	ClientIp    string
	CommonName  string
	Username    string
	Password    string
}

var (
	stateMu         sync.RWMutex
	pluginCallbacks *C.struct_openvpn_plugin_callbacks
	helperBinary    string
)

func logMessage(flags C.int, message string) {
	stateMu.RLock()
	callbacks := pluginCallbacks
	stateMu.RUnlock()

	cMessage := C.CString(message)
	defer C.free(unsafe.Pointer(cMessage))
	cModule := C.CString(moduleName)
	defer C.free(unsafe.Pointer(cModule))
	C.oav_log(callbacks, flags, cModule, cMessage)
}

func getEnv(envp **C.char, name string) string {
	cName := C.CString(name)
	defer C.free(unsafe.Pointer(cName))
	return C.GoString(C.oav_get_env(cName, envp))
}

func readPluginEnv(envp **C.char) pluginEnv {
	return pluginEnv{
		ControlFile: getEnv(envp, "auth_control_file"),
		ClientIp:    getEnv(envp, "untrusted_ip"),
		CommonName:  getEnv(envp, "common_name"),
		Username:    getEnv(envp, "username"),
		Password:    getEnv(envp, "password"),
	}
}

//export openvpn_plugin_min_version_required_v1
func openvpn_plugin_min_version_required_v1() C.int {
	return minPluginVersion
}

//export openvpn_plugin_open_v3
func openvpn_plugin_open_v3(
	v3structver C.int,
	args *C.ovpn_open_args_in,
	ret *C.struct_openvpn_plugin_args_open_return,
) C.int {
	if v3structver < minPluginStructVersion || args == nil || ret == nil {
		return C.OPENVPN_PLUGIN_FUNC_ERROR
	}

	helper := C.GoString(C.oav_get_arg(args.argv, 1))
	stateMu.Lock()
	pluginCallbacks = args.callbacks
	helperBinary = helper
	stateMu.Unlock()

	handle := C.oav_alloc_handle()
	ret.type_mask = C.oav_auth_type_mask()
	ret.handle = handle
	return C.OPENVPN_PLUGIN_FUNC_SUCCESS
}

//export openvpn_plugin_func_v3
func openvpn_plugin_func_v3(
	v3structver C.int,
	args *C.ovpn_func_args_in,
	ret *C.struct_openvpn_plugin_args_func_return,
) C.int {
	_ = ret
	if v3structver < minPluginStructVersion || args == nil {
		return C.OPENVPN_PLUGIN_FUNC_ERROR
	}
	if C.oav_func_type(args) != C.OPENVPN_PLUGIN_AUTH_USER_PASS_VERIFY {
		logMessage(C.PLOG_NOTE, "unsupported OpenVPN plugin function type")
		return C.OPENVPN_PLUGIN_FUNC_ERROR
	}

	env := readPluginEnv(args.envp)
	if env.ControlFile == "" {
		logMessage(C.PLOG_ERR, "missing auth_control_file in OpenVPN environment")
		return C.OPENVPN_PLUGIN_FUNC_ERROR
	}
	payload, err := json.Marshal(env)
	if err != nil {
		logMessage(C.PLOG_ERR, fmt.Sprintf("failed to encode plugin environment: %s", err))
		return C.OPENVPN_PLUGIN_FUNC_ERROR
	}

	stateMu.RLock()
	helper := helperBinary
	stateMu.RUnlock()
	if helper == "" {
		helper = defaultHelperBinaryName
	}

	// Authentication runs in a detached helper process so concurrent deferred
	// logins stay isolated and OpenVPN's event loop is not blocked. The helper
	// exits after handing off to the detached worker, keeping the wait
	// synchronous and avoiding background goroutines in OpenVPN's process.
	cmd := exec.Command(helper, "--deferred", "--plugin-env-stdin", "--detach")
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	pr, pw, err := os.Pipe()
	if err != nil {
		logMessage(C.PLOG_ERR, fmt.Sprintf("failed to create stdin pipe: %s", err))
		return C.OPENVPN_PLUGIN_FUNC_ERROR
	}
	cmd.Stdin = pr
	if err := cmd.Start(); err != nil {
		_ = pr.Close()
		_ = pw.Close()
		logMessage(C.PLOG_ERR, fmt.Sprintf("failed to start %s: %s", helper, err))
		return C.OPENVPN_PLUGIN_FUNC_ERROR
	}
	_ = pr.Close()
	_, writeErr := pw.Write(payload)
	_ = pw.Close()
	waitErr := cmd.Wait()
	if writeErr != nil || waitErr != nil {
		logMessage(C.PLOG_ERR, fmt.Sprintf("failed to start detached worker: %v", errors.Join(writeErr, waitErr)))
		return C.OPENVPN_PLUGIN_FUNC_ERROR
	}
	return C.OPENVPN_PLUGIN_FUNC_DEFERRED
}

//export openvpn_plugin_close_v1
func openvpn_plugin_close_v1(handle C.openvpn_plugin_handle_t) {
	stateMu.Lock()
	pluginCallbacks = nil
	helperBinary = ""
	stateMu.Unlock()
	C.oav_free_handle(handle)
}

func main() {}
