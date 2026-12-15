/*
 * Bastion (based on Teleport)
 * Copyright (C) 2026  YangLongPH
 *
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU Affero General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU Affero General Public License for more details.
 *
 * You should have received a copy of the GNU Affero General Public License
 * along with this program.  If not, see <http://www.gnu.org/licenses/>.
 */

package desktop

import (
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/gravitational/trace"

	"github.com/gravitational/teleport/api/types"
)

// Stopgap: Windows hosts that cannot get the Teleport
// smart card package yet (it needs a reboot, e.g. production gateways) are
// labeled rdp=password. The service logs in with a static password read from
// <dir>/<desktop name>/<login>, provisioned by the operator.
// The password is stored in plain text on the Teleport host: replace with the
// smart card package once the host can be rebooted.

const (
	passwordLabelValue = "password"
	// passwordDirEnv overrides the directory holding the static passwords.
	passwordDirEnv     = "TELEPORT_RDP_PASSWORD_DIR"
	passwordDefaultDir = "/etc/teleport/rdp-passwords"
)

func isPasswordDesktop(desktop types.WindowsDesktop) bool {
	v, ok := desktop.GetLabel(xrdpLabel)
	return ok && v == passwordLabelValue
}

// desktopPasswordFnFor returns nil for desktops that log in with a smart card.
func desktopPasswordFnFor(desktop types.WindowsDesktop, now func() time.Time) func(login string) (string, error) {
	if isPasswordDesktop(desktop) {
		return staticPasswordFn(desktop.GetName())
	}
	return xrdpPasswordFnFor(desktop, now)
}

func staticPasswordFn(desktopName string) func(login string) (string, error) {
	return func(login string) (string, error) {
		if !validPathElem(desktopName) || !validPathElem(login) {
			return "", trace.BadParameter("invalid desktop name or login %q", login)
		}
		dir := os.Getenv(passwordDirEnv)
		if dir == "" {
			dir = passwordDefaultDir
		}
		pw, err := os.ReadFile(filepath.Join(dir, desktopName, login))
		if err != nil {
			return "", trace.NotFound("no password for login %q on desktop %q", login, desktopName)
		}
		p := strings.TrimRight(string(pw), "\r\n")
		if p == "" {
			return "", trace.NotFound("empty password for login %q on desktop %q", login, desktopName)
		}
		return p, nil
	}
}

func validPathElem(s string) bool {
	return s != "" && s != "." && s != ".." && !strings.ContainsAny(s, `/\`)
}
