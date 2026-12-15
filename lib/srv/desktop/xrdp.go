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
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/gravitational/trace"

	"github.com/gravitational/teleport/api/types"
)

// Linux hosts running xrdp are registered as non-AD Windows
// desktops with the label rdp=xrdp. xrdp has no smart card logon, so the
// client sends a one-time password that a PAM module on the host checks
// with the same shared secret.

const (
	// xrdpLabel marks a desktop as a Linux host running xrdp.
	xrdpLabel      = "rdp"
	xrdpLabelValue = "xrdp"
	// xrdpSecretEnv overrides the path of the secret shared with the hosts.
	xrdpSecretEnv         = "TELEPORT_XRDP_SECRET_FILE"
	xrdpDefaultSecretFile = "/etc/teleport/xrdp.secret"

	// noRecordLabel=noRecordLabelValue turns off session recording for a
	// desktop (e.g. test environments).
	noRecordLabel      = "record"
	noRecordLabelValue = "off"
)

func isXRDPDesktop(desktop types.WindowsDesktop) bool {
	v, ok := desktop.GetLabel(xrdpLabel)
	return ok && v == xrdpLabelValue
}

// xrdpPasswordFnFor returns nil for desktops that are not xrdp hosts.
func xrdpPasswordFnFor(desktop types.WindowsDesktop, now func() time.Time) func(login string) (string, error) {
	if !isXRDPDesktop(desktop) {
		return nil
	}
	return xrdpPasswordFn(now)
}

// xrdpPasswordFn returns a function that builds the one-time password
// "tpx1:<unix time>:<hex HMAC-SHA256(secret, login:unix time)>".
func xrdpPasswordFn(now func() time.Time) func(login string) (string, error) {
	return func(login string) (string, error) {
		path := os.Getenv(xrdpSecretEnv)
		if path == "" {
			path = xrdpDefaultSecretFile
		}
		secret, err := os.ReadFile(path)
		if err != nil {
			return "", trace.Wrap(err, "reading xrdp secret")
		}
		secret = []byte(strings.TrimSpace(string(secret)))
		if len(secret) < 32 {
			return "", trace.BadParameter("xrdp secret in %s is too short", path)
		}
		return xrdpPassword(secret, login, now()), nil
	}
}

func xrdpPassword(secret []byte, login string, t time.Time) string {
	ts := strconv.FormatInt(t.Unix(), 10)
	mac := hmac.New(sha256.New, secret)
	mac.Write([]byte(login + ":" + ts))
	return "tpx1:" + ts + ":" + hex.EncodeToString(mac.Sum(nil))
}
