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
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/gravitational/teleport/api/types"
)

func TestStaticPassword(t *testing.T) {
	dir := t.TempDir()
	t.Setenv(passwordDirEnv, dir)
	require.NoError(t, os.MkdirAll(filepath.Join(dir, "win-host-1"), 0o700))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "win-host-1", "Administrator"), []byte("p@ss word\n"), 0o600))

	fn := staticPasswordFn("win-host-1")
	pw, err := fn("Administrator")
	require.NoError(t, err)
	require.Equal(t, "p@ss word", pw)

	_, err = fn("devuser")
	require.Error(t, err)
	_, err = fn("../win-host-1/Administrator")
	require.Error(t, err)
	_, err = fn("..")
	require.Error(t, err)
}

func TestDesktopPasswordFnFor(t *testing.T) {
	now := func() time.Time { return time.Unix(1700000000, 0) }
	mk := func(labels map[string]string) types.WindowsDesktop {
		d, err := types.NewWindowsDesktopV3("d1", labels, types.WindowsDesktopSpecV3{Addr: "10.0.0.1:3389", NonAD: true})
		require.NoError(t, err)
		return d
	}
	require.Nil(t, desktopPasswordFnFor(mk(nil), now))
	require.NotNil(t, desktopPasswordFnFor(mk(map[string]string{xrdpLabel: xrdpLabelValue}), now))
	require.NotNil(t, desktopPasswordFnFor(mk(map[string]string{xrdpLabel: passwordLabelValue}), now))
	require.True(t, isPasswordDesktop(mk(map[string]string{xrdpLabel: passwordLabelValue})))
	require.False(t, isPasswordDesktop(mk(map[string]string{xrdpLabel: xrdpLabelValue})))
}
