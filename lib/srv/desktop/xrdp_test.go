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
)

func TestXRDPPassword(t *testing.T) {
	// Same value as the PAM check script computes for this input.
	got := xrdpPassword([]byte("0123456789abcdef0123456789abcdef"), "devuser", time.Unix(1700000000, 0))
	require.Equal(t, "tpx1:1700000000:", got[:16])
	require.Len(t, got, 16+64)

	dir := t.TempDir()
	path := filepath.Join(dir, "xrdp.secret")
	t.Setenv(xrdpSecretEnv, path)
	fn := xrdpPasswordFn(func() time.Time { return time.Unix(1700000000, 0) })

	_, err := fn("devuser")
	require.Error(t, err)

	require.NoError(t, os.WriteFile(path, []byte("short\n"), 0o600))
	_, err = fn("devuser")
	require.Error(t, err)

	require.NoError(t, os.WriteFile(path, []byte("0123456789abcdef0123456789abcdef\n"), 0o600))
	pw, err := fn("devuser")
	require.NoError(t, err)
	require.Equal(t, got, pw)
}
