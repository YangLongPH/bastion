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

package web

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/gravitational/teleport/api/types"
)

func TestCanCallerReviewRequest(t *testing.T) {
	roleAdmin, err := types.NewRole("ops-admin", types.RoleSpecV6{
		Allow: types.RoleConditions{
			ReviewRequests: &types.AccessReviewConditions{
				Roles: []string{"ops-admin"},
			},
		},
	})
	require.NoError(t, err)

	roleDevUAT, err := types.NewRole("dev-uat", types.RoleSpecV6{
		Allow: types.RoleConditions{
			ReviewRequests: &types.AccessReviewConditions{
				Roles: []string{"dev-uat"},
			},
		},
	})
	require.NoError(t, err)

	roleDeny, err := types.NewRole("deny-admin-review", types.RoleSpecV6{
		Deny: types.RoleConditions{
			ReviewRequests: &types.AccessReviewConditions{
				Roles: []string{"ops-admin"},
			},
		},
	})
	require.NoError(t, err)

	req, err := types.NewAccessRequest("req-1", "alice", "ops-admin")
	require.NoError(t, err)

	adminRoles := []types.Role{roleAdmin}
	uatRoles := []types.Role{roleDevUAT}
	deniedRoles := []types.Role{roleAdmin, roleDeny}

	// Reviewer with matching permission can review another user's pending request.
	require.True(t, canCallerReviewRequest(req, "bob", adminRoles))
	// Self-approval is never allowed.
	require.False(t, canCallerReviewRequest(req, "alice", adminRoles))
	// User with permission only for dev-uat cannot review ops-admin request.
	require.False(t, canCallerReviewRequest(req, "charlie", uatRoles))
	// Explicit deny blocks review.
	require.False(t, canCallerReviewRequest(req, "dave", deniedRoles))

	// Already reviewed by bob cannot be reviewed by bob again.
	req.SetReviews([]types.AccessReview{{Author: "bob", ProposedState: types.RequestState_APPROVED}})
	require.False(t, canCallerReviewRequest(req, "bob", adminRoles))
}
