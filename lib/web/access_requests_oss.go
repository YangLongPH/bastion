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
	"context"
	"net/http"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/gravitational/trace"
	"github.com/julienschmidt/httprouter"

	apiclient "github.com/gravitational/teleport/api/client"
	"github.com/gravitational/teleport/api/client/proto"
	"github.com/gravitational/teleport/api/types"
	"github.com/gravitational/teleport/lib/auth/authclient"
	"github.com/gravitational/teleport/lib/httplib"
	"github.com/gravitational/teleport/lib/reversetunnelclient"
	"github.com/gravitational/teleport/lib/services"
)

// Access request web handlers for OSS builds. All authorization and state
// transitions are delegated to the caller's authenticated auth client.

type accessRequestResourceIDJSON struct {
	ClusterName string `json:"clusterName"`
	Kind        string `json:"kind"`
	Name        string `json:"name"`
	Hostname    string `json:"hostname,omitempty"`
	Addr        string `json:"addr,omitempty"`
}

type accessRequestReviewJSON struct {
	Author  string    `json:"author"`
	Roles   []string  `json:"roles"`
	State   string    `json:"state"`
	Reason  string    `json:"reason"`
	Created time.Time `json:"created"`
}

type accessRequestItemJSON struct {
	ID            string                        `json:"id"`
	User          string                        `json:"user"`
	State         string                        `json:"state"`
	Roles         []string                      `json:"roles"`
	Resources     []accessRequestResourceIDJSON `json:"resources"`
	RequestReason string                        `json:"requestReason"`
	ResolveReason string                        `json:"resolveReason"`
	Created       time.Time                     `json:"created"`
	Expires       time.Time                     `json:"expires"`
	AccessExpiry  time.Time                     `json:"accessExpiry"`
	Reviews       []accessRequestReviewJSON     `json:"reviews"`
	CanReview     bool                          `json:"canReview"`
	CanAssume     bool                          `json:"canAssume"`
	IsAssumed     bool                          `json:"isAssumed"`
}

type accessRequestsListResponseJSON struct {
	Items            []accessRequestItemJSON `json:"items"`
	CurrentUser      string                  `json:"currentUser"`
	ActiveRequestIDs []string                `json:"activeRequestIds"`
	CanReviewAny     bool                    `json:"canReviewAny"`
}

type accessRequestCreateRequestJSON struct {
	ResourceIDs []accessRequestResourceIDJSON `json:"resourceIds"`
	Roles       []string                      `json:"roles"`
	Reason      string                        `json:"reason"`
	MaxDuration string                        `json:"maxDuration"`
}

type accessRequestReviewRequestJSON struct {
	State  string `json:"state"`
	Reason string `json:"reason"`
}

type accessRequestCapabilitiesJSON struct {
	RequestableRoles []string `json:"requestableRoles"`
	SearchAsRoles    []string `json:"searchAsRoles"`
	CanReview        bool     `json:"canReview"`
}

const maxAccessRequestDuration = 24 * time.Hour

func (h *Handler) accessRequestCapabilitiesOSS(
	w http.ResponseWriter,
	r *http.Request,
	p httprouter.Params,
	sctx *SessionContext,
	cluster reversetunnelclient.Cluster,
) (any, error) {
	clt, err := sctx.GetUserClient(r.Context(), cluster)
	if err != nil {
		return nil, trace.Wrap(err)
	}
	checker, err := sctx.GetUserAccessChecker()
	if err != nil {
		return nil, trace.Wrap(err)
	}
	caps, err := clt.GetAccessCapabilities(r.Context(), types.AccessCapabilitiesRequest{
		RequestableRoles: true,
	})
	if err != nil {
		return nil, trace.Wrap(err)
	}
	searchAs := checker.GetAllowedSearchAsRoles()
	reqRoles := caps.RequestableRoles
	if reqRoles == nil {
		reqRoles = []string{}
	}
	if searchAs == nil {
		searchAs = []string{}
	}
	return &accessRequestCapabilitiesJSON{
		RequestableRoles: reqRoles,
		SearchAsRoles:    searchAs,
		CanReview:        checker.MaybeCanReviewRequests(),
	}, nil
}

func (h *Handler) accessRequestsListOSS(
	w http.ResponseWriter,
	r *http.Request,
	p httprouter.Params,
	sctx *SessionContext,
	cluster reversetunnelclient.Cluster,
) (any, error) {
	clt, err := sctx.GetUserClient(r.Context(), cluster)
	if err != nil {
		return nil, trace.Wrap(err)
	}
	identity, err := sctx.GetIdentity()
	if err != nil {
		return nil, trace.Wrap(err)
	}
	checker, err := sctx.GetUserAccessChecker()
	if err != nil {
		return nil, trace.Wrap(err)
	}

	reqs, err := clt.GetAccessRequests(r.Context(), types.AccessRequestFilter{})
	if err != nil {
		return nil, trace.Wrap(err)
	}

	resourceInfo := resolveResourceDisplayInfo(r.Context(), clt, reqs)
	now := h.clock.Now().UTC()

	items := make([]accessRequestItemJSON, 0, len(reqs))
	for _, req := range reqs {
		items = append(items, makeAccessRequestItemJSON(req, identity.Username, identity.ActiveRequests, checker, resourceInfo, now))
	}
	sort.Slice(items, func(i, j int) bool {
		return items[i].Created.After(items[j].Created)
	})

	active := identity.ActiveRequests
	if active == nil {
		active = []string{}
	}
	return &accessRequestsListResponseJSON{
		Items:            items,
		CurrentUser:      identity.Username,
		ActiveRequestIDs: active,
		CanReviewAny:     checker.MaybeCanReviewRequests(),
	}, nil
}

func (h *Handler) accessRequestCreateOSS(
	w http.ResponseWriter,
	r *http.Request,
	p httprouter.Params,
	sctx *SessionContext,
	cluster reversetunnelclient.Cluster,
) (any, error) {
	var body accessRequestCreateRequestJSON
	if err := httplib.ReadJSON(r, &body); err != nil {
		return nil, trace.Wrap(err)
	}
	if len(body.ResourceIDs) == 0 && len(body.Roles) == 0 {
		return nil, trace.BadParameter("must specify at least one resourceId or role")
	}

	clt, err := sctx.GetUserClient(r.Context(), cluster)
	if err != nil {
		return nil, trace.Wrap(err)
	}
	identity, err := sctx.GetIdentity()
	if err != nil {
		return nil, trace.Wrap(err)
	}
	checker, err := sctx.GetUserAccessChecker()
	if err != nil {
		return nil, trace.Wrap(err)
	}

	var req types.AccessRequest
	if len(body.ResourceIDs) > 0 {
		resIDs := make([]types.ResourceAccessID, 0, len(body.ResourceIDs))
		for _, rid := range body.ResourceIDs {
			cName := strings.TrimSpace(rid.ClusterName)
			if cName == "" {
				cName = cluster.GetName()
			}
			kind := strings.TrimSpace(rid.Kind)
			name := strings.TrimSpace(rid.Name)
			if kind == "" || name == "" {
				return nil, trace.BadParameter("resourceId requires kind and name")
			}
			resIDs = append(resIDs, types.ResourceAccessID{
				Id: types.ResourceID{
					ClusterName: cName,
					Kind:        kind,
					Name:        name,
				},
			})
		}
		req, err = services.NewAccessRequestWithResources(identity.Username, body.Roles, resIDs)
	} else {
		req, err = services.NewAccessRequest(identity.Username, body.Roles...)
	}
	if err != nil {
		return nil, trace.Wrap(err)
	}

	req.SetRequestReason(strings.TrimSpace(body.Reason))
	if durStr := strings.TrimSpace(body.MaxDuration); durStr != "" {
		dur, err := time.ParseDuration(durStr)
		if err != nil || dur <= 0 {
			return nil, trace.BadParameter("invalid maxDuration %q", durStr)
		}
		if dur > maxAccessRequestDuration {
			dur = maxAccessRequestDuration
		}
		req.SetMaxDuration(h.clock.Now().UTC().Add(dur))
	}

	created, err := clt.CreateAccessRequestV2(r.Context(), req)
	if err != nil {
		return nil, trace.Wrap(err)
	}
	resourceInfo := resolveResourceDisplayInfo(r.Context(), clt, []types.AccessRequest{created})
	item := makeAccessRequestItemJSON(created, identity.Username, identity.ActiveRequests, checker, resourceInfo, h.clock.Now().UTC())
	return &item, nil
}

func (h *Handler) accessRequestReviewOSS(
	w http.ResponseWriter,
	r *http.Request,
	p httprouter.Params,
	sctx *SessionContext,
	cluster reversetunnelclient.Cluster,
) (any, error) {
	reqID := strings.TrimSpace(p.ByName("id"))
	if reqID == "" {
		return nil, trace.BadParameter("missing access request id")
	}

	var body accessRequestReviewRequestJSON
	if err := httplib.ReadJSON(r, &body); err != nil {
		return nil, trace.Wrap(err)
	}

	var proposed types.RequestState
	switch strings.ToUpper(strings.TrimSpace(body.State)) {
	case "APPROVED":
		proposed = types.RequestState_APPROVED
	case "DENIED":
		proposed = types.RequestState_DENIED
	default:
		return nil, trace.BadParameter("state must be APPROVED or DENIED")
	}

	clt, err := sctx.GetUserClient(r.Context(), cluster)
	if err != nil {
		return nil, trace.Wrap(err)
	}
	identity, err := sctx.GetIdentity()
	if err != nil {
		return nil, trace.Wrap(err)
	}
	checker, err := sctx.GetUserAccessChecker()
	if err != nil {
		return nil, trace.Wrap(err)
	}

	updated, err := clt.SubmitAccessReview(r.Context(), types.AccessReviewSubmission{
		RequestID: reqID,
		Review: types.AccessReview{
			Author:        identity.Username,
			ProposedState: proposed,
			Reason:        strings.TrimSpace(body.Reason),
		},
	})
	if err != nil {
		return nil, trace.Wrap(err)
	}

	resourceInfo := resolveResourceDisplayInfo(r.Context(), clt, []types.AccessRequest{updated})
	item := makeAccessRequestItemJSON(updated, identity.Username, identity.ActiveRequests, checker, resourceInfo, h.clock.Now().UTC())
	return &item, nil
}

func (h *Handler) accessRequestDeleteOSS(
	w http.ResponseWriter,
	r *http.Request,
	p httprouter.Params,
	sctx *SessionContext,
	cluster reversetunnelclient.Cluster,
) (any, error) {
	reqID := strings.TrimSpace(p.ByName("id"))
	if reqID == "" {
		return nil, trace.BadParameter("missing access request id")
	}
	clt, err := sctx.GetUserClient(r.Context(), cluster)
	if err != nil {
		return nil, trace.Wrap(err)
	}
	if err := clt.DeleteAccessRequest(r.Context(), reqID); err != nil {
		return nil, trace.Wrap(err)
	}
	return map[string]string{"status": "ok"}, nil
}

type resourceDisplayMeta struct {
	Hostname string
	Addr     string
}

func resolveResourceDisplayInfo(ctx context.Context, clt authclient.ClientI, reqs []types.AccessRequest) map[string]resourceDisplayMeta {
	needed := make(map[string]struct{})
	for _, req := range reqs {
		for _, rid := range req.GetRequestedResourceIDs() {
			needed[rid.Kind+"/"+rid.Name] = struct{}{}
		}
	}
	if len(needed) == 0 {
		return nil
	}
	info := make(map[string]resourceDisplayMeta, len(needed))
	var startKey string
	for range 10 {
		page, next, err := apiclient.GetUnifiedResourcePage(ctx, clt, &proto.ListUnifiedResourcesRequest{
			Limit:              500,
			StartKey:           startKey,
			UseSearchAsRoles:   true,
			IncludeRequestable: true,
		})
		if err != nil {
			break
		}
		for _, res := range page {
			switch r := res.ResourceWithLabels.(type) {
			case types.Server:
				key := types.KindNode + "/" + r.GetName()
				if _, ok := needed[key]; ok {
					info[key] = resourceDisplayMeta{Hostname: r.GetHostname(), Addr: r.GetAddr()}
				}
			case types.WindowsDesktop:
				key := types.KindWindowsDesktop + "/" + r.GetName()
				if _, ok := needed[key]; ok {
					info[key] = resourceDisplayMeta{Hostname: r.GetName(), Addr: r.GetHostID()}
				}
			}
		}
		if len(info) == len(needed) || next == "" {
			break
		}
		startKey = next
	}
	return info
}

func canCallerReviewRequest(req types.AccessRequest, caller string, roles []types.Role) bool {
	if !req.GetState().IsPending() || req.GetUser() == caller {
		return false
	}
	for _, rev := range req.GetReviews() {
		if rev.Author == caller {
			return false
		}
	}
	reqRoles := req.GetRoles()
	if len(reqRoles) == 0 {
		return false
	}
	for _, role := range roles {
		deny := role.GetAccessReviewConditions(types.Deny)
		for _, rr := range reqRoles {
			if slices.Contains(deny.Roles, "*") || slices.Contains(deny.Roles, rr) {
				return false
			}
		}
	}
	for _, role := range roles {
		allow := role.GetAccessReviewConditions(types.Allow)
		for _, rr := range reqRoles {
			if slices.Contains(allow.Roles, "*") || slices.Contains(allow.Roles, rr) {
				return true
			}
		}
	}
	return false
}

func makeAccessRequestItemJSON(
	req types.AccessRequest,
	caller string,
	activeIDs []string,
	checker services.AccessChecker,
	resourceInfo map[string]resourceDisplayMeta,
	now time.Time,
) accessRequestItemJSON {
	resIDs := req.GetRequestedResourceIDs()
	resources := make([]accessRequestResourceIDJSON, 0, len(resIDs))
	for _, rid := range resIDs {
		entry := accessRequestResourceIDJSON{
			ClusterName: rid.ClusterName,
			Kind:        rid.Kind,
			Name:        rid.Name,
		}
		if meta, ok := resourceInfo[rid.Kind+"/"+rid.Name]; ok {
			entry.Hostname = meta.Hostname
			entry.Addr = meta.Addr
		}
		resources = append(resources, entry)
	}

	rawReviews := req.GetReviews()
	reviews := make([]accessRequestReviewJSON, 0, len(rawReviews))
	for _, rev := range rawReviews {
		roles := rev.Roles
		if roles == nil {
			roles = []string{}
		}
		reviews = append(reviews, accessRequestReviewJSON{
			Author:  rev.Author,
			Roles:   roles,
			State:   rev.ProposedState.String(),
			Reason:  rev.Reason,
			Created: rev.Created,
		})
	}

	roles := req.GetRoles()
	if roles == nil {
		roles = []string{}
	}
	isAssumed := slices.Contains(activeIDs, req.GetName())
	canAssume := req.GetState().IsApproved() && req.GetUser() == caller && !isAssumed && (req.GetAccessExpiry().IsZero() || req.GetAccessExpiry().After(now))

	return accessRequestItemJSON{
		ID:            req.GetName(),
		User:          req.GetUser(),
		State:         req.GetState().String(),
		Roles:         roles,
		Resources:     resources,
		RequestReason: req.GetRequestReason(),
		ResolveReason: req.GetResolveReason(),
		Created:       req.GetCreationTime(),
		Expires:       req.Expiry(),
		AccessExpiry:  req.GetAccessExpiry(),
		Reviews:       reviews,
		CanReview:     canCallerReviewRequest(req, caller, checker.Roles()),
		CanAssume:     canAssume,
		IsAssumed:     isAssumed,
	}
}
