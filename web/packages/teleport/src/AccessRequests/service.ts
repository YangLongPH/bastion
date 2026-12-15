/**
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

import api from 'teleport/services/api';
import session from 'teleport/services/websession';

export interface AccessRequestResource {
  clusterName: string;
  kind: string;
  name: string;
  hostname?: string;
  addr?: string;
}

export interface AccessRequestReview {
  author: string;
  roles: string[];
  state: string;
  reason: string;
  created: string;
}

export interface AccessRequestItem {
  id: string;
  user: string;
  state: string;
  roles: string[];
  resources: AccessRequestResource[];
  requestReason: string;
  resolveReason: string;
  created: string;
  expires: string;
  accessExpiry: string;
  reviews: AccessRequestReview[];
  canReview: boolean;
  canAssume: boolean;
  isAssumed: boolean;
}

export interface AccessRequestsListResponse {
  items: AccessRequestItem[];
  currentUser: string;
  activeRequestIds: string[];
  canReviewAny: boolean;
}

export interface AccessRequestCapabilities {
  requestableRoles: string[];
  searchAsRoles: string[];
  canReview: boolean;
}

function sitePrefix(clusterId: string): string {
  return `/v1/webapi/sites/${encodeURIComponent(clusterId)}`;
}

export const accessRequestService = {
  fetchCapabilities(
    clusterId: string,
    signal?: AbortSignal
  ): Promise<AccessRequestCapabilities> {
    return api.get(
      `${sitePrefix(clusterId)}/accessrequest-capabilities`,
      signal
    );
  },

  fetchRequests(
    clusterId: string,
    signal?: AbortSignal
  ): Promise<AccessRequestsListResponse> {
    return api.get(`${sitePrefix(clusterId)}/accessrequests`, signal);
  },

  createRequest(
    clusterId: string,
    params: {
      resourceIds?: AccessRequestResource[];
      roles?: string[];
      reason: string;
      maxDuration?: string;
    }
  ): Promise<AccessRequestItem> {
    return api.post(`${sitePrefix(clusterId)}/accessrequests`, params);
  },

  submitReview(
    clusterId: string,
    requestId: string,
    params: { state: 'APPROVED' | 'DENIED'; reason: string }
  ): Promise<AccessRequestItem> {
    return api.post(
      `${sitePrefix(clusterId)}/accessrequests/${encodeURIComponent(requestId)}/review`,
      params
    );
  },

  deleteRequest(clusterId: string, requestId: string): Promise<void> {
    return api.delete(
      `${sitePrefix(clusterId)}/accessrequests/${encodeURIComponent(requestId)}`
    );
  },

  async assumeRequest(requestId: string): Promise<void> {
    await session.renewSession({ requestId });
  },

  async dropAssumedRequest(): Promise<void> {
    await session.renewSession({ switchback: true });
  },
};
