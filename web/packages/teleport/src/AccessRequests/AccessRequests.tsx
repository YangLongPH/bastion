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

import React, { useCallback, useEffect, useMemo, useState } from 'react';
import { useHistory } from 'react-router-dom';

import {
  Box,
  ButtonPrimary,
  ButtonSecondary,
  ButtonWarning,
  Card,
  Flex,
  Indicator,
  Input,
  Label,
  Text,
} from 'design';
import { Danger, Info } from 'design/Alert';
import { AvailableResourceMode } from 'gen-proto-ts/teleport/userpreferences/v1/unified_resource_preferences_pb';
import { getErrorMessage } from 'shared/utils/error';

import {
  FeatureBox,
  FeatureHeader,
  FeatureHeaderTitle,
} from 'teleport/components/Layout';
import cfg from 'teleport/config';
import { useUser } from 'teleport/User/UserContext';
import useStickyClusterId from 'teleport/useStickyClusterId';
import useTeleport from 'teleport/useTeleport';

import { accessRequestService, AccessRequestItem } from './service';

type TabKey = 'pending' | 'mine' | 'all';

function formatTime(iso?: string): string {
  if (!iso || iso.startsWith('0001-')) return '—';
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return '—';
  return d.toLocaleString();
}

function stateKind(
  state: string,
  isAssumed: boolean
): 'primary' | 'secondary' | 'warning' | 'danger' {
  if (isAssumed) return 'primary';
  switch (state) {
    case 'APPROVED':
      return 'primary';
    case 'PENDING':
      return 'warning';
    case 'DENIED':
      return 'danger';
    default:
      return 'secondary';
  }
}

export function ActiveAccessRequestBanner() {
  const teleCtx = useTeleport();
  const activeId = teleCtx.storeUser.getAccessRequestId();
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');

  if (!activeId) return null;

  async function handleDrop() {
    setBusy(true);
    setError('');
    try {
      await accessRequestService.dropAssumedRequest();
      window.location.reload();
    } catch (err) {
      setError(getErrorMessage(err));
      setBusy(false);
    }
  }

  return (
    <Box mb={3}>
      {error && <Danger mb={2}>{error}</Danger>}
      <Info justifyContent="space-between" alignItems="center" width="100%">
        <Text typography="body2">
          Using temporary access from Access Request{' '}
          <strong>{activeId.slice(0, 8)}</strong>.
        </Text>
        <ButtonSecondary
          size="small"
          ml={3}
          disabled={busy}
          onClick={handleDrop}
        >
          {busy ? 'Dropping...' : 'Drop Request'}
        </ButtonSecondary>
      </Info>
    </Box>
  );
}

export function AccessRequests() {
  const { clusterId } = useStickyClusterId();
  const history = useHistory();
  const { preferences, updatePreferences } = useUser();
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');
  const [items, setItems] = useState<AccessRequestItem[]>([]);
  const [currentUser, setCurrentUser] = useState('');
  const [tab, setTab] = useState<TabKey>('pending');
  const [reviewReasons, setReviewReasons] = useState<Record<string, string>>(
    {}
  );
  const [busyId, setBusyId] = useState('');

  const load = useCallback(async () => {
    setLoading(true);
    setError('');
    try {
      const res = await accessRequestService.fetchRequests(clusterId);
      setItems(res.items || []);
      setCurrentUser(res.currentUser || '');
    } catch (err) {
      setError(getErrorMessage(err));
    } finally {
      setLoading(false);
    }
  }, [clusterId]);

  useEffect(() => {
    load();
  }, [load]);

  const pendingToReview = useMemo(
    () => items.filter(it => it.canReview),
    [items]
  );
  const myRequests = useMemo(
    () => items.filter(it => it.user === currentUser),
    [items, currentUser]
  );

  // If user has no reviewable pending requests on first load, default to My Requests.
  useEffect(() => {
    if (!loading && pendingToReview.length === 0 && tab === 'pending') {
      setTab('mine');
    }
  }, [loading, pendingToReview.length]);

  const visible =
    tab === 'pending' ? pendingToReview : tab === 'mine' ? myRequests : items;

  async function handleReview(id: string, state: 'APPROVED' | 'DENIED') {
    setBusyId(id);
    setError('');
    try {
      // Use the item returned by the review call: listing right after a
      // review can still read the old state from the auth cache.
      const updated = await accessRequestService.submitReview(clusterId, id, {
        state,
        reason: (reviewReasons[id] || '').trim(),
      });
      setItems(prev => prev.map(it => (it.id === id ? updated : it)));
    } catch (err) {
      setError(getErrorMessage(err));
    } finally {
      setBusyId('');
    }
  }

  async function handleAssume(id: string) {
    setBusyId(id);
    setError('');
    try {
      await accessRequestService.assumeRequest(id);
      window.location.assign(cfg.getUnifiedResourcesRoute(clusterId));
    } catch (err) {
      setError(getErrorMessage(err));
      setBusyId('');
    }
  }

  async function handleDrop() {
    setBusyId('drop');
    setError('');
    try {
      await accessRequestService.dropAssumedRequest();
      window.location.reload();
    } catch (err) {
      setError(getErrorMessage(err));
      setBusyId('');
    }
  }

  return (
    <FeatureBox px={4}>
      <FeatureHeader alignItems="center" justifyContent="space-between">
        <FeatureHeaderTitle>Access Requests</FeatureHeaderTitle>
        <Flex gap={2}>
          <ButtonSecondary onClick={load} disabled={loading}>
            Refresh
          </ButtonSecondary>
          <ButtonPrimary
            onClick={() => {
              updatePreferences({
                unifiedResourcePreferences: {
                  ...preferences.unifiedResourcePreferences,
                  availableResourceMode: AvailableResourceMode.ALL,
                },
              });
              history.push(cfg.getUnifiedResourcesRoute(clusterId));
            }}
          >
            Request Access to a Host
          </ButtonPrimary>
        </Flex>
      </FeatureHeader>

      <ActiveAccessRequestBanner />
      {error && <Danger mb={3}>{error}</Danger>}

      <Flex gap={2} mb={3}>
        <ButtonSecondary
          size="small"
          onClick={() => setTab('pending')}
          css={
            tab === 'pending'
              ? ({ theme }) => ({ borderColor: theme.colors.brand })
              : undefined
          }
        >
          Needs My Review ({pendingToReview.length})
        </ButtonSecondary>
        <ButtonSecondary
          size="small"
          onClick={() => setTab('mine')}
          css={
            tab === 'mine'
              ? ({ theme }) => ({ borderColor: theme.colors.brand })
              : undefined
          }
        >
          My Requests ({myRequests.length})
        </ButtonSecondary>
        <ButtonSecondary
          size="small"
          onClick={() => setTab('all')}
          css={
            tab === 'all'
              ? ({ theme }) => ({ borderColor: theme.colors.brand })
              : undefined
          }
        >
          All ({items.length})
        </ButtonSecondary>
      </Flex>

      {loading ? (
        <Box textAlign="center" py={6}>
          <Indicator />
        </Box>
      ) : visible.length === 0 ? (
        <Card p={4}>
          <Text typography="body1" color="text.slightlyMuted">
            No requests here yet. Click &ldquo;Request Access to a
            Host&rdquo; to find hosts you cannot access and request access.
          </Text>
        </Card>
      ) : (
        <Flex flexDirection="column" gap={3}>
          {visible.map(req => (
            <Card key={req.id} p={3}>
              <Flex
                justifyContent="space-between"
                alignItems="flex-start"
                flexWrap="wrap"
                gap={2}
              >
                <Box flex="1" minWidth="280px">
                  <Flex alignItems="center" gap={2} mb={1} flexWrap="wrap">
                    <Label kind={stateKind(req.state, req.isAssumed)}>
                      {req.isAssumed ? 'ASSUMED' : req.state}
                    </Label>
                    <Text typography="body1" bold>
                      {req.user}
                    </Text>
                    <Text typography="body2" color="text.slightlyMuted">
                      #{req.id.slice(0, 8)} • Created {formatTime(req.created)}
                    </Text>
                  </Flex>

                  {req.resources.length > 0 && (
                    <Flex gap={2} flexWrap="wrap" my={1}>
                      {req.resources.map(res => (
                        <Label
                          key={`${res.kind}/${res.name}`}
                          kind="secondary"
                        >
                          {res.hostname || res.name}
                          {res.addr ? ` (${res.addr.replace(/:22$/, '')})` : ''}
                        </Label>
                      ))}
                    </Flex>
                  )}

                  {req.roles.length > 0 && (
                    <Text typography="body2" color="text.slightlyMuted" mt={1}>
                      Role: {req.roles.join(', ')}
                      {req.accessExpiry && !req.accessExpiry.startsWith('0001-')
                        ? ` • Access expires: ${formatTime(req.accessExpiry)}`
                        : ''}
                    </Text>
                  )}

                  {req.requestReason && (
                    <Text typography="body2" mt={1}>
                      Reason: {req.requestReason}
                    </Text>
                  )}

                  {req.reviews.length > 0 && (
                    <Box mt={2}>
                      {req.reviews.map((rev, idx) => (
                        <Text
                          key={idx}
                          typography="body2"
                          color="text.slightlyMuted"
                        >
                          {rev.author} → <strong>{rev.state}</strong>
                          {rev.reason ? `: ${rev.reason}` : ''} (
                          {formatTime(rev.created)})
                        </Text>
                      ))}
                    </Box>
                  )}
                </Box>

                <Flex
                  flexDirection="column"
                  alignItems="flex-end"
                  gap={2}
                  minWidth="220px"
                >
                  {req.canReview && (
                    <>
                      <Input
                        placeholder="Review note (optional)"
                        value={reviewReasons[req.id] || ''}
                        onChange={e =>
                          setReviewReasons(prev => ({
                            ...prev,
                            [req.id]: e.target.value,
                          }))
                        }
                        disabled={busyId === req.id}
                        style={{ width: '240px' }}
                      />
                      <Flex gap={2}>
                        <ButtonPrimary
                          size="small"
                          disabled={busyId === req.id}
                          onClick={() => handleReview(req.id, 'APPROVED')}
                        >
                          Approve
                        </ButtonPrimary>
                        <ButtonWarning
                          size="small"
                          disabled={busyId === req.id}
                          onClick={() => handleReview(req.id, 'DENIED')}
                        >
                          Deny
                        </ButtonWarning>
                      </Flex>
                    </>
                  )}

                  {req.canAssume && (
                    <ButtonPrimary
                      size="small"
                      disabled={busyId === req.id}
                      onClick={() => handleAssume(req.id)}
                    >
                      {busyId === req.id
                        ? 'Assuming...'
                        : 'Assume'}
                    </ButtonPrimary>
                  )}

                  {req.isAssumed && (
                    <ButtonSecondary
                      size="small"
                      disabled={busyId === 'drop'}
                      onClick={handleDrop}
                    >
                      Drop
                    </ButtonSecondary>
                  )}
                </Flex>
              </Flex>
            </Card>
          ))}
        </Flex>
      )}
    </FeatureBox>
  );
}
