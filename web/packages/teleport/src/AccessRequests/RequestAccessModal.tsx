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

import React, { useState } from 'react';
import { useHistory } from 'react-router-dom';

import {
  Box,
  ButtonPrimary,
  ButtonSecondary,
  Flex,
  Input,
  LabelInput,
  Text,
} from 'design';
import { Danger, Success } from 'design/Alert';
import Dialog, {
  DialogContent,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from 'design/Dialog';
import { getErrorMessage } from 'shared/utils/error';

import cfg from 'teleport/config';
import { UnifiedResource } from 'teleport/services/agents';

import { accessRequestService, AccessRequestResource } from './service';

const DURATIONS = [
  { value: '1h', label: '1 hour' },
  { value: '2h', label: '2 hours' },
  { value: '4h', label: '4 hours' },
  { value: '8h', label: '8 hours' },
];

export function resourceToRequestTarget(
  clusterId: string,
  resource: UnifiedResource
): { target: AccessRequestResource; displayName: string; detail: string } {
  switch (resource.kind) {
    case 'node':
      return {
        target: {
          clusterName: clusterId,
          kind: 'node',
          name: resource.id,
        },
        displayName: resource.hostname || resource.id,
        detail: resource.addr || '',
      };
    case 'windows_desktop':
      return {
        target: {
          clusterName: clusterId,
          kind: 'windows_desktop',
          name: resource.name,
        },
        displayName: resource.name,
        detail: resource.addr || '',
      };
    case 'linux_desktop':
      return {
        target: {
          clusterName: clusterId,
          kind: 'linux_desktop',
          name: resource.name,
        },
        displayName: resource.name,
        detail: '',
      };
    default:
      return {
        target: {
          clusterName: clusterId,
          kind: resource.kind,
          name: resource.name,
        },
        displayName: resource.name,
        detail: '',
      };
  }
}

type Props = {
  clusterId: string;
  resource: UnifiedResource;
  onClose: () => void;
};

export function RequestAccessModal({ clusterId, resource, onClose }: Props) {
  const history = useHistory();
  const { target, displayName, detail } = resourceToRequestTarget(
    clusterId,
    resource
  );
  const [reason, setReason] = useState('');
  const [duration, setDuration] = useState('2h');
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState('');
  const [createdId, setCreatedId] = useState('');

  async function handleSubmit(e: React.FormEvent) {
    e.preventDefault();
    setSubmitting(true);
    setError('');
    try {
      const created = await accessRequestService.createRequest(clusterId, {
        resourceIds: [target],
        reason: reason.trim() || `Request access to ${displayName}`,
        maxDuration: duration,
      });
      setCreatedId(created.id);
    } catch (err) {
      setError(getErrorMessage(err));
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <Dialog
      dialogCss={() => ({ maxWidth: '500px', width: '100%' })}
      disableEscapeKeyDown={submitting}
      onClose={onClose}
      open={true}
    >
      <form onSubmit={handleSubmit}>
        <DialogHeader>
          <DialogTitle>Request Access</DialogTitle>
        </DialogHeader>
        <DialogContent>
          {error && <Danger mb={3}>{error}</Danger>}
          {createdId ? (
            <Success mb={2}>
              Access request sent for <strong>{displayName}</strong>. Users
              with access to this host can review it under Access Requests.
            </Success>
          ) : (
            <>
              <Box mb={3}>
                <Text typography="body2" color="text.slightlyMuted">
                  Requested host
                </Text>
                <Text typography="body1" bold>
                  {displayName}
                  {detail ? ` (${detail})` : ''}
                </Text>
              </Box>
              <Box mb={3}>
                <LabelInput>Access duration</LabelInput>
                <Flex gap={2}>
                  {DURATIONS.map(d => (
                    <ButtonSecondary
                      key={d.value}
                      type="button"
                      size="small"
                      disabled={submitting}
                      onClick={() => setDuration(d.value)}
                      css={
                        duration === d.value
                          ? ({ theme }) => ({
                              borderColor: theme.colors.brand,
                              color: theme.colors.text.main,
                            })
                          : undefined
                      }
                    >
                      {d.label}
                    </ButtonSecondary>
                  ))}
                </Flex>
              </Box>
              <Box mb={2}>
                <LabelInput htmlFor="ar-reason">Reason</LabelInput>
                <Input
                  id="ar-reason"
                  autoFocus
                  placeholder="Describe why you need access to this host..."
                  value={reason}
                  onChange={e => setReason(e.target.value)}
                  disabled={submitting}
                />
              </Box>
            </>
          )}
        </DialogContent>
        <DialogFooter>
          {createdId ? (
            <>
              <ButtonPrimary
                type="button"
                mr={2}
                onClick={() => {
                  onClose();
                  history.push(cfg.routes.accessRequest);
                }}
              >
                View Access Requests
              </ButtonPrimary>
              <ButtonSecondary type="button" onClick={onClose}>
                Close
              </ButtonSecondary>
            </>
          ) : (
            <>
              <ButtonPrimary type="submit" mr={2} disabled={submitting}>
                {submitting ? 'Submitting...' : 'Submit Request'}
              </ButtonPrimary>
              <ButtonSecondary
                type="button"
                onClick={onClose}
                disabled={submitting}
              >
                Cancel
              </ButtonSecondary>
            </>
          )}
        </DialogFooter>
      </form>
    </Dialog>
  );
}
