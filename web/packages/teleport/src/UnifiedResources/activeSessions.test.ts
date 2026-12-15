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

import { UnifiedResource } from 'teleport/services/agents';
import { Session } from 'teleport/services/session';

import {
  formatSessionsBadge,
  formatSessionSummary,
  getActiveSessionsForResource,
  getSessionUsers,
  indexActiveSessions,
} from './activeSessions';

function makeSession(s: Partial<Session>): Session {
  return {
    kind: 'ssh',
    sid: 'sid',
    clusterId: 'cluster',
    resourceName: '',
    parties: [],
    ...s,
  };
}

const node: UnifiedResource = {
  kind: 'node',
  scope: '',
  id: 'node-uuid',
  clusterId: 'cluster',
  hostname: 'app01',
  labels: [],
  addr: '',
  tunnel: true,
  subKind: 'teleport',
  sshLogins: [],
};

const windowsDesktop: UnifiedResource = {
  kind: 'windows_desktop',
  os: 'windows',
  name: 'win01',
  addr: '10.0.0.5:3389',
  labels: [],
  logins: [],
};

const linuxDesktop: UnifiedResource = {
  kind: 'linux_desktop',
  os: 'linux',
  name: 'lnx01',
  addr: '',
  labels: [],
  logins: [],
  host_id: 'host-uuid',
};

test('matches sessions to resources by kind', () => {
  const ssh = makeSession({ sid: '1', serverId: 'node-uuid', login: 'ubuntu' });
  const sshOther = makeSession({ sid: '2', serverId: 'other', login: 'root' });
  const win = makeSession({
    sid: '3',
    kind: 'desktop',
    resourceName: 'win01',
    serverId: '10.0.0.5:3389',
  });
  const lnx = makeSession({
    sid: '4',
    kind: 'linuxdesktop',
    resourceName: 'lnx01',
    serverId: 'host-uuid',
  });
  const db = makeSession({ sid: '5', kind: 'db', resourceName: 'win01' });

  const index = indexActiveSessions([ssh, sshOther, win, lnx, db]);

  expect(getActiveSessionsForResource(index, node)).toEqual([ssh]);
  expect(getActiveSessionsForResource(index, windowsDesktop)).toEqual([win]);
  expect(getActiveSessionsForResource(index, linuxDesktop)).toEqual([lnx]);
  expect(getActiveSessionsForResource(index, { ...node, id: 'nope' })).toEqual(
    []
  );
});

test('linux desktop falls back to the desktop name', () => {
  const lnx = makeSession({
    kind: 'linuxdesktop',
    resourceName: 'lnx01',
    serverId: '',
  });
  const index = indexActiveSessions([lnx]);
  expect(getActiveSessionsForResource(index, linuxDesktop)).toEqual([lnx]);
});

test('sorts sessions on a resource by start time', () => {
  const later = makeSession({
    sid: 'later',
    serverId: 'node-uuid',
    created: new Date('2026-01-01T10:00:00Z'),
  });
  const earlier = makeSession({
    sid: 'earlier',
    serverId: 'node-uuid',
    created: new Date('2026-01-01T09:00:00Z'),
  });
  const index = indexActiveSessions([later, earlier]);
  expect(getActiveSessionsForResource(index, node).map(s => s.sid)).toEqual([
    'earlier',
    'later',
  ]);
});

test('formats users, summary and badge', () => {
  const s1 = makeSession({
    login: 'ubuntu',
    parties: [{ user: 'alice' }, { user: 'bob' }, { user: 'alice' }],
    owner: 'alice',
  });
  const s2 = makeSession({ login: 'debian', parties: [], owner: 'carol' });
  const s3 = makeSession({ login: '', parties: [], owner: '' });

  expect(getSessionUsers(s1)).toEqual(['alice', 'bob']);
  expect(getSessionUsers(s2)).toEqual(['carol']);
  expect(formatSessionSummary(s1)).toBe('ubuntu · alice, bob');
  expect(formatSessionSummary(s2)).toBe('debian · carol');
  expect(formatSessionSummary(s3)).toBe('ssh');
  expect(formatSessionsBadge([])).toBe('');
  expect(formatSessionsBadge([s2])).toBe('debian · carol');
  expect(formatSessionsBadge([s2, s1, s3])).toBe('debian · carol +2');
});
