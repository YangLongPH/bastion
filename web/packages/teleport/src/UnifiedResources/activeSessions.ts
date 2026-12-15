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

import { useEffect, useState } from 'react';

import { UnifiedResource } from 'teleport/services/agents';
import sessionService, { Session } from 'teleport/services/session';

export const ACTIVE_SESSIONS_POLL_INTERVAL_MS = 15_000;

/** ActiveSessionsIndex maps a resource key to the sessions running on it. */
export type ActiveSessionsIndex = Map<string, Session[]>;

// Keys are prefixed with the resource kind, so that e.g. a node and a desktop
// with the same name don't collide.
function nodeKey(serverId: string) {
  return `node/${serverId}`;
}
function desktopKey(name: string) {
  return `desktop/${name}`;
}
function linuxDesktopKey(hostId: string) {
  return `linux_desktop/${hostId}`;
}

function push(index: ActiveSessionsIndex, key: string, session: Session) {
  const sessions = index.get(key);
  if (sessions) {
    sessions.push(session);
  } else {
    index.set(key, [session]);
  }
}

/**
 * Indexes active sessions by the resource they run on:
 *  - ssh: by server ID (the node's UUID, see `tracker.Address`),
 *  - desktop (Windows): by desktop name,
 *  - linuxdesktop: by host ID (the agent's UUID), falling back to desktop name.
 * Other session kinds are ignored.
 */
export function indexActiveSessions(sessions: Session[]): ActiveSessionsIndex {
  const index: ActiveSessionsIndex = new Map();
  for (const session of sessions) {
    switch (session.kind) {
      case 'ssh':
        if (session.serverId) {
          push(index, nodeKey(session.serverId), session);
        }
        break;
      case 'desktop':
        if (session.resourceName) {
          push(index, desktopKey(session.resourceName), session);
        }
        break;
      case 'linuxdesktop':
        if (session.serverId) {
          push(index, linuxDesktopKey(session.serverId), session);
        } else if (session.resourceName) {
          push(index, desktopKey(session.resourceName), session);
        }
        break;
    }
  }
  for (const list of index.values()) {
    list.sort(
      (a, b) => (a.created?.getTime() ?? 0) - (b.created?.getTime() ?? 0)
    );
  }
  return index;
}

const noSessions: Session[] = [];

export function getActiveSessionsForResource(
  index: ActiveSessionsIndex,
  resource: UnifiedResource
): Session[] {
  switch (resource.kind) {
    case 'node':
      return index.get(nodeKey(resource.id)) ?? noSessions;
    case 'windows_desktop':
      return index.get(desktopKey(resource.name)) ?? noSessions;
    case 'linux_desktop':
      return (
        (resource.host_id && index.get(linuxDesktopKey(resource.host_id))) ||
        index.get(desktopKey(resource.name)) ||
        noSessions
      );
    default:
      return noSessions;
  }
}

/**
 * Returns the Teleport users connected to the session: its participants, or
 * the session owner if no participant is reported.
 */
export function getSessionUsers(session: Session): string[] {
  const users = new Set<string>();
  for (const party of session.parties ?? []) {
    if (party.user) {
      users.add(party.user);
    }
  }
  if (users.size === 0 && session.owner) {
    users.add(session.owner);
  }
  return [...users];
}

/** Formats a session as "<login> · <user>[, <user>...]". */
export function formatSessionSummary(session: Session): string {
  const users = getSessionUsers(session).join(', ');
  if (session.login && users) {
    return `${session.login} · ${users}`;
  }
  return session.login || users || session.kind;
}

/**
 * Formats the badge text for a list of sessions running on one resource:
 * the oldest session summary, followed by "+N" if there are more.
 */
export function formatSessionsBadge(sessions: Session[]): string {
  if (sessions.length === 0) {
    return '';
  }
  const summary = formatSessionSummary(sessions[0]);
  return sessions.length > 1 ? `${summary} +${sessions.length - 1}` : summary;
}

/**
 * useActiveSessionsIndex polls the active session trackers of the cluster
 * every ACTIVE_SESSIONS_POLL_INTERVAL_MS while the page is visible, and when
 * the window regains focus. Errors (e.g. missing permissions) are swallowed
 * and result in an empty index, so no badges are shown.
 */
export function useActiveSessionsIndex(
  clusterId: string,
  fetchSessions: (
    clusterId: string
  ) => Promise<Session[]> = sessionService.fetchSessions
): ActiveSessionsIndex {
  const [index, setIndex] = useState<ActiveSessionsIndex>(() => new Map());

  useEffect(() => {
    let cancelled = false;
    let inFlight = false;

    async function refresh() {
      if (inFlight || document.visibilityState === 'hidden') {
        return;
      }
      inFlight = true;
      try {
        const sessions: Session[] = await fetchSessions(clusterId);
        if (!cancelled) {
          setIndex(indexActiveSessions(sessions ?? []));
        }
      } catch {
        if (!cancelled) {
          setIndex(new Map());
        }
      } finally {
        inFlight = false;
      }
    }

    refresh();
    const interval = setInterval(refresh, ACTIVE_SESSIONS_POLL_INTERVAL_MS);
    const onVisibilityChange = () => {
      if (document.visibilityState === 'visible') {
        refresh();
      }
    };
    window.addEventListener('focus', refresh);
    document.addEventListener('visibilitychange', onVisibilityChange);

    return () => {
      cancelled = true;
      clearInterval(interval);
      window.removeEventListener('focus', refresh);
      document.removeEventListener('visibilitychange', onVisibilityChange);
    };
  }, [clusterId, fetchSessions]);

  return index;
}
