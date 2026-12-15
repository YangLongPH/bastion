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

import { formatDistanceStrict } from 'date-fns';

import { Flex, Text } from 'design';
import { User } from 'design/Icon';
import { Status } from 'design/Status';
import { HoverTooltip } from 'design/Tooltip';

import { Session } from 'teleport/services/session';

import { formatSessionsBadge, formatSessionSummary } from './activeSessions';

/**
 * ActiveSessionsBadge shows who is connected to a resource, e.g.
 * "ubuntu · alice", with a tooltip listing every active session.
 */
export function ActiveSessionsBadge({ sessions }: { sessions: Session[] }) {
  if (!sessions.length) {
    return null;
  }

  const now = new Date();
  const tooltip = (
    <Flex flexDirection="column" gap={1}>
      <Text typography="body3" bold>
        {sessions.length === 1
          ? '1 active session'
          : `${sessions.length} active sessions`}
      </Text>
      {sessions.map(session => (
        <Text typography="body3" key={session.sid}>
          {formatSessionSummary(session)}
          {session.created &&
            ` · since ${session.created.toLocaleTimeString([], {
              hour: '2-digit',
              minute: '2-digit',
            })} (${formatDistanceStrict(now, session.created)})`}
        </Text>
      ))}
    </Flex>
  );

  return (
    <HoverTooltip tipContent={tooltip}>
      <Flex minWidth="0" data-testid="active-sessions-badge">
        <Status kind="warning" variant="filled-tonal" icon={User}>
          <span
            css={`
              overflow: hidden;
              text-overflow: ellipsis;
            `}
          >
            {formatSessionsBadge(sessions)}
          </span>
        </Status>
      </Flex>
    </HoverTooltip>
  );
}
