/**
 * Teleport
 * Copyright (C) 2023  Gravitational, Inc.
 * Modified by YangLongPH (2026) for Bastion.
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

import {
  Application as ApplicationIcon,
  Database as DatabaseIcon,
  Desktop as DesktopIcon,
  GitHub as GitHubIcon,
  Kubernetes as KubernetesIcon,
  ModelContextProtocol as MCPIcon,
  Server as ServerIcon,
} from 'design/Icon';
import { ResourceIconName } from 'design/ResourceIcon';
import { AppSubKind, NodeSubKind } from 'shared/services';
import { DbProtocol } from 'shared/services/databases';

import {
  SharedUnifiedResource,
  UnifiedResourceApp,
  UnifiedResourceDatabase,
  UnifiedResourceDesktop,
  UnifiedResourceGitServer,
  UnifiedResourceKube,
  UnifiedResourceNode,
  UnifiedResourceUi,
  UnifiedResourceUserGroup,
  UnifiedResourceViewItem,
} from '../types';
import { guessAppIcon } from './guessAppIcon';

function hostLabel(labels: { name: string; value: string }[]): string {
  return labels?.find(l => l.name === 'host')?.value ?? '';
}

export function makeUnifiedResourceViewItemNode(
  resource: UnifiedResourceNode,
  ui: UnifiedResourceUi
): UnifiedResourceViewItem {
  const nodeSubKind = formatNodeSubKind(resource.subKind);
  // tunnel nodes have no address, show the IP from the host label.
  const addressIfNotTunnel = resource.tunnel
    ? hostLabel(resource.labels)
    : resource.addr;

  return {
    scope: resource.scope,
    name: resource.hostname,
    SecondaryIcon: ServerIcon,
    primaryIconName: 'server',
    ActionButton: ui.ActionButton,
    labels: resource.labels,
    cardViewProps: {
      primaryDesc: nodeSubKind,
      secondaryDesc: addressIfNotTunnel,
    },
    listViewProps: {
      resourceType: nodeSubKind,
      addr: addressIfNotTunnel,
    },
    requiresRequest: resource.requiresRequest,
  };
}

export function makeUnifiedResourceViewItemDatabase(
  resource: UnifiedResourceDatabase,
  ui: UnifiedResourceUi
): UnifiedResourceViewItem {
  return {
    scope: '',
    name: resource.name,
    SecondaryIcon: DatabaseIcon,
    primaryIconName: getDatabaseIconName(resource.protocol),
    ActionButton: ui.ActionButton,
    labels: resource.labels,
    listViewProps: {
      description: resource.description,
      resourceType: resource.type,
    },
    cardViewProps: {
      primaryDesc: resource.type,
      secondaryDesc: resource.description,
    },
    requiresRequest: resource.requiresRequest,
    status: resource.targetHealth?.status,
  };
}

export function makeUnifiedResourceViewItemKube(
  resource: UnifiedResourceKube,
  ui: UnifiedResourceUi
): UnifiedResourceViewItem {
  return {
    scope: resource.scope,
    name: resource.name,
    SecondaryIcon: KubernetesIcon,
    primaryIconName: 'kube',
    ActionButton: ui.ActionButton,
    labels: resource.labels,
    cardViewProps: {
      primaryDesc: 'Kubernetes',
    },
    listViewProps: {
      resourceType: 'Kubernetes',
    },
    requiresRequest: resource.requiresRequest,
    status: resource.targetHealth?.status,
  };
}

export function makeUnifiedResourceViewItemApp(
  resource: UnifiedResourceApp,
  ui: UnifiedResourceUi
): UnifiedResourceViewItem {
  if (resource.subKind === AppSubKind.MCP) {
    // TODO(greedy52) add address for non-stdio based MCP servers.
    return {
      scope: resource.scope,
      name: resource.friendlyName || resource.name,
      SecondaryIcon: MCPIcon,
      primaryIconName: guessAppIcon(resource),
      ActionButton: ui.ActionButton,
      labels: resource.labels,
      cardViewProps: {
        primaryDesc: resource.description || 'MCP server',
      },
      listViewProps: {
        resourceType: 'MCP Server',
        description: resource.description || 'MCP server',
      },
      requiresRequest: resource.requiresRequest,
    };
  }
  return {
    scope: resource.scope,
    name: resource.friendlyName || resource.name,
    SecondaryIcon: ApplicationIcon,
    primaryIconName: guessAppIcon(resource),
    ActionButton: ui.ActionButton,
    labels: resource.labels,
    cardViewProps: {
      primaryDesc: resource.description,
      secondaryDesc: resource.addrWithProtocol,
    },
    listViewProps: {
      resourceType: resource.samlApp ? 'SAML Application' : 'Application',
      description: resource.samlApp ? '' : resource.description,
      addr: resource.addrWithProtocol,
    },
    requiresRequest: resource.requiresRequest,
  };
}

export function makeUnifiedResourceViewItemDesktop(
  resource: UnifiedResourceDesktop,
  ui: UnifiedResourceUi
): UnifiedResourceViewItem {
  // Linux hosts reached over xrdp are registered as Windows
  // desktops with the label os=linux.
  const linux = resource.labels.some(
    l => l.name === 'os' && l.value === 'linux'
  );
  const desc = linux ? 'Linux Desktop' : 'Windows';
  return {
    scope: '',
    name: resource.name,
    SecondaryIcon: DesktopIcon,
    primaryIconName: linux ? 'linux' : 'windows',
    ActionButton: ui.ActionButton,
    labels: resource.labels,
    cardViewProps: {
      primaryDesc: desc,
      secondaryDesc: resource.addr,
    },
    listViewProps: {
      resourceType: desc,
      addr: resource.addr,
    },
    requiresRequest: resource.requiresRequest,
  };
}

function makeUnifiedResourceViewItemLinuxDesktop(
  resource: UnifiedResourceDesktop,
  ui: UnifiedResourceUi
): UnifiedResourceViewItem {
  return {
    scope: '',
    name: resource.name,
    SecondaryIcon: DesktopIcon,
    primaryIconName: 'linux',
    ActionButton: ui.ActionButton,
    labels: resource.labels,
    cardViewProps: {
      primaryDesc: 'Linux Desktop',
    },
    listViewProps: {
      resourceType: 'Linux Desktop',
    },
    requiresRequest: resource.requiresRequest,
  };
}

function makeUnifiedResourceViewItemUserGroup(
  resource: UnifiedResourceUserGroup,
  ui: UnifiedResourceUi
): UnifiedResourceViewItem {
  return {
    scope: '',
    name: resource.friendlyName || resource.name,
    SecondaryIcon: ServerIcon,
    primaryIconName: 'server',
    ActionButton: ui.ActionButton,
    labels: resource.labels,
    cardViewProps: {},
    listViewProps: {
      resourceType: 'User Group',
    },
    requiresRequest: resource.requiresRequest,
  };
}

function makeUnifiedResourceViewItemGitServer(
  resource: UnifiedResourceGitServer,
  ui: UnifiedResourceUi
): UnifiedResourceViewItem {
  return {
    scope: '',
    name: resource.github ? resource.github.organization : resource.hostname,
    SecondaryIcon: GitHubIcon,
    primaryIconName: 'git',
    ActionButton: ui.ActionButton,
    labels: resource.labels,
    cardViewProps: {
      primaryDesc: 'GitHub Organization',
    },
    listViewProps: {
      resourceType: 'GitHub Organization',
    },
    requiresRequest: resource.requiresRequest,
  };
}

function formatNodeSubKind(subKind: NodeSubKind): string {
  switch (subKind) {
    case 'openssh-ec2-ice':
    case 'openssh':
      return 'OpenSSH Server';

    default:
      return 'SSH Server';
  }
}

export function getDatabaseIconName(protocol: DbProtocol): ResourceIconName {
  switch (protocol) {
    case 'postgres':
      return 'postgres';
    case 'mysql':
      return 'mysqllarge';
    case 'mongodb':
      return 'mongo';
    case 'cockroachdb':
      return 'cockroach';
    case 'snowflake':
      return 'snowflake';
    case 'dynamodb':
      return 'dynamo';
    default:
      return 'database';
  }
}

export function mapResourceToViewItem({
  resource,
  ui,
}: SharedUnifiedResource): UnifiedResourceViewItem {
  const item = mapResourceToViewItemWithoutBadge({ resource, ui });
  return item && ui.Badge ? { ...item, Badge: ui.Badge } : item;
}

function mapResourceToViewItemWithoutBadge({
  resource,
  ui,
}: SharedUnifiedResource) {
  switch (resource.kind) {
    case 'node':
      return makeUnifiedResourceViewItemNode(resource, ui);
    case 'db':
      return makeUnifiedResourceViewItemDatabase(resource, ui);
    case 'kube_cluster':
      return makeUnifiedResourceViewItemKube(resource, ui);
    case 'app':
      return makeUnifiedResourceViewItemApp(resource, ui);
    case 'windows_desktop':
      return makeUnifiedResourceViewItemDesktop(resource, ui);
    case 'linux_desktop':
      return makeUnifiedResourceViewItemLinuxDesktop(resource, ui);
    case 'user_group':
      return makeUnifiedResourceViewItemUserGroup(resource, ui);
    case 'git_server':
      return makeUnifiedResourceViewItemGitServer(resource, ui);
  }
}
