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

import { useState } from 'react';

import { ButtonLink, Flex } from 'design';
import { Cross } from 'design/Icon';
import { LabelButtonWithIcon } from 'design/Label/LabelButtonWithIcon';
import { MultiselectMenu } from 'shared/components/Controls/MultiselectMenu';

import {
  compareFilterLabels,
  encodeFilterLabel,
  FilterLabel,
  removeFilterLabel,
} from './labelFilter';

const shownKeysStorageKey = 'grv_unified_resources_label_filter_keys';
const defaultShownKeys: string[] = [];

function loadShownKeys(): string[] {
  try {
    const v = JSON.parse(localStorage.getItem(shownKeysStorageKey));
    if (Array.isArray(v) && v.every(k => typeof k === 'string')) {
      return v;
    }
  } catch {
    // Storage unavailable or invalid; fall back to the defaults.
  }
  return defaultShownKeys;
}

function saveShownKeys(keys: string[]) {
  try {
    localStorage.setItem(shownKeysStorageKey, JSON.stringify(keys));
  } catch {
    // Storage unavailable; the choice just isn't remembered.
  }
}

/**
 * LabelFilters shows one filter menu per label key (e.g. "env" lists only
 * prod, uat). A "Label filters" menu picks which keys get a menu; the choice
 * is remembered in the browser. Keys of already selected labels are always
 * shown so they can be changed.
 */
export function LabelFilters({
  availableLabels,
  selected,
  onChange,
}: {
  availableLabels: FilterLabel[];
  selected: FilterLabel[];
  onChange(labels: FilterLabel[]): void;
}) {
  const [shownKeys, setShownKeys] = useState(loadShownKeys);

  const valuesByKey = new Map<string, Set<string>>();
  for (const { name, value } of [...availableLabels, ...selected]) {
    const values = valuesByKey.get(name) ?? new Set<string>();
    values.add(value);
    valuesByKey.set(name, values);
  }
  const allKeys = [...valuesByKey.keys()].sort((a, b) => a.localeCompare(b));
  const keys = allKeys.filter(
    k => shownKeys.includes(k) || selected.some(l => l.name === k)
  );

  function changeShownKeys(next: string[]) {
    setShownKeys(next);
    saveShownKeys(next);
    // Hiding a key also drops its selected values.
    const kept = selected.filter(l => next.includes(l.name));
    if (kept.length !== selected.length) {
      onChange(kept);
    }
  }

  function changeKeyValues(key: string, values: string[]) {
    onChange([
      ...selected.filter(l => l.name !== key),
      ...values.map(value => ({ name: key, value })),
    ]);
  }

  return (
    <>
      <MultiselectMenu
        options={allKeys.map(k => ({ value: k, label: k }))}
        selected={keys}
        onChange={changeShownKeys}
        label="Label filters"
        tooltip="Choose which labels to filter by"
        showSelectControls={false}
        showIndicator={false}
      />
      {keys.map(key => (
        <MultiselectMenu
          key={key}
          options={[...valuesByKey.get(key)]
            .map(value => ({ name: key, value }))
            .sort(compareFilterLabels)
            .map(l => ({ value: l.value, label: l.value }))}
          selected={selected.filter(l => l.name === key).map(l => l.value)}
          onChange={values => changeKeyValues(key, values)}
          label={key}
          tooltip={`Filter by label ${key}. Several values are combined with OR.`}
          showSelectControls={false}
          buffered
        />
      ))}
    </>
  );
}

/** SelectedLabelChips shows the selected label filters as removable chips. */
export function SelectedLabelChips({
  labels,
  onChange,
}: {
  labels: FilterLabel[];
  onChange(labels: FilterLabel[]): void;
}) {
  if (!labels?.length) {
    return null;
  }

  return (
    <Flex
      gap={1}
      mb={2}
      flexWrap="wrap"
      alignItems="center"
      data-testid="selected-label-chips"
    >
      {labels.map(label => {
        const text = `${label.name}: ${label.value}`;
        return (
          <LabelButtonWithIcon
            key={encodeFilterLabel(label)}
            kind="outline-primary"
            title={`Remove filter ${text}`}
            IconRight={Cross}
            withHoverState
            onClick={() => onChange(removeFilterLabel(labels, label))}
            css={`
              cursor: pointer;
              height: 20px;
              line-height: 19px;
            `}
          >
            {text}
          </LabelButtonWithIcon>
        );
      })}
      {labels.length > 1 && (
        <ButtonLink
          size="small"
          onClick={() => onChange([])}
          css={`
            min-height: 0;
            height: 20px;
          `}
        >
          Clear labels
        </ButtonLink>
      )}
    </Flex>
  );
}
