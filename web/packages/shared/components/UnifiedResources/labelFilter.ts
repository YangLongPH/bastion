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

export type FilterLabel = {
  name: string;
  value: string;
};

/**
 * Label keys that are never offered in the label filter picker: system labels
 * and per-host labels that would only ever match a single resource.
 */
const hiddenLabelKeyPrefixes = ['teleport.dev/', 'teleport.internal/'];
const hiddenLabelKeys = new Set(['host']);

export function isHiddenFilterLabelKey(name: string): boolean {
  return (
    hiddenLabelKeys.has(name) ||
    hiddenLabelKeyPrefixes.some(prefix => name.startsWith(prefix))
  );
}

/**
 * Encodes a label as a single value used in URL query params and as an option
 * value in the picker. Label keys cannot contain "=", so splitting on the first
 * "=" is unambiguous even if the value contains it.
 */
export function encodeFilterLabel(label: FilterLabel): string {
  return `${label.name}=${label.value}`;
}

export function decodeFilterLabel(encoded: string): FilterLabel | undefined {
  const i = encoded.indexOf('=');
  if (i <= 0) {
    return undefined;
  }
  return { name: encoded.slice(0, i), value: encoded.slice(i + 1) };
}

export function isSameFilterLabel(a: FilterLabel, b: FilterLabel): boolean {
  return a.name === b.name && a.value === b.value;
}

/** Returns labels with `label` appended, unless it is already present. */
export function addFilterLabel(
  labels: FilterLabel[] | undefined,
  label: FilterLabel
): FilterLabel[] {
  const current = labels ?? [];
  if (current.some(l => isSameFilterLabel(l, label))) {
    return current;
  }
  return [...current, { name: label.name, value: label.value }];
}

export function removeFilterLabel(
  labels: FilterLabel[] | undefined,
  label: FilterLabel
): FilterLabel[] {
  return (labels ?? []).filter(l => !isSameFilterLabel(l, label));
}

function quotePredicateString(s: string): string {
  return `"${s.replace(/\\/g, '\\\\').replace(/"/g, '\\"')}"`;
}

/**
 * Builds a predicate expression for the selected labels. Values of the same key
 * are OR'ed, different keys are AND'ed, e.g.
 * (labels["env"] == "prod") && (labels["gen"] == "v1" || labels["gen"] == "v2")
 */
export function buildLabelsPredicateExpression(
  labels: FilterLabel[] | undefined
): string {
  const byKey = new Map<string, string[]>();
  for (const { name, value } of labels ?? []) {
    const values = byKey.get(name) ?? [];
    if (!values.includes(value)) {
      values.push(value);
    }
    byKey.set(name, values);
  }

  return [...byKey.entries()]
    .map(
      ([name, values]) =>
        '(' +
        values
          .map(
            value =>
              `labels[${quotePredicateString(name)}] == ${quotePredicateString(value)}`
          )
          .join(' || ') +
        ')'
    )
    .join(' && ');
}

/** Joins non-empty predicate expressions with &&. */
export function joinPredicateExpressions(
  ...expressions: (string | undefined | null)[]
): string {
  const parts = expressions.filter(Boolean);
  if (parts.length <= 1) {
    return parts[0] ?? '';
  }
  return parts.map(p => `(${p})`).join(' && ');
}

/**
 * Collects the distinct, filterable label pairs of the given resources,
 * sorted by key and then by value.
 */
export function collectFilterLabels(
  resources: { labels?: FilterLabel[] }[]
): FilterLabel[] {
  const seen = new Set<string>();
  const labels: FilterLabel[] = [];
  for (const resource of resources) {
    for (const { name, value } of resource.labels ?? []) {
      if (isHiddenFilterLabelKey(name)) {
        continue;
      }
      const encoded = encodeFilterLabel({ name, value });
      if (!seen.has(encoded)) {
        seen.add(encoded);
        labels.push({ name, value });
      }
    }
  }
  return labels.sort(compareFilterLabels);
}

export function compareFilterLabels(a: FilterLabel, b: FilterLabel): number {
  return (
    a.name.localeCompare(b.name) ||
    a.value.localeCompare(b.value, undefined, { numeric: true })
  );
}
