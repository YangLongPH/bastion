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

import {
  addFilterLabel,
  buildLabelsPredicateExpression,
  collectFilterLabels,
  decodeFilterLabel,
  encodeFilterLabel,
  joinPredicateExpressions,
  removeFilterLabel,
} from './labelFilter';

test('encodes and decodes labels', () => {
  expect(encodeFilterLabel({ name: 'env', value: 'prod' })).toBe('env=prod');
  expect(decodeFilterLabel('env=prod')).toEqual({ name: 'env', value: 'prod' });
  // Only the first "=" separates the key from the value.
  expect(decodeFilterLabel('a:b=c=d')).toEqual({ name: 'a:b', value: 'c=d' });
  expect(decodeFilterLabel('env=')).toEqual({ name: 'env', value: '' });
  expect(decodeFilterLabel('noequals')).toBeUndefined();
  expect(decodeFilterLabel('=prod')).toBeUndefined();
});

test('builds predicate: AND across keys, OR within a key', () => {
  expect(buildLabelsPredicateExpression(undefined)).toBe('');
  expect(buildLabelsPredicateExpression([])).toBe('');
  expect(
    buildLabelsPredicateExpression([
      { name: 'env', value: 'prod' },
      { name: 'gen', value: 'v1' },
      { name: 'gen', value: 'v2' },
      { name: 'gen', value: 'v1' },
    ])
  ).toBe(
    '(labels["env"] == "prod") && (labels["gen"] == "v1" || labels["gen"] == "v2")'
  );
});

test('escapes quotes and backslashes in predicate strings', () => {
  expect(buildLabelsPredicateExpression([{ name: 'k', value: 'a"b\\c' }])).toBe(
    '(labels["k"] == "a\\"b\\\\c")'
  );
});

test('joins predicate expressions', () => {
  expect(joinPredicateExpressions('', undefined, null)).toBe('');
  expect(joinPredicateExpressions('a == b', '')).toBe('a == b');
  expect(joinPredicateExpressions('a || b', 'c')).toBe('(a || b) && (c)');
});

test('adds and removes labels without duplicates', () => {
  const env = { name: 'env', value: 'prod' };
  const gen = { name: 'gen', value: 'v1' };
  expect(addFilterLabel(undefined, env)).toEqual([env]);
  expect(addFilterLabel([env], { ...env })).toEqual([env]);
  expect(addFilterLabel([env], gen)).toEqual([env, gen]);
  expect(removeFilterLabel([env, gen], { ...env })).toEqual([gen]);
  expect(removeFilterLabel(undefined, env)).toEqual([]);
});

test('collects distinct, sorted labels and hides system and host labels', () => {
  expect(
    collectFilterLabels([
      {
        labels: [
          { name: 'group', value: 'kafka' },
          { name: 'env', value: 'prod' },
          { name: 'host', value: '10.0.0.1' },
          { name: 'teleport.dev/origin', value: 'config-file' },
        ],
      },
      {
        labels: [
          { name: 'env', value: 'prod' },
          { name: 'env', value: 'uat' },
          { name: 'group', value: 'back' },
          { name: 'teleport.internal/foo', value: 'bar' },
        ],
      },
      { labels: undefined },
    ])
  ).toEqual([
    { name: 'env', value: 'prod' },
    { name: 'env', value: 'uat' },
    { name: 'group', value: 'back' },
    { name: 'group', value: 'kafka' },
  ]);
});
