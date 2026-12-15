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

import { render, screen } from 'design/utils/testing';

import { OnboardFooter } from './OnboardFooter';

test('renders Bastion AGPL notice and source links', () => {
  render(<OnboardFooter />);

  expect(
    screen.getByText(/Bastion \(based on Teleport\) · AGPL-3\.0 · No Warranty/i)
  ).toBeInTheDocument();
  expect(
    screen.getByRole('link', { name: /Source Code/i })
  ).toHaveAttribute('href', 'https://github.com/YangLongPH/bastion');
  expect(screen.getByRole('link', { name: /License/i })).toHaveAttribute(
    'href',
    'https://github.com/YangLongPH/bastion/blob/main/LICENSE'
  );
});
