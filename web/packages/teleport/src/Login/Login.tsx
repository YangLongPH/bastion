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

import styled from 'styled-components';

import { Box, Flex, Link, Text } from 'design';

import FormLogin from 'teleport/components/FormLogin';
import { LogoHero } from 'teleport/components/LogoHero';

import Motd from './Motd';
import useLogin, { State } from './useLogin';

export function Login() {
  const state = useLogin();
  return <LoginComponent {...state} />;
}

export function LoginComponent({
  attempt,
  onLogin,
  onLoginWithWebauthn,
  onLoginWithSso,
  authProviders,
  auth2faType,
  checkingValidSession,
  preferredMfaType,
  isLocalAuthEnabled,
  clearAttempt,
  isPasswordlessEnabled,
  primaryAuthType,
  motd,
  showMotd,
  acknowledgeMotd,
  scope,
}: State) {
  // while we are checking if a session is valid, we don't return anything
  // to prevent flickering. The check only happens for a frame or two so
  // we avoid rendering a loader/indicator since that will flicker as well
  if (checkingValidSession) {
    return null;
  }

  return (
    <>
      <div>
        <Box pt={3}>
          <LogoHero />
        </Box>
      </div>
      {showMotd ? (
        <Motd message={motd} onClick={acknowledgeMotd} />
      ) : (
        <FormLogin
          title={'Sign in to Bastion'}
          authProviders={authProviders}
          auth2faType={auth2faType}
          preferredMfaType={preferredMfaType}
          isLocalAuthEnabled={isLocalAuthEnabled}
          onLoginWithSso={onLoginWithSso}
          onLoginWithWebauthn={onLoginWithWebauthn}
          onLogin={onLogin}
          attempt={attempt}
          clearAttempt={clearAttempt}
          isPasswordlessEnabled={isPasswordlessEnabled}
          primaryAuthType={primaryAuthType}
          scope={scope}
        />
      )}
      <Footer>
        <Text>Bastion (based on Teleport) · No Warranty</Text>
        <FooterLink
          as="a"
          href="https://github.com/YangLongPH/bastion"
          target="_blank"
          rel="noreferrer"
        >
          Source Code
        </FooterLink>
        <FooterLink
          as="a"
          href="https://github.com/YangLongPH/bastion/blob/main/LICENSE"
          target="_blank"
          rel="noreferrer"
        >
          AGPL-3.0 License
        </FooterLink>
      </Footer>
    </>
  );
}

const FooterLink = styled(Link)`
  color: ${props => props.theme.colors.text.main};
  text-decoration: none;
`;

const Footer = styled(Flex)`
  width: 100%;
  position: absolute;
  bottom: 24px;
  gap: 24px;
  justify-content: center;
  flex-wrap: wrap;
`;
