/*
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

// Package oidcoss is a minimal OIDC connector for the open source build
// (authorization code flow + PKCE, id_token verified with go-oidc).
// It implements auth.OIDCService, modelled on the GitHub connector.
package oidcoss

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"log/slog"
	"net/url"
	"slices"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"github.com/gravitational/trace"
	"golang.org/x/oauth2"

	"github.com/gravitational/teleport"
	"github.com/gravitational/teleport/api/constants"
	apidefaults "github.com/gravitational/teleport/api/defaults"
	"github.com/gravitational/teleport/api/types"
	apievents "github.com/gravitational/teleport/api/types/events"
	"github.com/gravitational/teleport/api/utils/keys/hardwarekey"
	"github.com/gravitational/teleport/lib/auth"
	"github.com/gravitational/teleport/lib/auth/authclient"
	"github.com/gravitational/teleport/lib/authz"
	"github.com/gravitational/teleport/lib/client/sso"
	"github.com/gravitational/teleport/lib/defaults"
	"github.com/gravitational/teleport/lib/events"
	"github.com/gravitational/teleport/lib/loginrule"
	"github.com/gravitational/teleport/lib/services"
	"github.com/gravitational/teleport/lib/utils"
)

// Service implements auth.OIDCService.
type Service struct {
	a *auth.Server
}

// New returns an OIDC service bound to the auth server.
func New(a *auth.Server) *Service {
	return &Service{a: a}
}

// nonce is derived from the PKCE verifier, which never leaves the auth
// server (only its S256 hash is sent), so it is unguessable and bound to the
// stored request without a new field in OIDCAuthRequest.
func nonce(verifier string) string {
	sum := sha256.Sum256([]byte("teleport-oidc-nonce:" + verifier))
	return hex.EncodeToString(sum[:])
}

func (s *Service) oauth2Config(ctx context.Context, conn types.OIDCConnector, proxyAddr string) (*oidc.Provider, *oauth2.Config, error) {
	provider, err := oidc.NewProvider(ctx, conn.GetIssuerURL())
	if err != nil {
		return nil, nil, trace.Wrap(err, "OIDC discovery failed for %q", conn.GetIssuerURL())
	}
	redirectURL, err := services.GetRedirectURL(conn, proxyAddr)
	if err != nil {
		return nil, nil, trace.Wrap(err)
	}
	scopes := []string{oidc.ScopeOpenID}
	for _, sc := range conn.GetScope() {
		if !slices.Contains(scopes, sc) {
			scopes = append(scopes, sc)
		}
	}
	return provider, &oauth2.Config{
		ClientID:     conn.GetClientID(),
		ClientSecret: conn.GetClientSecret(),
		Endpoint:     provider.Endpoint(),
		RedirectURL:  redirectURL,
		Scopes:       scopes,
	}, nil
}

// CreateOIDCAuthRequest stores the request and returns the IdP redirect URL.
func (s *Service) CreateOIDCAuthRequest(ctx context.Context, req types.OIDCAuthRequest) (*types.OIDCAuthRequest, error) {
	conn, err := s.a.GetOIDCConnector(ctx, req.ConnectorID, true)
	if err != nil {
		return nil, trace.Wrap(err)
	}
	// Same rule as GitHub: browser (web session) requests come from the
	// proxy; console requests must redirect to an allowed client URL.
	if !req.CreateWebSession {
		if err := sso.ValidateClientRedirect(req.ClientRedirectURL, sso.CeremonyTypeLogin, conn.GetClientRedirectSettings()); err != nil {
			return nil, trace.Wrap(err, auth.InvalidClientRedirectErrorMessage)
		}
	}
	_, cfg, err := s.oauth2Config(ctx, conn, req.ProxyAddress)
	if err != nil {
		return nil, trace.Wrap(err)
	}
	if req.StateToken, err = utils.CryptoRandomHex(defaults.TokenLenBytes); err != nil {
		return nil, trace.Wrap(err)
	}
	req.PkceVerifier = oauth2.GenerateVerifier()
	opts := []oauth2.AuthCodeOption{oidc.Nonce(nonce(req.PkceVerifier)), oauth2.S256ChallengeOption(req.PkceVerifier)}
	if p := conn.GetPrompt(); p != "" {
		opts = append(opts, oauth2.SetAuthURLParam("prompt", p))
	}
	if req.LoginHint != "" {
		opts = append(opts, oauth2.SetAuthURLParam("login_hint", req.LoginHint))
	}
	req.RedirectURL = cfg.AuthCodeURL(req.StateToken, opts...)
	if err := s.a.Services.CreateOIDCAuthRequest(ctx, req, defaults.OIDCAuthRequestTTL); err != nil {
		return nil, trace.Wrap(err)
	}
	return &req, nil
}

// CreateOIDCAuthRequestForMFA is not supported in this build.
func (s *Service) CreateOIDCAuthRequestForMFA(ctx context.Context, req types.OIDCAuthRequest) (*types.OIDCAuthRequest, error) {
	return nil, trace.NotImplemented("OIDC MFA is not supported by the OSS OIDC connector")
}

// ValidateOIDCAuthCallback validates the IdP callback and issues a session or certs.
func (s *Service) ValidateOIDCAuthCallback(ctx context.Context, q url.Values) (*authclient.OIDCAuthResponse, error) {
	event := &apievents.UserLogin{
		Metadata:           apievents.Metadata{Type: events.UserLoginEvent},
		Method:             events.LoginMethodOIDC,
		ConnectionMetadata: authz.ConnectionMetadata(ctx),
	}
	resp, err := s.validate(ctx, q)
	if err != nil {
		event.Code = events.UserSSOLoginFailureCode
		event.Status.Success = false
		event.Status.Error = trace.Unwrap(err).Error()
		event.Status.UserMessage = err.Error()
	} else {
		event.Code = events.UserSSOLoginCode
		event.Status.Success = true
		event.User = resp.Username
	}
	if eerr := s.a.EmitAuditEvent(ctx, event); eerr != nil {
		slog.WarnContext(ctx, "Failed to emit OIDC login event", "error", eerr)
	}
	return resp, trace.Wrap(err)
}

func (s *Service) validate(ctx context.Context, q url.Values) (*authclient.OIDCAuthResponse, error) {
	if e := q.Get("error"); e != "" {
		return nil, trace.AccessDenied("IdP returned error: %v [%v]", q.Get("error_description"), e)
	}
	code, state := q.Get("code"), q.Get("state")
	if code == "" || state == "" {
		return nil, trace.BadParameter("missing code or state")
	}
	req, err := s.a.Services.GetOIDCAuthRequest(ctx, state)
	if err != nil {
		return nil, trace.Wrap(err, "Failed to get OIDC auth request.")
	}
	conn, err := s.a.GetOIDCConnector(ctx, req.ConnectorID, true)
	if err != nil {
		return nil, trace.Wrap(err)
	}
	provider, cfg, err := s.oauth2Config(ctx, conn, req.ProxyAddress)
	if err != nil {
		return nil, trace.Wrap(err)
	}
	tok, err := cfg.Exchange(ctx, code, oauth2.VerifierOption(req.PkceVerifier))
	if err != nil {
		return nil, trace.AccessDenied("code exchange failed: %v", err)
	}
	rawID, ok := tok.Extra("id_token").(string)
	if !ok || rawID == "" {
		return nil, trace.AccessDenied("IdP did not return an id_token")
	}
	// Verify signature (JWKS from discovery), issuer, audience and expiry.
	idTok, err := provider.Verifier(&oidc.Config{ClientID: conn.GetClientID()}).Verify(ctx, rawID)
	if err != nil {
		return nil, trace.AccessDenied("id_token verification failed: %v", err)
	}
	if idTok.Nonce != nonce(req.PkceVerifier) {
		return nil, trace.AccessDenied("id_token nonce mismatch")
	}
	var claims map[string]any
	if err := idTok.Claims(&claims); err != nil {
		return nil, trace.Wrap(err)
	}

	usernameClaim := conn.GetUsernameClaim()
	if usernameClaim == "" {
		usernameClaim = "email"
	}
	traits := claimsToTraits(claims)
	username := ""
	if v := traits[usernameClaim]; len(v) == 1 {
		username = v[0]
	}
	if username == "" {
		return nil, trace.AccessDenied("claim %q missing in id_token", usernameClaim)
	}
	_, roles := services.TraitsToRoles(conn.GetTraitMappings(), traits)
	if len(roles) == 0 {
		return nil, trace.AccessDenied("user %q matches no claims_to_roles mapping", username)
	}
	traits[constants.TraitLogins] = []string{username}

	out, err := s.a.GetLoginRuleEvaluator().Evaluate(ctx, &loginrule.EvaluationInput{Traits: traits})
	if err != nil {
		return nil, trace.Wrap(err)
	}
	traits = out.Traits

	roleSet, err := services.FetchRolesWithContext(roles, s.a, services.RoleTemplateContext{Username: username, Traits: traits})
	if err != nil {
		return nil, trace.Wrap(err)
	}
	maxTTL := roleSet.AdjustSessionTTL(apidefaults.MaxCertDuration)
	ttl := utils.MinTTL(maxTTL, req.CertTTL)

	ident := types.ExternalIdentity{ConnectorID: conn.GetName(), Username: username, UserID: idTok.Subject}
	user, err := s.upsertUser(ctx, conn.GetName(), ident, roles, traits, ttl, maxTTL)
	if err != nil {
		return nil, trace.Wrap(err)
	}
	if err := s.a.CallLoginHooks(ctx, user); err != nil {
		return nil, trace.Wrap(err)
	}
	userState, err := s.a.GetUserOrLoginState(ctx, user.GetName())
	if err != nil {
		return nil, trace.Wrap(err)
	}
	return s.makeResponse(ctx, req, userState, ident, ttl)
}

// protocolClaims are token mechanics, not user attributes; they are not copied
// into traits (and so not into certificates or app JWTs).
var protocolClaims = []string{"iss", "aud", "exp", "iat", "nbf", "jti", "nonce", "at_hash", "c_hash",
	"auth_time", "azp", "acr", "amr", "sid", "session_state", "typ"}

// claimsToTraits flattens id_token claims into string-list traits, like
// the enterprise connector does (non-string scalars are formatted).
func claimsToTraits(claims map[string]any) map[string][]string {
	traits := map[string][]string{}
	for k, v := range claims {
		if slices.Contains(protocolClaims, k) {
			continue
		}
		switch x := v.(type) {
		case string:
			traits[k] = []string{x}
		case []any:
			for _, e := range x {
				if s, ok := e.(string); ok {
					traits[k] = append(traits[k], s)
				}
			}
		case bool, float64:
			traits[k] = []string{fmt.Sprint(x)}
		}
	}
	return traits
}

func (s *Service) upsertUser(ctx context.Context, connName string, ident types.ExternalIdentity, roles []string, traits map[string][]string, ttl, maxTTL time.Duration) (types.User, error) {
	now := s.a.GetClock().Now().UTC()
	expires := now.Add(ttl)
	user := &types.UserV2{
		Kind:    types.KindUser,
		Version: types.V2,
		Metadata: types.Metadata{
			Name:      ident.Username,
			Namespace: apidefaults.Namespace,
			Expires:   &expires,
		},
		Spec: types.UserSpecV2{
			Roles:          roles,
			Traits:         traits,
			OIDCIdentities: []types.ExternalIdentity{ident},
			CreatedBy: types.CreatedBy{
				User: types.UserRef{Name: teleport.UserSystem},
				Time: now,
				Connector: &types.ConnectorRef{
					Type:     constants.OIDC,
					ID:       connName,
					Identity: ident.Username,
				},
			},
		},
	}
	existing, err := s.a.Services.GetUser(ctx, ident.Username, false)
	if err != nil && !trace.IsNotFound(err) {
		return nil, trace.Wrap(err)
	}
	if existing != nil {
		if !user.GetCreatedBy().Connector.IsSameProvider(existing.GetCreatedBy().Connector) {
			return nil, trace.AlreadyExists("local user %q already exists and is not an OIDC user", existing.GetName())
		}
		user.SetExpiry(auth.SSOUserExpiry(existing.Expiry(), now, ttl, maxTTL))
		user.SetRevision(existing.GetRevision())
		_, err = s.a.UpdateUser(ctx, user)
	} else {
		_, err = s.a.CreateUser(ctx, user)
	}
	return user, trace.Wrap(err)
}

func (s *Service) makeResponse(ctx context.Context, req *types.OIDCAuthRequest, userState services.UserState, ident types.ExternalIdentity, ttl time.Duration) (*authclient.OIDCAuthResponse, error) {
	resp := &authclient.OIDCAuthResponse{
		Req: authclient.OIDCAuthRequest{
			ConnectorID:       req.ConnectorID,
			SSHPubKey:         req.SshPublicKey,
			TLSPubKey:         req.TlsPublicKey,
			CSRFToken:         req.CSRFToken,
			CreateWebSession:  req.CreateWebSession,
			ClientRedirectURL: req.ClientRedirectURL,
		},
		Identity: ident,
		Username: userState.GetName(),
	}
	if req.CreateWebSession {
		session, err := s.a.CreateWebSessionFromReq(ctx, auth.NewWebSessionRequest{
			User:                 userState.GetName(),
			Roles:                userState.GetRoles(),
			Traits:               userState.GetTraits(),
			SessionTTL:           ttl,
			LoginTime:            s.a.GetClock().Now().UTC(),
			LoginIP:              req.ClientLoginIP,
			LoginUserAgent:       req.ClientUserAgent,
			AttestWebSession:     true,
			CreateDeviceWebToken: true,
			Scope:                req.Scope,
		})
		if err != nil {
			return nil, trace.Wrap(err, "Failed to create web session.")
		}
		resp.Session = session
	}
	if len(req.SshPublicKey) != 0 || len(req.TlsPublicKey) != 0 {
		sshCert, tlsCert, err := s.a.CreateSessionCerts(ctx, &auth.SessionCertsRequest{
			UserState:               userState,
			SessionTTL:              ttl,
			SSHPubKey:               req.SshPublicKey,
			TLSPubKey:               req.TlsPublicKey,
			SSHAttestationStatement: hardwarekey.AttestationStatementFromProto(req.SshAttestationStatement),
			TLSAttestationStatement: hardwarekey.AttestationStatementFromProto(req.TlsAttestationStatement),
			Compatibility:           req.Compatibility,
			RouteToCluster:          req.RouteToCluster,
			KubernetesCluster:       req.KubernetesCluster,
			LoginIP:                 req.ClientLoginIP,
			Scope:                   req.Scope,
		})
		if err != nil {
			return nil, trace.Wrap(err, "Failed to create session certificate.")
		}
		resp.Cert, resp.TLSCert = sshCert, tlsCert
		clusterName, err := s.a.GetClusterName(ctx)
		if err != nil {
			return nil, trace.Wrap(err)
		}
		ca, err := s.a.GetCertAuthority(ctx, types.CertAuthID{Type: types.HostCA, DomainName: clusterName.GetClusterName()}, false)
		if err != nil {
			return nil, trace.Wrap(err)
		}
		resp.HostSigners = append(resp.HostSigners, ca)
	}
	if o, err := s.a.ClientOptionsForLogin(userState); err == nil {
		resp.ClientOptions = o
	}
	return resp, nil
}
