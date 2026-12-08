package alerts

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// OAuth 2.0 des alertes par e-mail (G-307, demande de l'utilisateur du 29 nov. 2026 : « je veux
// pouvoir choisir PLAIN, LOGIN, XOAUTH2, OAUTHBEARER » ; jeton de rafraîchissement retenu) :
// avant chaque passage d'envoi, le panneau échange le jeton de rafraîchissement enregistré
// contre un jeton d'accès (grant_type=refresh_token, RFC 6749 §6) auprès de l'adresse du jeton
// du fournisseur. Le jeton d'accès n'est jamais enregistré ; un nouveau jeton de
// rafraîchissement rendu par le fournisseur (Microsoft les renouvelle) remplace l'ancien.

// Adresses du jeton des fournisseurs courants, proposées dans le formulaire.
const (
	GoogleTokenURL    = "https://oauth2.googleapis.com/token"
	MicrosoftTokenURL = "https://login.microsoftonline.com/common/oauth2/v2.0/token"
)

// Bornes des réglages OAuth.
const (
	maxOAuthField    = 4096    // ID client, secret, jeton de rafraîchissement, portée
	maxTokenResponse = 1 << 16 // corps de la réponse du fournisseur
)

// OAuthClient demande les jetons d'accès. Même client que le webhook : HTTPS, aucune adresse
// privée, de bouclage ou réservée (contrôlée après résolution), aucune redirection suivie,
// aucun mandataire.
type OAuthClient struct {
	// AllowInsecureLocalhost : http:// et bouclage acceptés (essais seulement).
	AllowInsecureLocalhost bool
	// TLSConfig : configuration TLS du client (nil : racines du système) ; essais.
	TLSConfig *tls.Config
	// Timeout : durée maximale d'une demande (0 : WebhookTimeout).
	Timeout time.Duration
}

// OAuthRequest : demande d'un jeton d'accès.
type OAuthRequest struct {
	TokenURL, ClientID, ClientSecret, RefreshToken, Scope string
}

// tokenResponse : réponse du fournisseur (succès ou erreur, RFC 6749 §5.1 et §5.2).
type tokenResponse struct {
	AccessToken      string `json:"access_token"`
	RefreshToken     string `json:"refresh_token"`
	Error            string `json:"error"`
	ErrorDescription string `json:"error_description"`
}

// Refresh rend un jeton d'accès et, s'il en rend un autre, le nouveau jeton de
// rafraîchissement. Aucun secret n'apparaît dans les erreurs.
func (o *OAuthClient) Refresh(ctx context.Context, r OAuthRequest) (access, newRefresh string, err error) {
	if err := ValidateWebhookURL(r.TokenURL, o.AllowInsecureLocalhost); err != nil {
		return "", "", errors.New("oauth: invalid token URL")
	}
	form := url.Values{"grant_type": {"refresh_token"}, "refresh_token": {r.RefreshToken}, "client_id": {r.ClientID}}
	if r.ClientSecret != "" {
		form.Set("client_secret", r.ClientSecret)
	}
	if r.Scope != "" {
		form.Set("scope", r.Scope)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, r.TokenURL, strings.NewReader(form.Encode()))
	if err != nil {
		return "", "", errors.New("oauth: invalid token URL")
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	client := (&WebhookSender{AllowInsecureLocalhost: o.AllowInsecureLocalhost, TLSConfig: o.TLSConfig, Timeout: o.Timeout}).client()
	resp, err := client.Do(req)
	if err != nil {
		return "", "", fmt.Errorf("oauth: token request failed: %s", trimForLog(redactURLError(err)))
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxTokenResponse))
	if err != nil {
		return "", "", fmt.Errorf("oauth: token request failed: %w", err)
	}
	var tr tokenResponse
	_ = json.Unmarshal(body, &tr)
	if resp.StatusCode != http.StatusOK || tr.AccessToken == "" {
		reason := tr.Error
		if tr.ErrorDescription != "" {
			reason += ": " + tr.ErrorDescription
		}
		if reason == "" {
			reason = "no access token in the answer"
		}
		return "", "", fmt.Errorf("oauth: the provider refused the refresh token (HTTP %d, %s)", resp.StatusCode, trimForLog(cleanHeader(reason, 300)))
	}
	if tr.RefreshToken == r.RefreshToken {
		tr.RefreshToken = ""
	}
	return tr.AccessToken, tr.RefreshToken, nil
}

// redactURLError : erreur d'une requête sans l'adresse complète (net/http la répète dans
// *url.Error) : seule la cause reste.
func redactURLError(err error) string {
	var ue *url.Error
	if errors.As(err, &ue) {
		return ue.Err.Error()
	}
	return err.Error()
}

// IsOAuth : mécanisme à jeton OAuth.
func IsOAuth(mech string) bool { return mech == AuthXOAuth2 || mech == AuthOAuthBearer }

// saveOAuth contrôle et prépare les réglages OAuth de sm (mécanisme XOAUTH2 ou OAUTHBEARER) ;
// pour les autres mécanismes, ils sont retirés. Secret client et jeton de rafraîchissement
// laissés vides : valeurs enregistrées gardées tant que l'adresse du jeton, l'ID client et le
// compte ne changent pas (le secret client peut rester vide : client public).
func (s *Service) saveOAuth(sm *SMTPSettings, cur SMTPSettings, in Input, allowInsecureLocalhost bool) ([]string, error) {
	if !IsOAuth(sm.Auth) {
		return nil, nil
	}
	var msgs []string
	sm.OAuthTokenURL = strings.TrimSpace(in.SMTPOAuthTokenURL)
	sm.OAuthClientID = strings.TrimSpace(in.SMTPOAuthClientID)
	sm.OAuthScope = strings.Join(strings.Fields(in.SMTPOAuthScope), " ")
	if sm.User == "" {
		msgs = append(msgs, "Enter the SMTP user name (the e-mail account) for XOAUTH2 and OAUTHBEARER.")
	}
	if sm.OAuthTokenURL == "" {
		msgs = append(msgs, "Enter the OAuth token URL.")
	} else if err := ValidateWebhookURL(sm.OAuthTokenURL, allowInsecureLocalhost); err != nil {
		msgs = append(msgs, "The OAuth token URL must be an HTTPS address of the provider (no private or loopback address).")
	}
	if sm.OAuthClientID == "" || len(sm.OAuthClientID) > maxOAuthField || strings.ContainsAny(sm.OAuthClientID, "\r\n\x00") {
		msgs = append(msgs, "Enter the OAuth client ID.")
	}
	if len(sm.OAuthScope) > maxOAuthField || strings.ContainsAny(sm.OAuthScope, "\x00") {
		msgs = append(msgs, "The OAuth scope is invalid.")
	}
	same := cur.OAuthTokenURL == sm.OAuthTokenURL && cur.OAuthClientID == sm.OAuthClientID && cur.User == sm.User
	keep := func(value, curEnc, label string, required bool) (string, error) {
		switch {
		case value != "":
			if len(value) > maxOAuthField || strings.ContainsAny(value, "\r\n\x00") {
				msgs = append(msgs, "The OAuth "+label+" is invalid.")
				return "", nil
			}
			return s.Cipher.Encrypt(value)
		case curEnc != "" && same:
			return curEnc, nil
		case required:
			msgs = append(msgs, "Enter the OAuth "+label+".")
		}
		return "", nil
	}
	var err error
	if sm.OAuthClientSecretEnc, err = keep(strings.TrimSpace(in.SMTPOAuthClientSecret), cur.OAuthClientSecretEnc, "client secret", false); err != nil {
		return nil, err
	}
	if sm.OAuthRefreshTokenEnc, err = keep(strings.TrimSpace(in.SMTPOAuthRefreshToken), cur.OAuthRefreshTokenEnc, "refresh token", true); err != nil {
		return nil, err
	}
	return msgs, nil
}

// oauth renvoie le client OAuth (réglages par défaut si absent).
func (s *Service) oauth() *OAuthClient {
	if s.OAuth == nil {
		return &OAuthClient{}
	}
	return s.OAuth
}

// accessToken demande un jeton d'accès pour les réglages sm et enregistre le nouveau jeton de
// rafraîchissement si le fournisseur en rend un (seulement si les réglages n'ont pas changé
// entre-temps).
func (s *Service) accessToken(ctx context.Context, sm SMTPSettings) (string, error) {
	if sm.OAuthRefreshTokenEnc == "" {
		return "", errors.New("oauth: no refresh token saved")
	}
	refresh, err := decryptSecret(s.Cipher, sm.OAuthRefreshTokenEnc)
	if err != nil {
		return "", errors.New("oauth: stored refresh token cannot be decrypted")
	}
	var clientSecret string
	if sm.OAuthClientSecretEnc != "" {
		if clientSecret, err = decryptSecret(s.Cipher, sm.OAuthClientSecretEnc); err != nil {
			return "", errors.New("oauth: stored client secret cannot be decrypted")
		}
	}
	access, newRefresh, err := s.oauth().Refresh(ctx, OAuthRequest{TokenURL: sm.OAuthTokenURL, ClientID: sm.OAuthClientID,
		ClientSecret: clientSecret, RefreshToken: refresh, Scope: sm.OAuthScope})
	if err != nil {
		return "", err
	}
	if newRefresh != "" {
		if err := s.storeRefreshToken(ctx, sm.OAuthRefreshTokenEnc, newRefresh); err != nil {
			s.logger().Warn("nouveau jeton de rafraîchissement OAuth non enregistré", "erreur", err)
		}
	}
	return access, nil
}

// storeRefreshToken remplace le jeton de rafraîchissement enregistré, s'il est toujours oldEnc
// (un enregistrement du formulaire entre-temps l'emporte).
func (s *Service) storeRefreshToken(ctx context.Context, oldEnc, value string) error {
	enc, err := s.Cipher.Encrypt(value)
	if err != nil {
		return err
	}
	st, err := s.Load(ctx)
	if err != nil {
		return err
	}
	if st.SMTP.OAuthRefreshTokenEnc != oldEnc {
		return nil
	}
	st.SMTP.OAuthRefreshTokenEnc = enc
	b, err := json.Marshal(st)
	if err != nil {
		return err
	}
	_, err = s.DB.ExecContext(ctx, `UPDATE config SET value = ? WHERE "key" = ? AND value LIKE ?`, string(b), SettingsKey, "%"+oldEnc+"%")
	return err
}
