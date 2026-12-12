package main

import (
	"context"
	"encoding/base64"
	"errors"
	"strconv"
	"strings"
	"time"

	"github.com/gotd/td/telegram/auth"
	"github.com/gotd/td/telegram/auth/qrlogin"
	"github.com/gotd/td/telegram/thumbnail"
	"github.com/gotd/td/tg"
	"github.com/gotd/td/tgerr"
)

// One attempt owns its context through all its steps, including 2FA. Only
// the worker with busy set may touch the non-concurrent auth.Session.
type loginAttempt struct {
	ctx    context.Context
	cancel context.CancelFunc
	phone  *auth.Session // nil for QR
	token  qrlogin.LoggedIn
	wait   string
	busy   bool
}

// Under s.mu. The UI starts a QR as it opens. A phone request switches
// away from it in one step; another login always requests a fresh QR.
func (s *shelf) beginLogin(ctx context.Context, r request) *loginAttempt {
	s.endLogin()
	a := &loginAttempt{wait: "qr"}
	if r.Op == "phone" {
		a.wait = "code"
		a.phone = auth.NewSession(s.client.Auth(), strings.TrimSpace(r.Phone), auth.SessionOptions{})
	} else {
		// Register before releasing mu. An old worker must never replace
		// the handler belonging to a new QR attempt.
		a.token = qrlogin.OnLoginToken(s.disp)
	}
	a.ctx, a.cancel = context.WithTimeout(ctx, loginWait)
	s.login = a
	context.AfterFunc(a.ctx, func() {
		s.mu.Lock()
		defer s.mu.Unlock()
		if s.login == a && errors.Is(a.ctx.Err(), context.DeadlineExceeded) {
			s.failLogin(a.expiryCode())
		}
	})
	return a
}

// Under s.mu. Start requests acknowledge immediately like QR; later inputs
// get the actual result so a typo can be corrected in the same session.
func (s *shelf) loginInput(ctx context.Context, r request) {
	a := s.login
	if r.Op == "login" || r.Op == "phone" {
		if r.Op == "phone" && strings.TrimSpace(r.Phone) == "" {
			s.out.reply(r.ID, "bad-phone")
			return
		}
		a = s.beginLogin(ctx, r)
		if r.Op == "phone" {
			// Hide the old QR on every Mac before acknowledging the request.
			s.out.send(map[string]any{"event": "requesting-code"})
		}
		s.out.reply(r.ID, "")
	} else {
		want := "code"
		if r.Op == "password" {
			want = "password"
		}
		switch {
		case a == nil || a.wait != want:
			s.out.reply(r.ID, "no-login")
			return
		case a.busy:
			s.out.reply(r.ID, "busy")
			return
		case r.Op == "code" && strings.TrimSpace(r.Code) == "":
			s.out.reply(r.ID, "bad-code")
			return
		case r.Op == "password" && r.Password == "":
			s.out.reply(r.ID, "wrong-password")
			return
		}
	}
	a.busy = true
	go func() {
		state, err := s.advance(a, r)
		s.finishLoginStep(a, r, state, err)
	}()
}

func (a *loginAttempt) expiryCode() string {
	if a.wait == "code" {
		return "code-expired"
	}
	return "cancelled"
}

func (s *shelf) advance(a *loginAttempt, r request) (auth.State, error) {
	ctx := a.ctx
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	switch r.Op {
	case "phone":
		return a.phone.Start(ctx)
	case "code":
		code := strings.TrimSpace(r.Code)
		if _, email := a.phone.State().(auth.WaitEmailCode); email {
			return a.phone.EmailCode(ctx, code)
		}
		return a.phone.Code(ctx, code)
	case "resend":
		if _, ok := a.phone.State().(auth.WaitCode); !ok {
			return nil, auth.ErrCannotResend
		}
		return a.phone.Resend(ctx, "")
	case "password":
		if a.phone != nil {
			return a.phone.Password(ctx, auth.PasswordHashFor([]byte(r.Password)))
		}
		v, err := s.client.Auth().Password(ctx, r.Password)
		return auth.Ready{Authorization: v}, err
	case "login":
		v, err := s.client.QR().Auth(ctx, a.token, func(_ context.Context, token qrlogin.Token) error {
			s.mu.Lock()
			defer s.mu.Unlock()
			if s.login != a || ctx.Err() != nil {
				return context.Canceled
			}
			s.out.send(map[string]any{"event": "qr", "url": token.URL(), "expires": token.Expires().Unix()})
			return nil
		})
		if tgerr.Is(err, "SESSION_PASSWORD_NEEDED") {
			var wait auth.WaitPassword
			if p, err := s.client.API().AccountGetPassword(ctx); err == nil {
				wait.Hint = p.Hint
			}
			return wait, nil
		}
		return auth.Ready{Authorization: v}, err
	}
	return nil, auth.ErrWrongState
}

// Check identity and publish under the same lock. In particular a late
// successful SRP check may neither clear nor sign in a newer attempt.
func (s *shelf) finishLoginStep(a *loginAttempt, r request, state auth.State, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	start := r.Op == "login" || r.Op == "phone"
	if s.login != a || a.ctx.Err() != nil {
		if !start {
			code := "cancelled"
			if errors.Is(a.ctx.Err(), context.DeadlineExceeded) {
				code = a.expiryCode()
			}
			s.out.reply(r.ID, code)
		}
		return
	}
	a.busy = false
	code := errCode(err)
	if err == nil {
		switch st := state.(type) {
		case auth.WaitCode:
			a.wait = "code"
			s.out.send(codeEvent(st))
		case auth.WaitEmailCode:
			a.wait = "code"
			s.out.send(map[string]any{"event": "code", "delivery": "email", "resend_at": 0})
		case auth.WaitPassword:
			a.wait = "password"
			s.out.send(map[string]any{"event": "password", "hint": st.Hint})
		case auth.Ready:
			u, ok := st.Authorization.GetUser().(*tg.User)
			if !ok || u == nil || u.ID <= 0 {
				code = "failed"
				break
			}
			s.endLogin()
			v := profile(u)
			v["event"] = "signed-in"
			s.out.send(v)
		case auth.WaitRegistration:
			code = "bad-phone" // Existing accounts only.
		default:
			// No payments, email setup or account changes here.
			code = "no-delivery"
		}
	}
	if code != "" && (start || err == nil || code == "code-expired" || code == "bad-phone" || code == "signed-out") {
		s.failLogin(code)
	}
	if !start {
		s.out.reply(r.ID, code)
	}
}

func (s *shelf) failLogin(code string) {
	s.endLogin()
	s.out.send(map[string]any{"event": "login-failed", "error": code})
}

func (s *shelf) endLogin() {
	s.epoch++
	if s.login != nil {
		s.login.cancel()
		s.login = nil
	}
}

func codeEvent(st auth.WaitCode) map[string]any {
	delivery := "other"
	switch st.Type.(type) {
	case *tg.AuthSentCodeTypeApp:
		delivery = "app"
	case *tg.AuthSentCodeTypeSMS, *tg.AuthSentCodeTypeSMSWord, *tg.AuthSentCodeTypeSMSPhrase, *tg.AuthSentCodeTypeFirebaseSMS:
		delivery = "sms"
	case *tg.AuthSentCodeTypeCall, *tg.AuthSentCodeTypeFlashCall, *tg.AuthSentCodeTypeMissedCall:
		delivery = "call"
	}
	var resend int64
	if st.NextType != nil {
		// Round up: Session.Resend rejects even a fraction of a second early.
		resend = max(time.Now().Unix(), st.ResendAfter.Add(time.Second-time.Nanosecond).Unix())
	}
	return map[string]any{"event": "code", "delivery": delivery, "resend_at": resend}
}

func profile(u *tg.User) map[string]any {
	username := strings.TrimPrefix(u.Username, "@")
	name := strings.TrimSpace(u.FirstName + " " + u.LastName)
	if name == "" && username != "" {
		name = "@" + username
	}
	phone := ""
	if digits := strings.TrimPrefix(u.Phone, "+"); len(digits) > 4 {
		phone = "+••••" + digits[len(digits)-4:]
	}
	v := map[string]any{"account": strconv.FormatInt(u.ID, 10), "name": name, "username": username, "phone": phone}
	// Telegram embeds a stripped thumbnail on the user. Do not download a
	// full photo or make authorization depend on an extra profile RPC.
	const limit = 6 * 1024
	if photo, ok := u.Photo.(*tg.UserProfilePhoto); ok && len(photo.StrippedThumb) > 3 && len(photo.StrippedThumb) <= limit {
		if data, err := thumbnail.Expand(photo.StrippedThumb); err == nil && base64.StdEncoding.EncodedLen(len(data)) <= limit {
			v["avatar"] = base64.StdEncoding.EncodeToString(data)
		}
	}
	return v
}
