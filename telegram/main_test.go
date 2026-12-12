package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"image"
	"image/jpeg"
	"strings"
	"testing"
	"time"
	"unicode/utf16"

	"github.com/gotd/td/bin"
	"github.com/gotd/td/telegram"
	"github.com/gotd/td/telegram/auth"
	"github.com/gotd/td/telegram/uploader"
	"github.com/gotd/td/tg"
	"github.com/gotd/td/tgerr"
)

func units(s string) int { return len(utf16.Encode([]rune(s))) }

func TestPieces(t *testing.T) {
	check := func(name, text string, max int, want []string) {
		t.Helper()
		got := pieces(text, max)
		if strings.Join(got, "|") != strings.Join(want, "|") || len(got) != len(want) {
			t.Errorf("%s: %d parts %q…, want %d", name, len(got), short(got), len(want))
		}
		for _, p := range got {
			if units(p) > max && len([]rune(p)) > 1 {
				t.Errorf("%s: a part of %d units, more than %d", name, units(p), max)
			}
		}
	}
	a, b, c := strings.Repeat("a", 3000), strings.Repeat("b", 3000), strings.Repeat("c", 1096)
	check("short", "hello", messageMax, []string{"hello"})
	check("only white space", " \n\t ", messageMax, nil)
	check("no line break: cut at the limit", a+b, messageMax, []string{a + b[:1096], b[1096:]})
	check("a line break in the second half", a+"\n"+b, messageMax, []string{a + "\n", b})
	check("a line break in the first half is not used", "x\n"+a+b, messageMax,
		[]string{"x\n" + a + b[:1094], b[1094:]})
	check("a white-space part is left out", a+"\n"+strings.Repeat(" ", 4096)+"\n"+c, messageMax,
		[]string{a + "\n", "\n" + c})
	emoji := strings.Repeat("😀", 3000) // two units each
	check("never a character cut in two", emoji, messageMax,
		[]string{strings.Repeat("😀", 2048), strings.Repeat("😀", 952)})
	check("a character longer than the limit", "😀😀", 1, []string{"😀", "😀"})
}

func TestSentRecord(t *testing.T) {
	sent := sentItems{}
	if sent["a"].parts != 0 || sent[""].parts != 0 {
		t.Fatal("a new record holds something")
	}
	rec := receipt{parts: 2, messageID: 17}
	sent.note("a", rec)
	sent.note("", rec)
	if sent["a"] != rec || sent[""].parts != 0 {
		t.Fatalf("a: %v, none: %v", sent["a"], sent[""])
	}
	for i := 0; i < sentMax; i++ {
		sent.note(strings.Repeat("x", i%7)+string(rune('a'+i%26))+strings.Repeat("y", i/26), rec)
	}
	if len(sent) > sentMax {
		t.Fatalf("%d remembered, more than %d", len(sent), sentMax)
	}
}

func short(parts []string) []string {
	out := make([]string, len(parts))
	for i, p := range parts {
		if len(p) > 12 {
			p = p[:12]
		}
		out[i] = p
	}
	return out
}

func TestProfile(t *testing.T) {
	photo := &tg.UserProfilePhoto{StrippedThumb: []byte{1, 16, 16, 0x28, 0xa2, 0x8a, 0x00}}
	u := &tg.User{ID: 9007199254740993, FirstName: "Ada", LastName: "L.", Username: "ada", Phone: "10000001234", Photo: photo}
	v := profile(u)
	if v["account"] != "9007199254740993" || v["name"] != "Ada L." || v["username"] != "ada" || v["phone"] != "+••••1234" {
		t.Fatal("unexpected account fields")
	}
	avatar, _ := v["avatar"].(string)
	b, err := base64.StdEncoding.DecodeString(avatar)
	if err != nil || len(avatar) > 6*1024 {
		t.Fatal("invalid avatar encoding or size")
	}
	if _, err := jpeg.Decode(bytes.NewReader(b)); err != nil {
		t.Fatal(err)
	}
	u.Phone = "1234"
	photo.StrippedThumb = append(photo.StrippedThumb, make([]byte, 4500)...)
	if v := profile(u); v["avatar"] != nil || v["phone"] == u.Phone {
		t.Fatal("oversized avatar or unmasked phone")
	}
}

func TestAvatar(t *testing.T) {
	if avatar([]byte("not a picture")) != "" || avatar(nil) != "" {
		t.Fatal("not a JPEG")
	}
	img := image.NewGray(image.Rect(0, 0, 160, 160))
	encode := func() []byte {
		var b bytes.Buffer
		if err := jpeg.Encode(&b, img, &jpeg.Options{Quality: 95}); err != nil {
			t.Fatal(err)
		}
		return b.Bytes()
	}
	plain := encode()
	if b, _ := base64.StdEncoding.DecodeString(avatar(plain)); !bytes.Equal(b, plain) {
		t.Fatal("a small photo was changed")
	}
	for i := range img.Pix {
		img.Pix[i] = byte(i * i * 31 >> 3)
	}
	noisy := encode()
	b, _ := base64.StdEncoding.DecodeString(avatar(noisy))
	if len(noisy) <= avatarMax || len(b) == 0 || len(b) > avatarMax {
		t.Fatalf("%d bytes made %d", len(noisy), len(b))
	}
	if got, err := jpeg.Decode(bytes.NewReader(b)); err != nil || got.Bounds().Dx() != 160 {
		t.Fatal("the photo lost its size")
	}
}

func TestSafeErrors(t *testing.T) {
	for err, want := range map[error]string{
		tgerr.New(406, "PHONE_NUMBER_INVALID"):     "bad-phone",
		tgerr.New(400, "API_ID_INVALID"):           "bad-app",
		tgerr.New(400, "CODE_INVALID"):             "bad-code",
		tgerr.New(400, "PHONE_CODE_EXPIRED"):       "code-expired",
		tgerr.New(400, "FILE_TOO_BIG"):             "too-large",
		tgerr.New(403, "CHAT_WRITE_FORBIDDEN"):     "no-chat",
		auth.ErrCannotResend:                       "no-delivery",
		auth.ErrPasswordInvalid:                    "wrong-password",
		tgerr.New(420, "FLOOD_WAIT_123"):           "flood",
		tgerr.New(400, "PHONE_NUMBER_FLOOD"):       "flood",
		tgerr.New(401, "SESSION_REVOKED"):          "signed-out",
		context.Canceled:                           "cancelled",
		tgerr.New(400, "ARBITRARY_PRIVATE_DETAIL"): "failed",
	} {
		if got := errCode(err); got != want {
			t.Errorf("got %q, want %q", got, want)
		}
	}
}

func TestCodeEvent(t *testing.T) {
	for typ, want := range map[tg.AuthSentCodeTypeClass]string{
		&tg.AuthSentCodeTypeApp{}:         "app",
		&tg.AuthSentCodeTypeSMSWord{}:     "sms",
		&tg.AuthSentCodeTypeMissedCall{}:  "call",
		&tg.AuthSentCodeTypeFragmentSMS{}: "other",
	} {
		st := auth.WaitCode{Type: typ, ResendAfter: time.Now().Add(time.Minute).Truncate(time.Second).Add(time.Millisecond)}
		if v := codeEvent(st); v["delivery"] != want || v["resend_at"] != int64(0) {
			t.Errorf("%T: unexpected code event %v", typ, v)
		}
		st.NextType = &tg.AuthCodeTypeSMS{}
		if codeEvent(st)["resend_at"] != st.ResendAfter.Unix()+1 {
			t.Fatal("resend advertised before Telegram allows it")
		}
	}
}

// Exercise the real gotd session state machine with only in-memory RPCs.
type phoneRPC struct{ t *testing.T }

func (m phoneRPC) Invoke(_ context.Context, req bin.Encoder, result bin.Decoder) error {
	switch v := req.(type) {
	case *tg.AuthSendCodeRequest:
		sc := &tg.AuthSentCode{Type: &tg.AuthSentCodeTypeApp{}, PhoneCodeHash: "first"}
		sc.SetNextType(&tg.AuthCodeTypeSMS{})
		result.(*tg.AuthSentCodeBox).SentCode = sc
	case *tg.AuthResendCodeRequest:
		if v.PhoneCodeHash != "first" {
			m.t.Fatal("resend lost the initial code hash")
		}
		result.(*tg.AuthSentCodeBox).SentCode = &tg.AuthSentCode{Type: &tg.AuthSentCodeTypeEmailCode{}, PhoneCodeHash: "next"}
	case *tg.AuthSignInRequest:
		if v.PhoneCodeHash == "first" && v.PhoneCode == "0000" {
			return tgerr.New(400, "PHONE_CODE_INVALID")
		}
		code, ok := v.EmailVerification.(*tg.EmailVerificationCode)
		if !ok || code.Code != "0012" || v.PhoneCode != "" || v.PhoneCodeHash != "next" {
			m.t.Fatal("expected email verification with the new hash")
		}
		return tgerr.New(401, "SESSION_PASSWORD_NEEDED")
	case *tg.AccountGetPasswordRequest:
		result.(*tg.AccountPassword).SetHint("hint")
	default:
		m.t.Fatalf("unexpected %T", req)
	}
	return nil
}

func TestPhoneLogin(t *testing.T) {
	var buf bytes.Buffer
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	client := auth.NewClient(tg.NewClient(phoneRPC{t}), nil, 1, "test")
	a := &loginAttempt{ctx: ctx, cancel: cancel, phone: auth.NewSession(client, "+100", auth.SessionOptions{})}
	s := &shelf{login: a, out: &writer{w: bufio.NewWriter(&buf)}}
	step := func(r request, want string) {
		t.Helper()
		state, err := s.advance(a, r)
		s.finishLoginStep(a, r, state, err)
		if !strings.Contains(buf.String(), want) || s.login != a || a.busy {
			t.Fatalf("unexpected response to %s: %s", r.Op, buf.String())
		}
		buf.Reset()
	}
	step(request{Op: "phone"}, `"delivery":"app"`)
	step(request{Op: "code", Code: "0000"}, `"error":"bad-code"`)
	step(request{Op: "resend"}, `"delivery":"email"`)
	step(request{Op: "resend"}, `"error":"no-delivery"`)
	step(request{Op: "code", Code: "0012"}, `"event":"password"`)
	if a.wait != "password" {
		t.Fatal("not waiting for 2FA")
	}
	s.finishLoginStep(a, request{Op: "password"}, nil, auth.ErrPasswordInvalid)
	if s.login != a || !strings.Contains(buf.String(), "wrong-password") {
		t.Fatal("password retry lost the active session")
	}
	buf.Reset()
	s.finishLoginStep(a, request{Op: "password"}, auth.Ready{Authorization: &tg.AuthAuthorization{User: &tg.User{ID: 77}}}, nil)
	if s.login != nil || !strings.Contains(buf.String(), `"account":"77"`) || !strings.Contains(buf.String(), `"event":"signed-in"`) {
		t.Fatal("missing authorized profile")
	}
}

func TestExpiredLogin(t *testing.T) {
	var buf bytes.Buffer
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	a := &loginAttempt{ctx: ctx, cancel: cancel, wait: "code"}
	s := &shelf{login: a, out: &writer{w: bufio.NewWriter(&buf)}}
	s.finishLoginStep(a, request{ID: 1, Op: "code"}, auth.WaitCode{}, tgerr.New(400, "PHONE_CODE_EXPIRED"))
	if s.login != nil || ctx.Err() == nil || !strings.Contains(buf.String(), `"event":"login-failed"`) || !strings.Contains(buf.String(), `"error":"code-expired"`) {
		t.Fatal("expired code left the login active")
	}
}

func TestSwitchAndRefreshQR(t *testing.T) {
	// Only prepare attempts: no worker or network connection is started.
	s := &shelf{disp: tg.NewUpdateDispatcher(), client: &telegram.Client{}}
	s.mu.Lock()
	defer s.mu.Unlock()
	defer s.endLogin()
	ctx := context.Background()
	qr := s.beginLogin(ctx, request{Op: "login"})
	phone := s.beginLogin(ctx, request{Op: "phone", Phone: "+100"})
	if qr.ctx.Err() == nil || phone.phone == nil || s.login != phone || phone.wait != "code" {
		t.Fatal("phone must replace the initial QR without a separate cancel")
	}
	next := s.beginLogin(ctx, request{Op: "login"})
	if phone.ctx.Err() == nil || next.wait != "qr" || next.token == nil {
		t.Fatal("login did not switch back to QR")
	}
	refresh := s.beginLogin(ctx, request{Op: "login"})
	if next.ctx.Err() == nil || refresh.token == next.token || refresh.ctx.Err() != nil || s.login != refresh {
		t.Fatal("login reused an old QR attempt")
	}
}

func TestCancelledLoginCannotFinishAnother(t *testing.T) {
	var buf bytes.Buffer
	ctx, cancel := context.WithCancel(context.Background())
	old := &loginAttempt{ctx: ctx, cancel: cancel, wait: "password"}
	s := &shelf{login: old, out: &writer{w: bufio.NewWriter(&buf)}}
	s.handle(context.Background(), request{ID: 1, Op: "cancel"})
	if ctx.Err() == nil || s.login != nil {
		t.Fatal("cancel left the attempt active")
	}
	buf.Reset()
	next := &loginAttempt{wait: "qr"}
	s.login = next
	s.finishLoginStep(old, request{Op: "phone"}, auth.WaitCode{}, nil)
	s.finishLoginStep(old, request{Op: "login"}, auth.WaitPassword{}, nil)
	s.finishLoginStep(old, request{ID: 2, Op: "password"}, auth.Ready{Authorization: &tg.AuthAuthorization{User: &tg.User{ID: 1}}}, nil)
	if s.login != next || strings.Contains(buf.String(), `"event"`) || !strings.Contains(buf.String(), `"error":"cancelled"`) {
		t.Fatal("stale result reached a new login")
	}
}

func TestMessageID(t *testing.T) {
	newMessage := &tg.UpdateNewMessage{Message: &tg.Message{ID: 11}}
	mapping := &tg.UpdateMessageID{ID: 12}
	for updates, want := range map[tg.UpdatesClass]int{
		&tg.UpdateShortSentMessage{ID: 10}:                                  10,
		&tg.UpdateShort{Update: newMessage}:                                 11,
		&tg.Updates{Updates: []tg.UpdateClass{mapping}}:                     12,
		&tg.UpdatesCombined{Updates: []tg.UpdateClass{newMessage, mapping}}: 12,
		&tg.UpdatesTooLong{}:                                                0,
	} {
		if got := messageID(updates); got != want {
			t.Errorf("%T: got %d, want %d", updates, got, want)
		}
	}
}

func TestStopAndDedup(t *testing.T) {
	var buf bytes.Buffer
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	active := &transfer{r: request{Op: "file", Item: "a"}, ids: []int64{1}, ctx: ctx, cancel: cancel}
	s := &shelf{queue: []*transfer{active}, out: &writer{w: bufio.NewWriter(&buf)}}
	s.handle(ctx, request{ID: 2, Op: "file", Item: "a", Path: "file", Name: "file"})
	s.handle(ctx, request{ID: 3, Op: "text", Item: "b", Text: "test"})
	s.handle(ctx, request{ID: 4, Op: "stop", Item: "b"})
	if len(s.queue) != 1 || len(active.ids) != 2 || ctx.Err() != nil || strings.Count(buf.String(), "cancelled") != 1 {
		t.Fatal("stopping queued item disturbed another transfer")
	}
	s.handle(ctx, request{ID: 5, Op: "stop", Item: "a"})
	if !errors.Is(ctx.Err(), context.Canceled) {
		t.Fatal("active transfer not stopped")
	}
	s.send(active, sentItems{})
	if strings.Count(buf.String(), "cancelled") != 3 {
		t.Fatal("not every waiter got a cancellation")
	}
	ctx, done := context.WithCancel(context.Background())
	defer done()
	active.ctx, active.cancel = ctx, done
	s.queue = []*transfer{active}
	s.send(active, sentItems{"a": {parts: 1, messageID: 19}})
	if strings.Count(buf.String(), `"message_id":19`) != 2 {
		t.Fatal("duplicate did not get the previous message ID")
	}
}

func TestProgress(t *testing.T) {
	var buf bytes.Buffer
	p := &uploadProgress{item: "a", out: &writer{w: bufio.NewWriter(&buf)}}
	p.report(0)
	p.at = time.Now().Add(-time.Second)
	if err := p.Chunk(context.Background(), uploader.ProgressState{Uploaded: 5, Total: 10}); err != nil {
		t.Fatal(err)
	}
	p.at = time.Now().Add(time.Minute)
	p.report(51) // throttled
	p.at = time.Now().Add(-time.Second)
	p.report(25) // out of order
	p.report(100)
	dec := json.NewDecoder(&buf)
	for _, want := range []int{0, 50, 100} {
		var e struct {
			Event, Item string
			Progress    int
		}
		if err := dec.Decode(&e); err != nil || e.Event != "progress" || e.Item != "a" || e.Progress != want {
			t.Fatalf("got %v (%v), want %d", e, err, want)
		}
	}
	if dec.More() {
		t.Fatal("too many events")
	}
}
