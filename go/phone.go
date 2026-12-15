package main

// What an Android phone says about itself beyond its files: its SIM cards
// and the network they are on, the cells around it, the Wi-Fi it is joined
// to, where it is, and the switches a person flips on it (user 2026-12-15:
// 只要是能读取到的 通通都可以读取). phone_linux.go reads it: most of it
// through androidprobe/ (a small Java program the helper runs with
// app_process as the shell user, who may read all of it), the switches
// through Android's own `cmd`.
//
// Where it goes: the whole of it over the tunnel to a pinned browser, as
// every reading does. A push to the relay — made only while a machine has
// no tunnel — carries what names no one and places no one (forRelay): the
// carrier and the network, the signal, the Wi-Fi's strength and band, the
// switches; never the phone's numbers (IMEI, IMSI, ICCID, its own number,
// its serial), the Wi-Fi's name and address, the cells' identities, which a
// lookup turns into a place, or its position.

import (
	"encoding/json"
	"strings"
	"unicode"
)

type Phone struct {
	At       int64          `json:"at"`
	SIMs     []PhoneSIM     `json:"sims,omitempty"`
	Cells    []PhoneCell    `json:"cells,omitempty"`
	WiFi     *PhoneWiFi     `json:"wifi,omitempty"`
	Location *PhoneLocation `json:"location,omitempty"`
	Serial   string         `json:"serial,omitempty"`
	State    *PhoneState    `json:"state,omitempty"`
}

type PhoneSIM struct {
	Slot            int          `json:"slot"`
	Carrier         string       `json:"carrier,omitempty"`
	SIMOperator     string       `json:"sim_operator,omitempty"`
	SIMMCCMNC       string       `json:"sim_mccmnc,omitempty"`
	SIMCountry      string       `json:"sim_country,omitempty"`
	NetworkOperator string       `json:"network_operator,omitempty"`
	NetworkMCCMNC   string       `json:"network_mccmnc,omitempty"`
	NetworkCountry  string       `json:"network_country,omitempty"`
	Roaming         *bool        `json:"roaming,omitempty"`
	DataType        string       `json:"data_type,omitempty"`
	VoiceType       string       `json:"voice_type,omitempty"`
	SIMState        string       `json:"sim_state,omitempty"`
	Service         string       `json:"service,omitempty"`
	IMEI            string       `json:"imei,omitempty"`
	Number          string       `json:"number,omitempty"`
	IMSI            string       `json:"imsi,omitempty"`
	ICCID           string       `json:"iccid,omitempty"`
	Embedded        *bool        `json:"embedded,omitempty"`
	Signal          *PhoneSignal `json:"signal,omitempty"`
}

type PhoneSignal struct {
	Level *int   `json:"level,omitempty"` // 0 (none) to 4
	DBm   *int   `json:"dbm,omitempty"`
	Kind  string `json:"kind,omitempty"` // lte, nr, wcdma, gsm, …
}

type PhoneCell struct {
	Registered bool   `json:"registered"`
	Type       string `json:"type,omitempty"`
	MCC        string `json:"mcc,omitempty"`
	MNC        string `json:"mnc,omitempty"`
	TAC        *int64 `json:"tac,omitempty"`
	CI         *int64 `json:"ci,omitempty"`
	PCI        *int   `json:"pci,omitempty"`
	ARFCN      *int   `json:"arfcn,omitempty"`
	Bands      []int  `json:"bands,omitempty"`
	Operator   string `json:"operator,omitempty"`
	DBm        *int   `json:"dbm,omitempty"`
	RSRQ       *int   `json:"rsrq,omitempty"`
	SNR        *int   `json:"snr,omitempty"`
	Level      *int   `json:"level,omitempty"`
}

type PhoneWiFi struct {
	Enabled  *bool  `json:"enabled,omitempty"`
	SSID     string `json:"ssid,omitempty"`
	BSSID    string `json:"bssid,omitempty"`
	RSSI     *int   `json:"rssi,omitempty"`
	LinkMbps *int   `json:"link_mbps,omitempty"`
	TxMbps   *int   `json:"tx_mbps,omitempty"`
	RxMbps   *int   `json:"rx_mbps,omitempty"`
	MHz      *int   `json:"mhz,omitempty"`
	Standard string `json:"standard,omitempty"`
}

type PhoneLocation struct {
	Enabled *bool      `json:"enabled,omitempty"`
	Best    *PhoneFix  `json:"best,omitempty"`
	Last    []PhoneFix `json:"last,omitempty"`
	// When a fresh position was last asked for, answered or not.
	AskedAt int64 `json:"asked_at,omitempty"`
}

type PhoneFix struct {
	Provider string   `json:"provider,omitempty"`
	Lat      float64  `json:"lat"`
	Lon      float64  `json:"lon"`
	AccM     *float64 `json:"acc_m,omitempty"`
	AltM     *float64 `json:"alt_m,omitempty"`
	SpeedMS  *float64 `json:"speed_ms,omitempty"`
	Bearing  *float64 `json:"bearing,omitempty"`
	At       int64    `json:"at"`
	Fresh    bool     `json:"fresh,omitempty"`
	Mock     bool     `json:"mock,omitempty"`
}

// The switches, read with Android's `cmd` (phone_linux.go).
type PhoneState struct {
	Screen         string `json:"screen,omitempty"` // awake, asleep, dozing, dreaming
	Idle           string `json:"idle,omitempty"`   // the deep idle state: ACTIVE, IDLE, …
	Airplane       *bool  `json:"airplane,omitempty"`
	MobileData     *bool  `json:"mobile_data,omitempty"`
	Bluetooth      *bool  `json:"bluetooth,omitempty"`
	PowerSave      *bool  `json:"power_save,omitempty"`
	LocationOn     *bool  `json:"location_on,omitempty"`
	Brightness     *int   `json:"brightness,omitempty"` // percent of the setting's range
	BrightnessAuto *bool  `json:"brightness_auto,omitempty"`
	Ringer         string `json:"ringer,omitempty"` // normal, vibrate, silent
	Apps           *int   `json:"apps,omitempty"`
	UserApps       *int   `json:"user_apps,omitempty"`
}

// probeOut is what androidprobe prints.
type probeOut struct {
	SIMs     []PhoneSIM  `json:"sims"`
	Cells    []PhoneCell `json:"cells"`
	WiFi     *PhoneWiFi  `json:"wifi"`
	Location *struct {
		Enabled *bool      `json:"enabled"`
		Best    *PhoneFix  `json:"best"`
		Fix     *PhoneFix  `json:"fix"`
		Last    []PhoneFix `json:"last"`
	} `json:"location"`
	Serial string            `json:"serial"`
	Errors map[string]string `json:"errors"`
}

// Caps on what one reading carries: a modem that lists forty neighbours, or
// a string longer than any carrier's name, is cut rather than shipped.
const (
	phoneMaxSIMs  = 4
	phoneMaxCells = 12
	phoneMaxLast  = 4
	phoneMaxStr   = 64
)

// parsePhoneProbe reads androidprobe's line. Strings are cut to a length and
// to printable characters; positions outside the globe are dropped.
func parsePhoneProbe(b []byte) (*Phone, map[string]string, error) {
	var o probeOut
	if err := json.Unmarshal(b, &o); err != nil {
		return nil, nil, err
	}
	p := &Phone{Serial: phoneStr(o.Serial)}
	for i, s := range o.SIMs {
		if i == phoneMaxSIMs {
			break
		}
		for _, f := range []*string{&s.Carrier, &s.SIMOperator, &s.SIMMCCMNC, &s.SIMCountry, &s.NetworkOperator,
			&s.NetworkMCCMNC, &s.NetworkCountry, &s.DataType, &s.VoiceType, &s.SIMState, &s.Service,
			&s.IMEI, &s.Number, &s.IMSI, &s.ICCID} {
			*f = phoneStr(*f)
		}
		if s.Signal != nil {
			s.Signal.Kind = phoneStr(s.Signal.Kind)
		}
		p.SIMs = append(p.SIMs, s)
	}
	for _, c := range o.Cells {
		if len(p.Cells) == phoneMaxCells {
			break
		}
		c.Type, c.MCC, c.MNC, c.Operator = phoneStr(c.Type), phoneStr(c.MCC), phoneStr(c.MNC), phoneStr(c.Operator)
		if len(c.Bands) > 8 {
			c.Bands = c.Bands[:8]
		}
		p.Cells = append(p.Cells, c)
	}
	if w := o.WiFi; w != nil {
		w.SSID, w.BSSID, w.Standard = phoneStr(w.SSID), phoneStr(w.BSSID), phoneStr(w.Standard)
		p.WiFi = w
	}
	if l := o.Location; l != nil {
		loc := &PhoneLocation{Enabled: l.Enabled, Best: phoneFixOK(l.Best)}
		if f := phoneFixOK(l.Fix); f != nil {
			loc.Best = f
		}
		// The passive provider hands back another provider's position: the
		// same one twice is kept once.
		seen := map[[3]float64]bool{}
		for _, f := range l.Last {
			if len(loc.Last) == phoneMaxLast {
				break
			}
			g := phoneFixOK(&f)
			if g == nil {
				continue
			}
			k := [3]float64{g.Lat, g.Lon, float64(g.At)}
			if seen[k] {
				continue
			}
			seen[k] = true
			loc.Last = append(loc.Last, *g)
		}
		p.Location = loc
	}
	return p, o.Errors, nil
}

// phoneFixOK: a position on the globe that a provider measured. One a test
// or "fake GPS" app set (mock) is not where the phone is, and is dropped.
func phoneFixOK(f *PhoneFix) *PhoneFix {
	if f == nil || f.Mock || f.Lat < -90 || f.Lat > 90 || f.Lon < -180 || f.Lon > 180 || (f.Lat == 0 && f.Lon == 0) {
		return nil
	}
	g := *f
	g.Provider = phoneStr(g.Provider)
	return &g
}

func phoneStr(s string) string {
	s = strings.Map(func(r rune) rune {
		if unicode.IsPrint(r) {
			return r
		}
		return -1
	}, s)
	if r := []rune(s); len(r) > phoneMaxStr {
		s = string(r[:phoneMaxStr])
	}
	return strings.TrimSpace(s)
}

// forRelay is the part of the reading that may leave by the relay: nothing
// that names the phone or its owner, and nothing that places it.
func (p *Phone) forRelay() *Phone {
	if p == nil {
		return nil
	}
	q := &Phone{At: p.At, State: p.State}
	for _, s := range p.SIMs {
		s.IMEI, s.Number, s.IMSI, s.ICCID = "", "", "", ""
		q.SIMs = append(q.SIMs, s)
	}
	for _, c := range p.Cells {
		if !c.Registered {
			continue
		}
		q.Cells = append(q.Cells, PhoneCell{Registered: true, Type: c.Type, MCC: c.MCC, MNC: c.MNC,
			Bands: c.Bands, Operator: c.Operator, DBm: c.DBm, RSRQ: c.RSRQ, SNR: c.SNR, Level: c.Level})
	}
	if w := p.WiFi; w != nil {
		c := *w
		c.SSID, c.BSSID = "", ""
		q.WiFi = &c
	}
	if l := p.Location; l != nil {
		q.Location = &PhoneLocation{Enabled: l.Enabled}
	}
	return q
}
