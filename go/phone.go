package main

// What an Android phone says about itself beyond its files (user 2026-12-15:
// 只要是能读到的 通通要读 先读了再说): SIM cards and modem state, surrounding
// cells, Wi-Fi connection + nearby scans + saved networks, active network
// links/DNS/VPN, location and GNSS, device/build/security properties,
// Bluetooth adapter and paired gear, audio streams/outputs and active media
// sessions, display/keyguard/alarms, battery counters, USB state, hardware
// sensors and live step/ambient values, cameras, accounts, active
// notifications, clipboard, SMS/MMS, call log, contacts, calendar, MediaStore
// counts, foreground activity, app usage, installed user apps, switches, and
// any per-section or per-field errors Android returned.
//
// Where it goes:
//   - GET /v1/phone on the direct tunnel (to an allowlisted owner key only)
//     and `subnsub-helper phone [s]` answer with the full reading.
//   - System.Phone on the 1 Hz direct tunnel stream carries forStream(), which
//     includes every section, count, recent items and the full Errors map
//     within a strict byte ceiling so TypeSystem stays well under 64 KiB.
//   - A push to the relay (no direct tunnel) carries forRelay(): only
//     anonymous carrier/radio/signal/switch telemetry; never identifiers,
//     numbers, serials, network names/addresses, positions, personal content,
//     installed app lists, or raw error strings.

import (
	"encoding/json"
	"net/http"
	"strconv"
	"strings"
	"time"
	"unicode"

	"subnsubmonitor/transport"
)

type Phone struct {
	At            int64               `json:"at"`
	UID           *int                `json:"uid,omitempty"`
	ProbeUID      *int                `json:"probe_uid,omitempty"`
	Serial        string              `json:"serial,omitempty"`
	Device        *PhoneDevice        `json:"device,omitempty"`
	SIMs          []PhoneSIM          `json:"sims,omitempty"`
	Cells         []PhoneCell         `json:"cells,omitempty"`
	WiFi          *PhoneWiFi          `json:"wifi,omitempty"`
	Network       *PhoneNetwork       `json:"network,omitempty"`
	Location      *PhoneLocation      `json:"location,omitempty"`
	Bluetooth     *PhoneBluetooth     `json:"bluetooth,omitempty"`
	Audio         *PhoneAudio         `json:"audio,omitempty"`
	Display       *PhoneDisplay       `json:"display,omitempty"`
	BatteryExtra  *PhoneBatteryExtra  `json:"battery_extra,omitempty"`
	USB           *PhoneUSB           `json:"usb,omitempty"`
	Sensors       *PhoneSensors       `json:"sensors,omitempty"`
	Cameras       *PhoneCameras       `json:"cameras,omitempty"`
	Accounts      *PhoneAccounts      `json:"accounts,omitempty"`
	Notifications *PhoneNotifications `json:"notifications,omitempty"`
	Clipboard     *PhoneClipboard     `json:"clipboard,omitempty"`
	SMS           *PhoneSMSBox        `json:"sms,omitempty"`
	Calls         *PhoneCallBox       `json:"calls,omitempty"`
	Contacts      *PhoneContactsBox   `json:"contacts,omitempty"`
	Calendar      *PhoneCalendarBox   `json:"calendar,omitempty"`
	MediaStore    *PhoneMediaStore    `json:"media_store,omitempty"`
	AppsDetail    *PhoneAppsBox       `json:"apps_detail,omitempty"`
	State         *PhoneState         `json:"state,omitempty"`
	Errors        map[string]string   `json:"errors,omitempty"`
}

type PhoneDevice struct {
	AndroidID       string   `json:"android_id,omitempty"`
	Name            string   `json:"name,omitempty"`
	Brand           string   `json:"brand,omitempty"`
	Manufacturer    string   `json:"manufacturer,omitempty"`
	Model           string   `json:"model,omitempty"`
	Device          string   `json:"device,omitempty"`
	Product         string   `json:"product,omitempty"`
	Hardware        string   `json:"hardware,omitempty"`
	Board           string   `json:"board,omitempty"`
	SOCManufacturer string   `json:"soc_manufacturer,omitempty"`
	SOCModel        string   `json:"soc_model,omitempty"`
	ABIs            []string `json:"abis,omitempty"`
	Release         string   `json:"release,omitempty"`
	SDK             int      `json:"sdk,omitempty"`
	SecurityPatch   string   `json:"security_patch,omitempty"`
	BuildID         string   `json:"build_id,omitempty"`
	BuildDisplay    string   `json:"build_display,omitempty"`
	Fingerprint     string   `json:"fingerprint,omitempty"`
	Baseband        string   `json:"baseband,omitempty"`
	Bootloader      string   `json:"bootloader,omitempty"`
	Kernel          string   `json:"kernel,omitempty"`
	OneUI           string   `json:"oneui,omitempty"`
	CSC             string   `json:"csc,omitempty"`
	VerifiedBoot    string   `json:"verified_boot,omitempty"`
	VBMetaState     string   `json:"vbmeta_state,omitempty"`
	SELinux         string   `json:"selinux,omitempty"`
	Encryption      string   `json:"encryption,omitempty"`
	KnoxWarranty    string   `json:"knox_warranty,omitempty"`
	Timezone        string   `json:"timezone,omitempty"`
	Locale          string   `json:"locale,omitempty"`
	UptimeS         int64    `json:"uptime_s,omitempty"`
	RealtimeS       int64    `json:"realtime_s,omitempty"`
}

type PhoneSIM struct {
	Slot            int          `json:"slot"`
	SubID           *int         `json:"sub_id,omitempty"`
	Active          *bool        `json:"active,omitempty"`
	Carrier         string       `json:"carrier,omitempty"`
	DisplayName     string       `json:"display_name,omitempty"`
	CarrierID       *int         `json:"carrier_id,omitempty"`
	Opportunistic   *bool        `json:"opportunistic,omitempty"`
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
	NRState         string       `json:"nr_state,omitempty"`
	CallState       string       `json:"call_state,omitempty"`
	DataState       string       `json:"data_state,omitempty"`
	IMEI            string       `json:"imei,omitempty"`
	MEID            string       `json:"meid,omitempty"`
	Number          string       `json:"number,omitempty"`
	Voicemail       string       `json:"voicemail,omitempty"`
	IMSI            string       `json:"imsi,omitempty"`
	ICCID           string       `json:"iccid,omitempty"`
	ESIMEID         string       `json:"esim_eid,omitempty"`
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
	Bandwidth  *int   `json:"bandwidth,omitempty"`
	TA         *int   `json:"ta,omitempty"`
	Bands      []int  `json:"bands,omitempty"`
	Operator   string `json:"operator,omitempty"`
	DBm        *int   `json:"dbm,omitempty"`
	RSRQ       *int   `json:"rsrq,omitempty"`
	SNR        *int   `json:"snr,omitempty"`
	Level      *int   `json:"level,omitempty"`
}

type PhoneWiFi struct {
	Enabled    *bool            `json:"enabled,omitempty"`
	Hotspot    string           `json:"hotspot,omitempty"`
	SSID       string           `json:"ssid,omitempty"`
	BSSID      string           `json:"bssid,omitempty"`
	MAC        string           `json:"mac,omitempty"`
	IP         string           `json:"ip,omitempty"`
	Hidden     *bool            `json:"hidden,omitempty"`
	RSSI       *int             `json:"rssi,omitempty"`
	LinkMbps   *int             `json:"link_mbps,omitempty"`
	TxMbps     *int             `json:"tx_mbps,omitempty"`
	RxMbps     *int             `json:"rx_mbps,omitempty"`
	MHz        *int             `json:"mhz,omitempty"`
	Standard   string           `json:"standard,omitempty"`
	Security   string           `json:"security,omitempty"`
	Gateway    string           `json:"gateway,omitempty"`
	Netmask    string           `json:"netmask,omitempty"`
	DHCPServer string           `json:"dhcp_server,omitempty"`
	LeaseSec   *int             `json:"lease_sec,omitempty"`
	DNS        []string         `json:"dns,omitempty"`
	ScanCount  *int             `json:"scan_count,omitempty"`
	Scan       []PhoneWiFiAP    `json:"scan,omitempty"`
	SavedCount *int             `json:"saved_count,omitempty"`
	Saved      []PhoneWiFiSaved `json:"saved,omitempty"`
}

type PhoneWiFiAP struct {
	SSID     string `json:"ssid,omitempty"`
	BSSID    string `json:"bssid,omitempty"`
	RSSI     int    `json:"rssi"`
	MHz      int    `json:"mhz,omitempty"`
	WidthMHz *int   `json:"width_mhz,omitempty"`
	Standard string `json:"standard,omitempty"`
	Security string `json:"security,omitempty"`
	AgeS     *int64 `json:"age_s,omitempty"`
}

type PhoneWiFiSaved struct {
	SSID     string `json:"ssid,omitempty"`
	Security string `json:"security,omitempty"`
}

type PhoneNetwork struct {
	ActiveIface      string         `json:"active_iface,omitempty"`
	ActiveTransports []string       `json:"active_transports,omitempty"`
	Validated        *bool          `json:"validated,omitempty"`
	Metered          *bool          `json:"metered,omitempty"`
	VPNActive        *bool          `json:"vpn_active,omitempty"`
	PrivateDNSMode   string         `json:"private_dns_mode,omitempty"`
	PrivateDNSHost   string         `json:"private_dns_host,omitempty"`
	Proxy            string         `json:"proxy,omitempty"`
	DefaultDataSub   *int           `json:"default_data_sub,omitempty"`
	DefaultVoiceSub  *int           `json:"default_voice_sub,omitempty"`
	DefaultSMSSub    *int           `json:"default_sms_sub,omitempty"`
	Links            []PhoneNetLink `json:"links,omitempty"`
}

type PhoneNetLink struct {
	Iface      string   `json:"iface,omitempty"`
	Transports []string `json:"transports,omitempty"`
	Validated  *bool    `json:"validated,omitempty"`
	Metered    *bool    `json:"metered,omitempty"`
	Roaming    *bool    `json:"roaming,omitempty"`
	Addrs      []string `json:"addrs,omitempty"`
	Gateway    string   `json:"gateway,omitempty"`
	DNS        []string `json:"dns,omitempty"`
	Domains    string   `json:"domains,omitempty"`
	MTU        *int     `json:"mtu,omitempty"`
	DownKbps   *int     `json:"down_kbps,omitempty"`
	UpKbps     *int     `json:"up_kbps,omitempty"`
}

type PhoneLocation struct {
	Enabled   *bool      `json:"enabled,omitempty"`
	Providers []string   `json:"providers,omitempty"`
	GNSSModel string     `json:"gnss_model,omitempty"`
	GNSSYear  *int       `json:"gnss_year,omitempty"`
	Best      *PhoneFix  `json:"best,omitempty"`
	Last      []PhoneFix `json:"last,omitempty"`
	AskedAt   int64      `json:"asked_at,omitempty"`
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

type PhoneBluetooth struct {
	Enabled        *bool           `json:"enabled,omitempty"`
	State          string          `json:"state,omitempty"`
	Name           string          `json:"name,omitempty"`
	Address        string          `json:"address,omitempty"`
	BondedCount    *int            `json:"bonded_count,omitempty"`
	ConnectedCount *int            `json:"connected_count,omitempty"`
	Devices        []PhoneBTDevice `json:"devices,omitempty"`
}

type PhoneBTDevice struct {
	Name      string `json:"name,omitempty"`
	Alias     string `json:"alias,omitempty"`
	Address   string `json:"address,omitempty"`
	Type      string `json:"type,omitempty"`
	Class     string `json:"class,omitempty"`
	Connected *bool  `json:"connected,omitempty"`
	Battery   *int   `json:"battery,omitempty"`
}

type PhoneAudio struct {
	Mode         string              `json:"mode,omitempty"`
	Ringer       string              `json:"ringer,omitempty"`
	MusicActive  *bool               `json:"music_active,omitempty"`
	Speakerphone *bool               `json:"speakerphone,omitempty"`
	MicMuted     *bool               `json:"mic_muted,omitempty"`
	Volumes      map[string]int      `json:"volumes,omitempty"`
	Outputs      []string            `json:"outputs,omitempty"`
	Inputs       []string            `json:"inputs,omitempty"`
	Media        []PhoneMediaSession `json:"media,omitempty"`
}

type PhoneMediaSession struct {
	Pkg    string `json:"pkg,omitempty"`
	State  string `json:"state,omitempty"`
	Title  string `json:"title,omitempty"`
	Artist string `json:"artist,omitempty"`
	Album  string `json:"album,omitempty"`
}

type PhoneDisplay struct {
	Width           int      `json:"width,omitempty"`
	Height          int      `json:"height,omitempty"`
	DPI             int      `json:"dpi,omitempty"`
	FPS             float64  `json:"fps,omitempty"`
	MaxFPS          float64  `json:"max_fps,omitempty"`
	HDR             []string `json:"hdr,omitempty"`
	Rotation        int      `json:"rotation,omitempty"`
	State           string   `json:"state,omitempty"`
	Locked          *bool    `json:"locked,omitempty"`
	DeviceLocked    *bool    `json:"device_locked,omitempty"`
	DeviceSecure    *bool    `json:"device_secure,omitempty"`
	Interactive     *bool    `json:"interactive,omitempty"`
	ThermalHeadroom *float64 `json:"thermal_headroom,omitempty"`
	NextAlarmAt     *int64   `json:"next_alarm_at,omitempty"`
	NextAlarmPkg    string   `json:"next_alarm_pkg,omitempty"`
	NFC             *bool    `json:"nfc,omitempty"`
}

type PhoneBatteryExtra struct {
	CapacityPct    *int   `json:"capacity_pct,omitempty"`
	ChargeUAh      *int   `json:"charge_uah,omitempty"`
	CurrentNowUA   *int   `json:"current_now_ua,omitempty"`
	CurrentAvgUA   *int   `json:"current_avg_ua,omitempty"`
	EnergyNWh      *int64 `json:"energy_nwh,omitempty"`
	CycleCount     *int   `json:"cycle_count,omitempty"`
	VoltageMV      *int   `json:"voltage_mv,omitempty"`
	ChargingStatus string `json:"charging_status,omitempty"`
}

type PhoneUSB struct {
	State   string           `json:"state,omitempty"`
	Config  string           `json:"config,omitempty"`
	Devices []PhoneUSBDevice `json:"devices,omitempty"`
}

type PhoneUSBDevice struct {
	Name      string `json:"name,omitempty"`
	VendorID  int    `json:"vendor_id,omitempty"`
	ProductID int    `json:"product_id,omitempty"`
	Product   string `json:"product,omitempty"`
}

type PhoneSensors struct {
	Count       int      `json:"count"`
	Types       []string `json:"types,omitempty"`
	Steps       *int64   `json:"steps,omitempty"`
	LightLux    *float64 `json:"light_lux,omitempty"`
	PressureHPa *float64 `json:"pressure_hpa,omitempty"`
	AmbientC    *float64 `json:"ambient_c,omitempty"`
	HumidityPct *float64 `json:"humidity_pct,omitempty"`
}

type PhoneCameras struct {
	Count int           `json:"count"`
	Items []PhoneCamera `json:"items,omitempty"`
}

type PhoneCamera struct {
	ID          string    `json:"id"`
	Facing      string    `json:"facing,omitempty"`
	Flash       *bool     `json:"flash,omitempty"`
	FocalMM     []float64 `json:"focal_mm,omitempty"`
	PhysicalIDs []string  `json:"physical_ids,omitempty"`
}

type PhoneAccounts struct {
	Count int            `json:"count"`
	Items []PhoneAccount `json:"items,omitempty"`
}

type PhoneAccount struct {
	Type string `json:"type,omitempty"`
	Name string `json:"name,omitempty"`
}

type PhoneNotifications struct {
	Zen   string              `json:"zen,omitempty"`
	Count *int                `json:"count,omitempty"`
	Items []PhoneNotification `json:"items,omitempty"`
}

type PhoneNotification struct {
	Pkg       string `json:"pkg,omitempty"`
	At        int64  `json:"at,omitempty"`
	Ongoing   *bool  `json:"ongoing,omitempty"`
	Clearable *bool  `json:"clearable,omitempty"`
	Channel   string `json:"channel,omitempty"`
	Category  string `json:"category,omitempty"`
	Title     string `json:"title,omitempty"`
	Text      string `json:"text,omitempty"`
	SubText   string `json:"sub_text,omitempty"`
}

type PhoneClipboard struct {
	Has    *bool    `json:"has,omitempty"`
	MIMEs  []string `json:"mimes,omitempty"`
	At     *int64   `json:"at,omitempty"`
	Length *int     `json:"length,omitempty"`
	Text   string   `json:"text,omitempty"`
}

type PhoneSMSBox struct {
	Count    int        `json:"count"`
	Unread   int        `json:"unread,omitempty"`
	MMSCount *int       `json:"mms_count,omitempty"`
	Items    []PhoneSMS `json:"items,omitempty"`
}

type PhoneSMS struct {
	ID      int64  `json:"id,omitempty"`
	Address string `json:"address,omitempty"`
	At      int64  `json:"at,omitempty"`
	Kind    string `json:"kind,omitempty"`
	Read    bool   `json:"read"`
	SubID   *int   `json:"sub_id,omitempty"`
	Body    string `json:"body,omitempty"`
}

type PhoneCallBox struct {
	Count  int         `json:"count"`
	Missed int         `json:"missed,omitempty"`
	Items  []PhoneCall `json:"items,omitempty"`
}

type PhoneCall struct {
	Number    string `json:"number,omitempty"`
	Name      string `json:"name,omitempty"`
	Kind      string `json:"kind,omitempty"`
	At        int64  `json:"at,omitempty"`
	DurationS int64  `json:"duration_s,omitempty"`
	Location  string `json:"location,omitempty"`
	Account   string `json:"account,omitempty"`
}

type PhoneContactsBox struct {
	Count       int            `json:"count"`
	Starred     int            `json:"starred,omitempty"`
	PhonesCount int            `json:"phones_count,omitempty"`
	Items       []PhoneContact `json:"items,omitempty"`
}

type PhoneContact struct {
	Name            string `json:"name,omitempty"`
	Number          string `json:"number,omitempty"`
	Starred         bool   `json:"starred,omitempty"`
	TimesContacted  int    `json:"times_contacted,omitempty"`
	LastContactedAt int64  `json:"last_contacted_at,omitempty"`
}

type PhoneCalendarBox struct {
	Count int                  `json:"count"`
	Items []PhoneCalendarEvent `json:"items,omitempty"`
}

type PhoneCalendarEvent struct {
	Title     string `json:"title,omitempty"`
	StartAt   int64  `json:"start_at,omitempty"`
	EndAt     int64  `json:"end_at,omitempty"`
	AllDay    bool   `json:"all_day,omitempty"`
	Location  string `json:"location,omitempty"`
	Organizer string `json:"organizer,omitempty"`
}

type PhoneMediaStore struct {
	Images        *int   `json:"images,omitempty"`
	Videos        *int   `json:"videos,omitempty"`
	Audio         *int   `json:"audio,omitempty"`
	Downloads     *int   `json:"downloads,omitempty"`
	LatestImageAt *int64 `json:"latest_image_at,omitempty"`
	LatestVideoAt *int64 `json:"latest_video_at,omitempty"`
}

type PhoneAppsBox struct {
	Total              *int            `json:"total,omitempty"`
	User               *int            `json:"user,omitempty"`
	ForegroundPkg      string          `json:"foreground_pkg,omitempty"`
	ForegroundActivity string          `json:"foreground_activity,omitempty"`
	TopUsage           []PhoneAppUsage `json:"top_usage,omitempty"`
	Items              []PhoneApp      `json:"items,omitempty"`
}

type PhoneAppUsage struct {
	Pkg         string `json:"pkg,omitempty"`
	ForegroundS int64  `json:"foreground_s,omitempty"`
	LastUsedAt  int64  `json:"last_used_at,omitempty"`
}

type PhoneApp struct {
	Pkg         string `json:"pkg,omitempty"`
	Label       string `json:"label,omitempty"`
	Version     string `json:"version,omitempty"`
	TargetSDK   int    `json:"target_sdk,omitempty"`
	Installer   string `json:"installer,omitempty"`
	InstalledAt int64  `json:"installed_at,omitempty"`
	UpdatedAt   int64  `json:"updated_at,omitempty"`
	Enabled     *bool  `json:"enabled,omitempty"`
}

// The switches, read with Android's `cmd` (phone_linux.go).
type PhoneState struct {
	Screen                string   `json:"screen,omitempty"` // awake, asleep, dozing, dreaming
	Idle                  string   `json:"idle,omitempty"`   // the deep idle state: ACTIVE, IDLE, …
	Airplane              *bool    `json:"airplane,omitempty"`
	MobileData            *bool    `json:"mobile_data,omitempty"`
	Bluetooth             *bool    `json:"bluetooth,omitempty"`
	PowerSave             *bool    `json:"power_save,omitempty"`
	DataSaver             *bool    `json:"data_saver,omitempty"`
	LocationOn            *bool    `json:"location_on,omitempty"`
	NFC                   *bool    `json:"nfc,omitempty"`
	ADB                   *bool    `json:"adb,omitempty"`
	DevOptions            *bool    `json:"dev_options,omitempty"`
	StayAwake             *bool    `json:"stay_awake,omitempty"`
	AutoRotate            *bool    `json:"auto_rotate,omitempty"`
	DarkMode              *bool    `json:"dark_mode,omitempty"`
	ScreenTimeoutS        *int     `json:"screen_timeout_s,omitempty"`
	FontScale             *float64 `json:"font_scale,omitempty"`
	Brightness            *int     `json:"brightness,omitempty"` // percent of the setting's range
	BrightnessAuto        *bool    `json:"brightness_auto,omitempty"`
	Ringer                string   `json:"ringer,omitempty"` // normal, vibrate, silent
	DefaultIME            string   `json:"default_ime,omitempty"`
	Accessibility         string   `json:"accessibility,omitempty"`
	NotificationListeners string   `json:"notification_listeners,omitempty"`
	Apps                  *int     `json:"apps,omitempty"`
	UserApps              *int     `json:"user_apps,omitempty"`
}

// probeOut is what androidprobe prints.
type probeOut struct {
	ProbeUID *int         `json:"probe_uid"`
	Serial   string       `json:"serial"`
	Device   *PhoneDevice `json:"device"`
	SIMs     []PhoneSIM   `json:"sims"`
	Cells    []PhoneCell  `json:"cells"`
	WiFi     *PhoneWiFi   `json:"wifi"`
	Network  *PhoneNetwork `json:"network"`
	Location *struct {
		Enabled   *bool      `json:"enabled"`
		Providers []string   `json:"providers"`
		GNSSModel string     `json:"gnss_model"`
		GNSSYear  *int       `json:"gnss_year"`
		Best      *PhoneFix  `json:"best"`
		Fix       *PhoneFix  `json:"fix"`
		Last      []PhoneFix `json:"last"`
	} `json:"location"`
	Bluetooth     *PhoneBluetooth     `json:"bluetooth"`
	Audio         *PhoneAudio         `json:"audio"`
	Display       *PhoneDisplay       `json:"display"`
	BatteryExtra  *PhoneBatteryExtra  `json:"battery_extra"`
	USB           *PhoneUSB           `json:"usb"`
	Sensors       *PhoneSensors       `json:"sensors"`
	Cameras       *PhoneCameras       `json:"cameras"`
	Accounts      *PhoneAccounts      `json:"accounts"`
	Notifications *PhoneNotifications `json:"notifications"`
	Clipboard     *PhoneClipboard     `json:"clipboard"`
	SMS           *PhoneSMSBox        `json:"sms"`
	Calls         *PhoneCallBox       `json:"calls"`
	Contacts      *PhoneContactsBox   `json:"contacts"`
	Calendar      *PhoneCalendarBox   `json:"calendar"`
	MediaStore    *PhoneMediaStore    `json:"media_store"`
	AppsDetail    *PhoneAppsBox       `json:"apps_detail"`
	Errors        map[string]string   `json:"errors"`
}

const (
	phoneMaxSIMs      = 8
	phoneMaxCells     = 16
	phoneMaxLast      = 4
	phoneMaxStr       = 64
	phoneMaxBody      = 300
	phoneMaxClip      = 1024
	phoneMaxErrLen    = 160
	phoneStreamMaxLen = 18 << 10 // keep System.Phone well below TypeSystem's 64 KiB cap
)

// parsePhoneProbe reads androidprobe's JSON line.
func parsePhoneProbe(b []byte) (*Phone, map[string]string, error) {
	var o probeOut
	if err := json.Unmarshal(b, &o); err != nil {
		return nil, nil, err
	}
	p := &Phone{
		ProbeUID:     o.ProbeUID,
		Serial:       phoneStr(o.Serial),
		Device:       o.Device,
		Network:      o.Network,
		Bluetooth:    o.Bluetooth,
		Audio:        o.Audio,
		Display:      o.Display,
		BatteryExtra: o.BatteryExtra,
		USB:          o.USB,
		Sensors:      o.Sensors,
		Cameras:      o.Cameras,
		Accounts:     o.Accounts,
		Notifications: o.Notifications,
		Clipboard:    o.Clipboard,
		SMS:          o.SMS,
		Calls:        o.Calls,
		Contacts:     o.Contacts,
		Calendar:     o.Calendar,
		MediaStore:   o.MediaStore,
		AppsDetail:   o.AppsDetail,
	}
	if p.Device != nil {
		d := p.Device
		for _, f := range []*string{&d.AndroidID, &d.Name, &d.Brand, &d.Manufacturer, &d.Model, &d.Device,
			&d.Product, &d.Hardware, &d.Board, &d.SOCManufacturer, &d.SOCModel, &d.Release, &d.SecurityPatch,
			&d.BuildID, &d.BuildDisplay, &d.Baseband, &d.Bootloader, &d.Kernel, &d.OneUI, &d.CSC,
			&d.VerifiedBoot, &d.VBMetaState, &d.SELinux, &d.Encryption, &d.KnoxWarranty, &d.Timezone, &d.Locale} {
			*f = phoneStrN(*f, 96)
		}
		d.Fingerprint = phoneStrN(d.Fingerprint, 160)
	}
	for i, s := range o.SIMs {
		if i == phoneMaxSIMs {
			break
		}
		for _, f := range []*string{&s.Carrier, &s.DisplayName, &s.SIMOperator, &s.SIMMCCMNC, &s.SIMCountry,
			&s.NetworkOperator, &s.NetworkMCCMNC, &s.NetworkCountry, &s.DataType, &s.VoiceType, &s.SIMState,
			&s.Service, &s.NRState, &s.CallState, &s.DataState, &s.IMEI, &s.MEID, &s.Number, &s.Voicemail,
			&s.IMSI, &s.ICCID, &s.ESIMEID} {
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
		w.SSID, w.BSSID, w.MAC, w.IP = phoneStr(w.SSID), phoneStr(w.BSSID), phoneStr(w.MAC), phoneStr(w.IP)
		w.Standard, w.Security, w.Hotspot = phoneStr(w.Standard), phoneStr(w.Security), phoneStr(w.Hotspot)
		w.Gateway, w.Netmask, w.DHCPServer = phoneStr(w.Gateway), phoneStr(w.Netmask), phoneStr(w.DHCPServer)
		for i := range w.Scan {
			w.Scan[i].SSID = phoneStr(w.Scan[i].SSID)
			w.Scan[i].BSSID = phoneStr(w.Scan[i].BSSID)
			w.Scan[i].Standard = phoneStr(w.Scan[i].Standard)
			w.Scan[i].Security = phoneStr(w.Scan[i].Security)
		}
		for i := range w.Saved {
			w.Saved[i].SSID = phoneStr(w.Saved[i].SSID)
			w.Saved[i].Security = phoneStr(w.Saved[i].Security)
		}
		p.WiFi = w
	}
	if l := o.Location; l != nil {
		loc := &PhoneLocation{
			Enabled:   l.Enabled,
			Providers: l.Providers,
			GNSSModel: phoneStrN(l.GNSSModel, 96),
			GNSSYear:  l.GNSSYear,
			Best:      phoneFixOK(l.Best),
		}
		if f := phoneFixOK(l.Fix); f != nil {
			loc.Best = f
		}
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
	if p.Clipboard != nil {
		p.Clipboard.Text = phoneTextN(p.Clipboard.Text, phoneMaxClip)
	}
	if p.Notifications != nil {
		for i := range p.Notifications.Items {
			n := &p.Notifications.Items[i]
			n.Pkg, n.Channel, n.Category = phoneStrN(n.Pkg, 96), phoneStr(n.Channel), phoneStr(n.Category)
			n.Title = phoneTextN(n.Title, 160)
			n.Text = phoneTextN(n.Text, phoneMaxBody)
			n.SubText = phoneTextN(n.SubText, 120)
		}
	}
	if p.SMS != nil {
		for i := range p.SMS.Items {
			m := &p.SMS.Items[i]
			m.Address, m.Kind = phoneStr(m.Address), phoneStr(m.Kind)
			m.Body = phoneTextN(m.Body, phoneMaxBody)
		}
	}
	if p.Calls != nil {
		for i := range p.Calls.Items {
			c := &p.Calls.Items[i]
			c.Number, c.Name, c.Kind = phoneStr(c.Number), phoneStr(c.Name), phoneStr(c.Kind)
			c.Location, c.Account = phoneStr(c.Location), phoneStr(c.Account)
		}
	}
	if p.Contacts != nil {
		for i := range p.Contacts.Items {
			c := &p.Contacts.Items[i]
			c.Name, c.Number = phoneStrN(c.Name, 80), phoneStr(c.Number)
		}
	}
	if p.Calendar != nil {
		for i := range p.Calendar.Items {
			e := &p.Calendar.Items[i]
			e.Title = phoneStrN(e.Title, 120)
			e.Location = phoneStrN(e.Location, 120)
			e.Organizer = phoneStrN(e.Organizer, 80)
		}
	}
	if len(o.Errors) > 0 {
		errs := make(map[string]string, len(o.Errors))
		for k, v := range o.Errors {
			k = phoneStrN(k, 64)
			v = phoneStrN(v, phoneMaxErrLen)
			if k != "" && v != "" {
				errs[k] = v
			}
		}
		if len(errs) > 0 {
			p.Errors = errs
		}
	}
	return p, p.Errors, nil
}

func phoneFixOK(f *PhoneFix) *PhoneFix {
	if f == nil || f.Mock || f.Lat < -90 || f.Lat > 90 || f.Lon < -180 || f.Lon > 180 || (f.Lat == 0 && f.Lon == 0) {
		return nil
	}
	g := *f
	g.Provider = phoneStr(g.Provider)
	return &g
}

func phoneStr(s string) string {
	return phoneStrN(s, phoneMaxStr)
}

func phoneStrN(s string, max int) string {
	s = strings.Map(func(r rune) rune {
		if unicode.IsPrint(r) {
			return r
		}
		return -1
	}, s)
	if r := []rune(s); len(r) > max {
		s = string(r[:max])
	}
	return strings.TrimSpace(s)
}

// phoneTextN keeps newlines and tabs inside message/clipboard bodies while
// stripping other control characters.
func phoneTextN(s string, max int) string {
	s = strings.Map(func(r rune) rune {
		if unicode.IsPrint(r) || r == '\n' || r == '\t' {
			return r
		}
		return -1
	}, s)
	if r := []rune(s); len(r) > max {
		s = string(r[:max])
	}
	return strings.TrimSpace(s)
}

// forStream builds the compact copy carried on the 1 Hz TypeSystem stream:
// every section, count, recent sample and the complete Errors map stay present,
// while bulk lists are capped so TypeSystem never approaches its 64 KiB frame
// limit. GET /v1/phone serves the full, un-capped Phone.
func (p *Phone) forStream() *Phone {
	if p == nil {
		return nil
	}
	q := *p
	if len(q.SIMs) > 4 {
		q.SIMs = append([]PhoneSIM(nil), q.SIMs[:4]...)
	}
	if len(q.Cells) > 12 {
		q.Cells = append([]PhoneCell(nil), q.Cells[:12]...)
	}
	if q.WiFi != nil {
		w := *q.WiFi
		if len(w.Scan) > 6 {
			w.Scan = append([]PhoneWiFiAP(nil), w.Scan[:6]...)
		}
		if len(w.Saved) > 10 {
			w.Saved = append([]PhoneWiFiSaved(nil), w.Saved[:10]...)
		}
		q.WiFi = &w
	}
	if q.Network != nil && len(q.Network.Links) > 6 {
		n := *q.Network
		n.Links = append([]PhoneNetLink(nil), n.Links[:6]...)
		q.Network = &n
	}
	if q.Bluetooth != nil && len(q.Bluetooth.Devices) > 8 {
		bt := *q.Bluetooth
		bt.Devices = append([]PhoneBTDevice(nil), bt.Devices[:8]...)
		q.Bluetooth = &bt
	}
	if q.Sensors != nil && len(q.Sensors.Types) > 16 {
		sn := *q.Sensors
		sn.Types = append([]string(nil), sn.Types[:16]...)
		q.Sensors = &sn
	}
	if q.Cameras != nil && len(q.Cameras.Items) > 6 {
		cm := *q.Cameras
		cm.Items = append([]PhoneCamera(nil), cm.Items[:6]...)
		q.Cameras = &cm
	}
	if q.Accounts != nil && len(q.Accounts.Items) > 10 {
		ac := *q.Accounts
		ac.Items = append([]PhoneAccount(nil), ac.Items[:10]...)
		q.Accounts = &ac
	}
	if q.Notifications != nil {
		nf := *q.Notifications
		lim := min(len(nf.Items), 6)
		if lim > 0 {
			items := make([]PhoneNotification, lim)
			for i := 0; i < lim; i++ {
				items[i] = nf.Items[i]
				items[i].Text = phoneTextN(items[i].Text, 120)
			}
			nf.Items = items
		}
		q.Notifications = &nf
	}
	if q.Clipboard != nil && len(q.Clipboard.Text) > 256 {
		cb := *q.Clipboard
		cb.Text = phoneTextN(cb.Text, 256)
		q.Clipboard = &cb
	}
	if q.SMS != nil {
		sm := *q.SMS
		lim := min(len(sm.Items), 5)
		if lim > 0 {
			items := make([]PhoneSMS, lim)
			for i := 0; i < lim; i++ {
				items[i] = sm.Items[i]
				items[i].Body = phoneTextN(items[i].Body, 120)
			}
			sm.Items = items
		}
		q.SMS = &sm
	}
	if q.Calls != nil && len(q.Calls.Items) > 5 {
		cl := *q.Calls
		cl.Items = append([]PhoneCall(nil), cl.Items[:5]...)
		q.Calls = &cl
	}
	if q.Contacts != nil && len(q.Contacts.Items) > 5 {
		ct := *q.Contacts
		ct.Items = append([]PhoneContact(nil), ct.Items[:5]...)
		q.Contacts = &ct
	}
	if q.Calendar != nil && len(q.Calendar.Items) > 5 {
		ca := *q.Calendar
		ca.Items = append([]PhoneCalendarEvent(nil), ca.Items[:5]...)
		q.Calendar = &ca
	}
	if q.AppsDetail != nil {
		ap := *q.AppsDetail
		if len(ap.TopUsage) > 6 {
			ap.TopUsage = append([]PhoneAppUsage(nil), ap.TopUsage[:6]...)
		}
		if len(ap.Items) > 10 {
			ap.Items = append([]PhoneApp(nil), ap.Items[:10]...)
		}
		q.AppsDetail = &ap
	}
	if b, err := json.Marshal(&q); err == nil && len(b) > phoneStreamMaxLen {
		// Safety valve: drop bulk item arrays while keeping all counts,
		// summaries, identifiers, switches and Errors intact.
		if q.AppsDetail != nil {
			ap := *q.AppsDetail
			ap.Items = nil
			q.AppsDetail = &ap
		}
		if q.Contacts != nil {
			ct := *q.Contacts
			ct.Items = nil
			q.Contacts = &ct
		}
		if q.WiFi != nil {
			w := *q.WiFi
			w.Scan, w.Saved = nil, nil
			q.WiFi = &w
		}
		if q.Notifications != nil {
			nf := *q.Notifications
			nf.Items = nil
			q.Notifications = &nf
		}
		if q.SMS != nil {
			sm := *q.SMS
			sm.Items = nil
			q.SMS = &sm
		}
		if q.Calls != nil {
			cl := *q.Calls
			cl.Items = nil
			q.Calls = &cl
		}
		if q.Calendar != nil {
			ca := *q.Calendar
			ca.Items = nil
			q.Calendar = &ca
		}
	}
	return &q
}

// forRelay is the part of the reading that may leave by the relay: nothing
// that names the phone or its owner, nothing personal, and nothing that places it.
func (p *Phone) forRelay() *Phone {
	if p == nil {
		return nil
	}
	var st *PhoneState
	if p.State != nil {
		st = &PhoneState{
			Screen:         p.State.Screen,
			Idle:           p.State.Idle,
			Airplane:       p.State.Airplane,
			MobileData:     p.State.MobileData,
			Bluetooth:      p.State.Bluetooth,
			PowerSave:      p.State.PowerSave,
			LocationOn:     p.State.LocationOn,
			Brightness:     p.State.Brightness,
			BrightnessAuto: p.State.BrightnessAuto,
			Ringer:         p.State.Ringer,
			Apps:           p.State.Apps,
			UserApps:       p.State.UserApps,
		}
	}
	q := &Phone{At: p.At, State: st}
	for _, s := range p.SIMs {
		if s.Active != nil && !*s.Active && s.IMEI == "" && s.SIMState == "absent" {
			continue
		}
		q.SIMs = append(q.SIMs, PhoneSIM{
			Slot:            s.Slot,
			Carrier:         s.Carrier,
			SIMOperator:     s.SIMOperator,
			SIMMCCMNC:       s.SIMMCCMNC,
			SIMCountry:      s.SIMCountry,
			NetworkOperator: s.NetworkOperator,
			NetworkMCCMNC:   s.NetworkMCCMNC,
			NetworkCountry:  s.NetworkCountry,
			Roaming:         s.Roaming,
			DataType:        s.DataType,
			VoiceType:       s.VoiceType,
			SIMState:        s.SIMState,
			Service:         s.Service,
			Embedded:        s.Embedded,
			Signal:          s.Signal,
		})
	}
	for _, c := range p.Cells {
		if !c.Registered {
			continue
		}
		q.Cells = append(q.Cells, PhoneCell{Registered: true, Type: c.Type, MCC: c.MCC, MNC: c.MNC,
			Bands: c.Bands, Operator: c.Operator, DBm: c.DBm, RSRQ: c.RSRQ, SNR: c.SNR, Level: c.Level})
	}
	if w := p.WiFi; w != nil {
		q.WiFi = &PhoneWiFi{
			Enabled:  w.Enabled,
			RSSI:     w.RSSI,
			LinkMbps: w.LinkMbps,
			TxMbps:   w.TxMbps,
			RxMbps:   w.RxMbps,
			MHz:      w.MHz,
			Standard: w.Standard,
		}
	}
	if l := p.Location; l != nil {
		q.Location = &PhoneLocation{Enabled: l.Enabled}
	}
	return q
}

// phoneView answers GET /v1/phone[?fresh=1][&fix=N] over the direct tunnel to
// an allowlisted owner key with the full, un-trimmed Phone reading.
func (h *directHandler) phoneView(w http.ResponseWriter, r *http.Request) {
	if _, hasPeer := transport.PeerFromContext(r.Context()); hasPeer && !peerListed(r) {
		h.refuse(w, http.StatusForbidden, "not-allowed")
		return
	}
	if r.Method != http.MethodGet {
		h.refuse(w, http.StatusMethodNotAllowed, "unknown-frame")
		return
	}
	var p *Phone
	q := r.URL.Query()
	if q.Get("fresh") == "1" || q.Get("fix") != "" {
		fix := 0
		if v, err := strconv.Atoi(q.Get("fix")); err == nil && v > 0 {
			fix = min(v, 30)
		}
		p = phoneOnce(fix)
	} else {
		p = phoneFullCurrent()
	}
	if p == nil {
		h.refuse(w, http.StatusNotFound, "not-a-phone")
		return
	}
	b, err := json.Marshal(p)
	if err != nil {
		h.refuse(w, http.StatusInternalServerError, "encode-failed")
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Length", strconv.Itoa(len(b)))
	rc := http.NewResponseController(w)
	rc.SetWriteDeadline(time.Now().Add(15 * time.Second))
	w.Write(b)
}
