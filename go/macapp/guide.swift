// The guide of "subnsub", the app the helper is listed under on a Mac: a small
// window beside System Settings that says, step by step, how Full Disk Access
// is turned on for subnsub, and holds what is dragged into the list.
//
// A page of the dashboard has the helper open System Settings on the Mac
// (access.go). Out! shows its own guide there where it runs; where it does not,
// the helper starts this one (guide_darwin.go), a program of its own beside
// launcher.c, which stays as small as it was:
//
//   subnsub-guide -file FILE -sock SOCKET
//
// FILE is what the list is to hold: this app, or the helper's own file where
// that answers for itself (launcher.c, -own). Nothing else is taken: a window
// with the company's name on it must not be a way to have another program let
// at everything. SOCKET is the helper's put.sock, asked each second whether the
// switch is on; that outlasts the helper, which macOS 27.3 quits on the way.
//
// It needs no permission. The list of windows says where System Settings is and
// what lies over it, by size alone; which page it is on is not told, so the
// first two steps are both written whole until the panel behind + is seen.
//
// The steps, the sizes and what the windows mean are Out!'s
// (input/Sources/Out/PermissionGuide.swift), and its words are in guide.json.
// macapp.sh builds it for macOS 12 and later.

import AppKit
import Security
import SwiftUI

// MARK: - Words

enum Words {
    private static let table: [String: [String: String]] = {
        guard let url = Bundle.main.url(forResource: "guide", withExtension: "json"), let data = try? Data(contentsOf: url) else { return [:] }
        return (try? JSONDecoder().decode([String: [String: String]].self, from: data)) ?? [:]
    }()
    private static let mine: [String: String] = {
        let have = ["en"] + table.keys.sorted()
        return table[Bundle.preferredLocalizations(from: have, forPreferences: Locale.preferredLanguages).first ?? "en"] ?? [:]
    }()

    static func text(_ english: String) -> String { mine[english] ?? english }

    // The names of buttons and lists as System Settings writes them on this Mac. Info.plist's
    // CFBundleAllowMixedLocalizations has them in the user's language, not in this app's.
    private static let settings = Bundle(path: "/System/Library/ExtensionKit/Extensions/SecurityPrivacyExtension.appex")
    static func settings(_ key: String, _ english: String) -> String {
        let found = settings?.localizedString(forKey: key, value: "\u{1}", table: nil) ?? ""
        return found.isEmpty || found == "\u{1}" ? text(english) : found
    }

    /// A sentence with what is to be clicked in it set apart from the words around.
    static func line(_ english: String, _ names: String...) -> Text {
        let open: Character = "\u{E000}", close: Character = "\u{E001}"
        let whole = String(format: text(english), arguments: names.map { "\(open)\($0)\(close)" as CVarArg })
        var out = Text(verbatim: ""), piece = ""
        for c in whole {
            if c == open {
                out = out + Text(verbatim: piece).foregroundColor(.secondary); piece = ""
            } else if c == close {
                out = out + Text(verbatim: piece).fontWeight(.medium).foregroundColor(.primary); piece = ""
            } else { piece.append(c) }
        }
        return out + Text(verbatim: piece).foregroundColor(.secondary)
    }
}

// MARK: - What the list is to hold

struct Listed {
    let file: URL
    let name: String

    // What sign-darwin.sh signs every release of the helper as (launcher.c).
    private static let helper = "identifier \"com.subnsub.helper\" and certificate root = H\"48400064df8062436ac6e9db1091d76aff6509a4\""

    // kSecCSNoNetworkAccess, which Swift is not given.
    private static let noNetwork: UInt32 = 1 << 29

    init?(_ path: String) {
        let url = URL(fileURLWithPath: path).resolvingSymlinksInPath()
        if url.path == Bundle.main.bundleURL.resolvingSymlinksInPath().path {
            file = url; name = "subnsub"
            return
        }
        var code: SecStaticCode?, want: SecRequirement?
        guard SecStaticCodeCreateWithPath(url as CFURL, [], &code) == errSecSuccess, let code,
              SecRequirementCreateWithString(Self.helper as CFString, [], &want) == errSecSuccess, let want,
              SecStaticCodeCheckValidity(code, SecCSFlags(rawValue: kSecCSStrictValidate | Self.noNetwork), want) == errSecSuccess
        else { return nil }
        file = url; name = url.lastPathComponent
    }
}

// MARK: - Whether it is on

enum Helper {
    /// The helper's own word for it (manage.go, "state"); nil while it does not answer.
    static func full(_ path: String) -> Bool? {
        var address = sockaddr_un()
        address.sun_family = sa_family_t(AF_UNIX)
        let bytes = Array(path.utf8)
        guard !bytes.isEmpty, bytes.count < MemoryLayout.size(ofValue: address.sun_path) else { return nil }
        withUnsafeMutableBytes(of: &address.sun_path) { $0.copyBytes(from: bytes) }
        let fd = socket(AF_UNIX, SOCK_STREAM, 0)
        guard fd >= 0 else { return nil }
        defer { close(fd) }
        var wait = timeval(tv_sec: 4, tv_usec: 0), on: Int32 = 1
        setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &wait, socklen_t(MemoryLayout<timeval>.size))
        setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &wait, socklen_t(MemoryLayout<timeval>.size))
        setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &on, socklen_t(MemoryLayout<Int32>.size))
        let joined = withUnsafePointer(to: &address) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { connect(fd, $0, socklen_t(MemoryLayout<sockaddr_un>.size)) }
        }
        guard joined == 0 else { return nil }
        let ask = Array("{\"op\":\"manage\",\"what\":\"state\"}\n".utf8)
        guard write(fd, ask, ask.count) == ask.count else { return nil }
        var answer = Data(), piece = [UInt8](repeating: 0, count: 8192)
        while answer.count < 1 << 20, answer.last != 10 {
            let n = read(fd, &piece, piece.count)
            guard n > 0 else { break }
            answer.append(contentsOf: piece[0..<n])
        }
        let state = (try? JSONSerialization.jsonObject(with: answer)) as? [String: Any]
        return (state?["disk"] as? [String: Any])?["full"] as? Bool
    }
}

// MARK: - The steps

/// From macOS 27.3 a program is added to the list by hand, past warnings and a password; before
/// it, the list has it, switched off, once it was refused something (access.go).
let stepped = ProcessInfo.processInfo.isOperatingSystemAtLeast(OperatingSystemVersion(majorVersion: 27, minorVersion: 3, patchVersion: 0))

/// The step at which the file is dragged from here, where there is one.
let dragStep = 2

func steps(_ name: String, stepped: Bool) -> [Text] {
    let password = Words.line("Use Touch ID or enter the password")
    guard stepped else { return [Words.line("Turn on %@", name), password] }
    // Seen on 27.3.1 as far as the panel (2026-12-28). What follows it is read from System Settings'
    // own words, as in Out!'s guide.
    return [
        Words.line("Click %@", Words.settings("ALL_FILES", "Full Disk Access")),
        Words.line("If %1$@ is in the list, turn it on. If not, click %2$@ below the list", name, "+"),
        Words.line("Drag %1$@ from here into the window that opened, then click %2$@", name, Words.settings("APP_PICKER_ADD", "Add")),
        Words.line("Click %@", Words.settings("FDA_ASK_BYPASS", "Bypass System Protections")),
        Words.line("Read each warning, then click %@", Words.settings("FDA_REVIEW_ALLOW", "Turn On Full Disk Access")),
        password,
        Words.line("If macOS asks to quit %1$@, click %2$@", name, Words.settings("ALL_FILES_FDA_WARNING_QUIT_NOW", "Quit Now")),
    ]
}

@MainActor
final class Progress: ObservableObject {
    @Published var step = 0
    /// On: every step is ticked.
    @Published var finished = false
    /// The guide is at the left of System Settings, which is then to its right.
    @Published var atLeft = false
}

/// What lies over System Settings' window, by size (measured on macOS 27.3, 2026-12-20): the sheet
/// is 540 wide, 338 tall and then 791 with the warnings; what asks for Touch ID or the password is
/// 260 x 321; the panel an app is chosen in is 894 x 448.
struct Over: Equatable {
    var sheet: CGFloat = 0
    var small = false
    var chooser = false
}

/// Which step those windows speak for, as they come and go.
struct Watch {
    private var sawPassword = false, passwordGone = false, onPage = false
    private var firstSheet: CGFloat = 0

    mutating func step(_ over: Over, stepped: Bool) -> Int {
        guard stepped else { return over.small ? 1 : 0 }
        if over.small {
            // A small window again, after the password's went and no sheet was left: the offer to quit.
            if passwordGone, over.sheet == 0 { return dragStep + 4 }
            sawPassword = true; passwordGone = false
            return dragStep + 3
        }
        if sawPassword { passwordGone = true; return dragStep + 4 }
        if over.sheet > 0 {
            onPage = true
            if firstSheet == 0 { firstSheet = over.sheet }
            return over.sheet > firstSheet * 1.4 ? dragStep + 2 : dragStep + 1
        }
        firstSheet = 0
        if over.chooser { onPage = true; return dragStep }
        return onPage ? 1 : 0
    }
}

// MARK: - What it looks like

enum Look {
    static let width: CGFloat = 294, corner: CGFloat = 24, gap: CGFloat = 8, fade = 0.3, response = 0.32
    static let good = Color(nsColor: NSColor(name: nil) { appearance in
        appearance.bestMatch(from: [.darkAqua, .aqua]) == .darkAqua
            ? NSColor(red: 0.30, green: 0.86, blue: 0.47, alpha: 1) : NSColor(red: 0.11, green: 0.60, blue: 0.29, alpha: 1)
    })
    @MainActor static var still: Bool { NSWorkspace.shared.accessibilityDisplayShouldReduceMotion }
}

struct StepRow: View {
    enum Stage { case done, now, later }
    let number: Int
    let text: Text
    let stage: Stage
    /// Written whole though it is not the one to do yet.
    let whole: Bool
    let space: Namespace.ID

    var body: some View {
        let now = stage == .now
        HStack(alignment: .top, spacing: 8) {
            ZStack {
                if now {
                    Circle().fill(Color.primary).matchedGeometryEffect(id: "dot", in: space).frame(width: 10, height: 10)
                } else if stage == .done {
                    Image(systemName: "checkmark").font(.system(size: 9, weight: .bold)).foregroundColor(Look.good)
                } else {
                    Text(verbatim: "\(number)").font(.system(size: 10.5, weight: .medium).monospacedDigit()).foregroundColor(.secondary)
                }
            }
            .frame(width: 18, height: 18)
            text.font(.system(size: now ? 13.5 : whole ? 12.5 : 11.5))
                .lineLimit(now || whole ? nil : 1)
                .fixedSize(horizontal: false, vertical: true)
                .opacity(now || whole ? 1 : 0.6)
                .padding(.top, now ? 0 : whole ? 1 : 2)
        }
        .padding(.horizontal, 8)
        .padding(.vertical, now ? 9 : whole ? 7 : 3)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(RoundedRectangle(cornerRadius: 10, style: .continuous).fill(Color.accentColor.opacity(now ? 0.13 : 0)))
        .accessibilityElement(children: .combine)
    }
}

struct GuideView: View {
    let listed: Listed
    var stepped = true
    @ObservedObject var progress: Progress
    var onClose: () -> Void = {}
    var onNext: () -> Void = {}
    /// Not in a picture of the guide, which cannot draw what takes the drag.
    var draggable = false
    @Namespace private var space

    var body: some View {
        let steps = steps(listed.name, stepped: stepped)
        let now = progress.finished ? steps.count : min(progress.step, steps.count - 1)
        VStack(alignment: .leading, spacing: 0) {
            HStack(spacing: 8) {
                Button(action: onClose) {
                    Image(systemName: "xmark")
                        .font(.system(size: 10, weight: .semibold))
                        .frame(width: 22, height: 22)
                        .background(Circle().fill(Color.primary.opacity(0.08)))
                        .contentShape(Circle())
                }
                .buttonStyle(.plain)
                .accessibilityLabel(Text(verbatim: Words.text("Close")))
                Text(verbatim: String(format: Words.text("Allow %@"), Words.settings("ALL_FILES", "Full Disk Access")))
                    .font(.system(size: 14, weight: .semibold))
                    .fixedSize(horizontal: false, vertical: true)
                Spacer(minLength: 0)
                ZStack {
                    if progress.finished {
                        Image(systemName: "checkmark.circle.fill").font(.system(size: 22)).foregroundColor(Look.good)
                            .transition(.scale(scale: 0.3).combined(with: .opacity))
                    } else {
                        Image(nsImage: NSWorkspace.shared.icon(forFile: Bundle.main.bundlePath)).resizable()
                            .transition(.opacity)
                    }
                }
                .frame(width: 26, height: 26)
                .accessibilityHidden(true)
            }
            .padding(12)
            Divider()
            VStack(alignment: .leading, spacing: 2) {
                ForEach(Array(steps.enumerated()), id: \.offset) { index, step in
                    StepRow(number: index + 1, text: step, stage: index < now ? .done : index == now ? .now : .later,
                            whole: stepped && now == 0 && index == 1, space: space)
                }
            }
            .padding(8)
            .contentShape(Rectangle())
            .onTapGesture { onNext() }
            if stepped, now == dragStep {
                let icon = NSWorkspace.shared.icon(forFile: listed.file.path)
                HStack(spacing: 10) {
                    if progress.atLeft { Image(nsImage: icon).resizable().frame(width: 26, height: 26) }
                    else { Image(systemName: "arrow.left").foregroundColor(.secondary); Image(nsImage: icon).resizable().frame(width: 26, height: 26) }
                    Text(verbatim: listed.name).font(.system(size: 13)).lineLimit(1).truncationMode(.middle)
                    Spacer(minLength: 0)
                    if progress.atLeft { Image(systemName: "arrow.right").foregroundColor(.secondary) }
                }
                .padding(9)
                .background(RoundedRectangle(cornerRadius: 10, style: .continuous).fill(Color.primary.opacity(0.07)))
                .overlay { if draggable { DragSource(icon: icon, file: listed.file) } }
                .padding([.horizontal, .bottom], 12)
            }
        }
        .frame(width: Look.width)
        .animation(Look.still ? nil : .spring(response: 0.46, dampingFraction: 0.62), value: now)
    }
}

struct DragSource: NSViewRepresentable {
    let icon: NSImage
    let file: URL

    func makeNSView(context: Context) -> DragView {
        let view = DragView()
        view.icon = icon
        view.file = file
        return view
    }

    func updateNSView(_ view: DragView, context: Context) {}
}

final class DragView: NSView, NSDraggingSource {
    var icon: NSImage?
    var file: URL?

    override func acceptsFirstMouse(for event: NSEvent?) -> Bool { true }

    override func mouseDragged(with event: NSEvent) {
        guard let file else { return }
        let item = NSDraggingItem(pasteboardWriter: file as NSURL)
        let point = convert(event.locationInWindow, from: nil)
        item.setDraggingFrame(CGRect(x: point.x - 24, y: point.y - 24, width: 48, height: 48), contents: icon)
        beginDraggingSession(with: [item], event: event, source: self)
    }

    func draggingSession(_ session: NSDraggingSession, sourceOperationMaskFor context: NSDraggingContext) -> NSDragOperation {
        [.copy, .link, .generic]
    }
}

// MARK: - Beside System Settings

struct Seen {
    var frame: CGRect
    var number: Int
    var isAboveGuide: Bool
    var over = Over()
    var chooser: CGRect?
}

@MainActor
var settingsApp: NSRunningApplication? { NSRunningApplication.runningApplications(withBundleIdentifier: "com.apple.systempreferences").first }

/// System Settings' window and what is over it; nil while it is not on the screen.
@MainActor
func settingsWindow(guide: Int?) -> Seen? {
    guard let app = settingsApp, let primary = NSScreen.screens.first,
          let list = CGWindowListCopyWindowInfo([.optionOnScreenOnly, .excludeDesktopElements], kCGNullWindowID) as? [[String: Any]]
    else { return nil }
    func turned(_ r: CGRect) -> CGRect { CGRect(x: r.minX, y: primary.frame.maxY - r.maxY, width: r.width, height: r.height) }
    var windows: [(rect: CGRect, number: Int, index: Int)] = [], guideIndex: Int?
    for (index, info) in list.enumerated() {
        let number = (info[kCGWindowNumber as String] as? NSNumber)?.intValue ?? 0
        if number == guide { guideIndex = index }
        guard (info[kCGWindowOwnerPID as String] as? NSNumber)?.int32Value == app.processIdentifier,
              (info[kCGWindowLayer as String] as? NSNumber)?.intValue == 0,
              let bounds = info[kCGWindowBounds as String] as? NSDictionary, let rect = CGRect(dictionaryRepresentation: bounds),
              rect.width > 150, rect.height > 150 else { continue }
        windows.append((rect, number, index))
    }
    // The window itself is the one furthest back: its sheet, which may be the larger, lies over it.
    guard let best = windows.last(where: { $0.rect.width > 300 && $0.rect.height > 300 }) else { return nil }
    var over = Over(), chooser: CGRect?
    for window in windows where window.number != best.number {
        if window.rect.width >= 700 { over.chooser = true; chooser = turned(window.rect) }
        else if window.rect.width >= 400 { over.sheet = max(over.sheet, window.rect.height) }
        else { over.small = true }
    }
    return Seen(frame: turned(best.rect), number: best.number, isAboveGuide: guideIndex.map { best.index < $0 } ?? true, over: over, chooser: chooser)
}

/// One coordinate that follows where it should be, without going past it.
struct Spring {
    var value: CGFloat
    var velocity: CGFloat = 0

    mutating func step(to target: CGFloat, dt: Double) {
        let omega = 2 * Double.pi / Look.response, offset = Double(value - target), decay = exp(-omega * dt)
        let k = Double(velocity) + omega * offset
        value = target + CGFloat((offset + k * dt) * decay)
        velocity = CGFloat((Double(velocity) - k * omega * dt) * decay)
        if abs(value - target) < 0.3, abs(velocity) < 1 { value = target; velocity = 0 }
    }
}

final class GuidePanel: NSPanel {
    override var canBecomeKey: Bool { false }
    override var canBecomeMain: Bool { false }
}

@MainActor
final class Guide {
    private let listed: Listed, sock: String
    private let progress = Progress()
    private var panel: GuidePanel?
    private var host: NSHostingView<GuideView>?
    private var size = CGSize.zero
    private var springX = Spring(value: 0), springY = Spring(value: 0)
    private var watch = Watch(), watched = 0, backSince: Double?
    private var timer: Timer?
    private let began = CACurrentMediaTime()
    private var lastTick = 0.0, nextLook = 0.0, movedAt = 0.0, goneSince: Double?, lastTarget = CGRect.zero
    private var full = false, answered = CACurrentMediaTime(), leaving = false

    init(listed: Listed, sock: String) {
        self.listed = listed
        self.sock = sock
    }

    func start() {
        let sock = sock
        Thread.detachNewThread { [weak self] in
            while true {
                let full = Helper.full(sock)
                DispatchQueue.main.async { MainActor.assumeIsolated { self?.heard(full) } }
                Thread.sleep(forTimeInterval: 1)
            }
        }
        let timer = Timer(timeInterval: 1.0 / 60, repeats: true) { [weak self] _ in MainActor.assumeIsolated { self?.tick() } }
        RunLoop.main.add(timer, forMode: .common)
        self.timer = timer
    }

    private func heard(_ now: Bool?) {
        guard let now else { return }
        answered = CACurrentMediaTime()
        if now, !full { full = true; finish() }
    }

    private func tick() {
        let now = CACurrentMediaTime()
        guard !leaving, now >= nextLook else { return }
        // Half an hour, or the helper gone for two minutes: nobody is at it any more.
        if now - began > 1800 || now - answered > 120 { leave(); return }
        guard let seen = settingsWindow(guide: panel?.windowNumber) else {
            // Minimized, or on another Space: the guide waits with it. Quit, or never opened: it goes.
            panel?.orderOut(nil)
            nextLook = now + 0.15
            if settingsApp != nil, panel != nil { goneSince = nil; return }
            if goneSince == nil { goneSince = now }
            if now - (goneSince ?? now) > (panel == nil ? 20 : 1) { leave() }
            return
        }
        goneSince = nil
        guard let panel else { nextLook = now + 0.35; if now - began > 0.35 { show(seen) }; return }
        if seen.isAboveGuide || !panel.isVisible { panel.order(.above, relativeTo: seen.number) }
        if !progress.finished { look(seen.over, now: now) }
        if let fit = host?.fittingSize, fit.height > 1 { size = fit }
        // Beside the panel the file is dragged into as well, which would lie over the guide.
        let target = place(seen.chooser.map { seen.frame.union($0) } ?? seen.frame)
        if target != lastTarget { lastTarget = target; movedAt = now }
        let dt = min(max(now - lastTick, 1.0 / 240), 1.0 / 30)
        lastTick = now
        if Look.still { springX = Spring(value: target.minX); springY = Spring(value: target.minY) }
        springX.step(to: target.minX, dt: dt)
        springY.step(to: target.minY, dt: dt)
        let frame = CGRect(x: springX.value, y: springY.value, width: target.width, height: target.height)
        if frame != panel.frame { panel.setFrame(frame, display: false) }
        // Eight looks a second while nothing moves.
        nextLook = now - movedAt > 1 && frame == target ? now + 0.12 : 0
    }

    /// On at once to the step the windows speak for, back only when they have for a while: between one
    /// of them going and the next coming there is nothing for a moment.
    private func look(_ over: Over, now: Double) {
        let step = watch.step(over, stepped: stepped)
        if step < watched {
            if backSince == nil { backSince = now }
            guard now - (backSince ?? now) > 0.6 else { return }
        }
        backSince = nil
        if step != watched { watched = step; progress.step = step }
    }

    /// The right of System Settings, or else its left, level with its middle.
    private func place(_ settings: CGRect) -> CGRect {
        let center = CGPoint(x: settings.midX, y: settings.midY)
        guard let screen = NSScreen.screens.first(where: { $0.frame.contains(center) }) ?? NSScreen.main ?? NSScreen.screens.first else { return lastTarget }
        let room = screen.visibleFrame
        var x = settings.maxX + Look.gap, left = false
        if x + size.width > room.maxX {
            x = settings.minX - Look.gap - size.width
            left = x >= room.minX
            if !left { x = room.maxX - size.width - Look.gap }
        }
        if progress.atLeft != left { progress.atLeft = left }
        let y = max(room.minY + Look.gap, min(settings.midY - size.height / 2, room.maxY - size.height - Look.gap))
        return CGRect(x: x, y: y, width: size.width, height: size.height).integral
    }

    private func show(_ seen: Seen) {
        let view = GuideView(listed: listed, stepped: stepped, progress: progress, onClose: { [weak self] in self?.leave() },
                             onNext: { [weak self] in self?.next() }, draggable: true)
        let host = NSHostingView(rootView: view)
        size = host.fittingSize
        let frame = place(seen.frame)
        let panel = GuidePanel(contentRect: frame, styleMask: [.borderless, .nonactivatingPanel], backing: .buffered, defer: false)
        panel.isReleasedWhenClosed = false
        panel.animationBehavior = .none
        panel.isOpaque = false
        panel.backgroundColor = .clear
        panel.hasShadow = true
        panel.hidesOnDeactivate = false
        panel.isFloatingPanel = false
        panel.level = .normal
        panel.collectionBehavior = [.fullScreenAuxiliary, .ignoresCycle]
        let glass = NSVisualEffectView(frame: CGRect(origin: .zero, size: frame.size))
        glass.material = .popover
        glass.blendingMode = .behindWindow
        glass.state = .active
        glass.maskImage = mask(Look.corner)
        host.frame = glass.bounds
        host.autoresizingMask = [.width, .height]
        glass.addSubview(host)
        panel.contentView = glass
        panel.alphaValue = 0
        panel.order(.above, relativeTo: seen.number)
        self.host = host
        self.panel = panel
        springX = Spring(value: frame.minX)
        springY = Spring(value: frame.minY)
        lastTarget = frame
        movedAt = CACurrentMediaTime()
        NSAnimationContext.runAnimationGroup { $0.duration = Look.fade; panel.animator().alphaValue = 1 }
    }

    /// A click on the steps: on to the next, where the windows did not say it.
    private func next() {
        guard !progress.finished, progress.step < steps(listed.name, stepped: stepped).count - 1 else { return }
        progress.step += 1
    }

    private func finish() {
        guard !leaving else { return }
        guard let panel, panel.isVisible else { leave(); return }
        progress.finished = true
        DispatchQueue.main.asyncAfter(deadline: .now() + 1.2) { MainActor.assumeIsolated { self.leave() } }
    }

    private func leave() {
        guard !leaving else { return }
        leaving = true
        guard let panel, panel.isVisible else { exit(0) }
        NSAnimationContext.runAnimationGroup({ $0.duration = Look.fade; panel.animator().alphaValue = 0 }, completionHandler: { exit(0) })
    }

    /// A continuous corner runs further along the edge than its radius: the part that stretches
    /// starts past it.
    private func mask(_ radius: CGFloat) -> NSImage {
        let inset = (radius * 1.6).rounded(.up), side = inset * 2 + 1
        let image = NSImage(size: NSSize(width: side, height: side), flipped: false) { rect in
            guard let context = NSGraphicsContext.current?.cgContext else { return false }
            context.setFillColor(NSColor.black.cgColor)
            context.addPath(Path(roundedRect: rect, cornerRadius: radius, style: .continuous).cgPath)
            context.fillPath()
            return true
        }
        image.capInsets = NSEdgeInsets(top: inset, left: inset, bottom: inset, right: inset)
        image.resizingMode = .stretch
        return image
    }
}

// MARK: - The program

#if !PICTURES
@main
enum Program {
    @MainActor static var guide: Guide?

    @MainActor static func main() {
        let words = CommandLine.arguments
        func value(_ name: String) -> String { words.firstIndex(of: name).flatMap { $0 + 1 < words.count ? words[$0 + 1] : nil } ?? "" }
        guard value("-file").hasPrefix("/"), value("-sock").hasPrefix("/") else {
            fputs("subnsub-guide is started by subnsub; it has nothing to show by itself.\n", stderr)
            exit(64)
        }
        guard let listed = Listed(value("-file")) else {
            fputs("subnsub-guide: \(value("-file")) is not the program SUB&SUB signed; no guide to it\n", stderr)
            exit(77)
        }
        // One at a time: a second one started while this is up leaves it to this.
        if let own = Bundle.main.executablePath {
            let lock = open(own, O_RDONLY | O_CLOEXEC)
            if lock >= 0, flock(lock, LOCK_EX | LOCK_NB) != 0 { exit(0) }
        }
        let app = NSApplication.shared
        app.setActivationPolicy(.accessory)
        let guide = Guide(listed: listed, sock: value("-sock"))
        self.guide = guide
        guide.start()
        app.run()
    }
}
#endif
