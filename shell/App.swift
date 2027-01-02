import UIKit
import WebKit
import CryptoKit
import UserNotifications
import UniformTypeIdentifiers
import Security

// Generic viewer: opens an encrypted content pack chosen on the device. Contains no content of its own.

// MARK: storage

enum Store {
    static let dir: URL = {
        let d = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask)[0]
        try? FileManager.default.createDirectory(at: d, withIntermediateDirectories: true)
        return d
    }()
    static let pack = dir.appendingPathComponent("pack.bin"), state = dir.appendingPathComponent("state.bin"), keyFile = dir.appendingPathComponent("key.bin")
    private static let query: [String: Any] = [kSecClass as String: kSecClassGenericPassword, kSecAttrAccount as String: "pack-key"]

    static func saveKey(_ k: Data) {
        SecItemDelete(query as CFDictionary)
        var q = query
        q[kSecValueData as String] = k
        q[kSecAttrAccessible as String] = kSecAttrAccessibleWhenUnlockedThisDeviceOnly
        // Some re-signed builds have no keychain access: then the key stays in a file that iOS locks with the phone.
        if SecItemAdd(q as CFDictionary, nil) == errSecSuccess { try? FileManager.default.removeItem(at: keyFile) }
        else { try? k.write(to: keyFile, options: [.atomic, .completeFileProtection]) }
    }
    static func loadKey() -> Data? {
        var q = query, r: CFTypeRef?
        q[kSecReturnData as String] = true
        return SecItemCopyMatching(q as CFDictionary, &r) == errSecSuccess ? r as? Data : try? Data(contentsOf: keyFile)
    }
    static func clear() {
        SecItemDelete(query as CFDictionary)
        try? FileManager.default.removeItem(at: pack)
        try? FileManager.default.removeItem(at: keyFile)
    }
}

/// File layout: 1 byte salt length, salt, then AES-256-GCM (12 bytes IV, data, 16 bytes tag). Key: SHA-256 of salt and code.
func derive(_ code: String, _ file: Data) -> Data? {
    let c = code.uppercased().filter { $0.isASCII && ($0.isLetter || $0.isNumber) }
    guard c.count == 24, let n = file.first.map(Int.init), file.count > n + 29 else { return nil }
    return Data(SHA256.hash(data: file.subdata(in: 1..<1 + n) + Data(c.utf8)))
}

/// Decrypted only in memory. Layout after AES-256-GCM: 4 bytes index length, JSON index, files one after another.
final class Pack {
    private let body: Data, base: Int, files: [String: [Int]]
    let hosts: [String], apps: [String: String], key: Data

    init?(sealed: Data, key: Data) {
        guard let s = sealed.first.map(Int.init), sealed.count > s + 29,
              let box = try? AES.GCM.SealedBox(combined: sealed.subdata(in: 1 + s..<sealed.count)),
              let d = try? AES.GCM.open(box, using: SymmetricKey(data: key)), d.count > 4 else { return nil }
        let n = d.prefix(4).reduce(0) { $0 << 8 | Int($1) }
        guard d.count >= 4 + n,
              let j = (try? JSONSerialization.jsonObject(with: d.subdata(in: 4..<4 + n))) as? [String: Any],
              let f = j["files"] as? [String: [Int]] else { return nil }
        body = d; base = 4 + n; files = f; self.key = key
        hosts = j["hosts"] as? [String] ?? []; apps = j["apps"] as? [String: String] ?? [:]
    }
    func file(_ name: String) -> Data? {
        guard let p = files[name], p.count == 2, p[0] >= 0, p[1] >= 0, base + p[0] + p[1] <= body.count else { return nil }
        return body.subdata(in: base + p[0]..<base + p[0] + p[1])
    }
}

// MARK: pages from the pack

final class PackHandler: NSObject, WKURLSchemeHandler {
    let pack: Pack
    init(_ p: Pack) { pack = p }
    func webView(_ w: WKWebView, start t: WKURLSchemeTask) {
        guard let u = t.request.url else { return }
        let name = String(u.path.dropFirst()), d = pack.file(name)
        let mime = ["html": "text/html", "js": "text/javascript", "css": "text/css", "svg": "image/svg+xml", "webp": "image/webp",
                    "jpg": "image/jpeg", "png": "image/png", "woff2": "font/woff2"][(name as NSString).pathExtension] ?? "application/octet-stream"
        let r = HTTPURLResponse(url: u, statusCode: d == nil ? 404 : 200, httpVersion: "HTTP/1.1",
                                headerFields: ["Content-Type": mime + (mime.hasPrefix("text") ? "; charset=utf-8" : ""), "Content-Length": "\(d?.count ?? 0)"])!
        t.didReceive(r); t.didReceive(d ?? Data()); t.didFinish()
    }
    func webView(_ w: WKWebView, stop t: WKURLSchemeTask) {}
}

// MARK: page

final class PageController: UIViewController, WKUIDelegate, WKNavigationDelegate {
    private let pack: Pack
    private var web: WKWebView!
    private var notify = false
    var reset: () -> Void = {}

    init(_ p: Pack) { pack = p; super.init(nibName: nil, bundle: nil) }
    required init?(coder: NSCoder) { fatalError() }

    // Calls are synchronous for the page: it asks through prompt(), the answer is returned at once.
    private static let bridge = """
    (()=>{const q=(...a)=>prompt('bridge',JSON.stringify(a)),P={};
    for(const m of ['info','get','open','share','copy','launch','remind','askNotify','reset'])P[m]=(...a)=>q(m,...a);
    const keys=['trip','plan'];
    P.syncPlan=l=>{const s={};for(const k of keys)if(localStorage[k])s[k]=localStorage[k];q('save',JSON.stringify(s));return q('syncPlan',l)};
    window.Phone=P;
    try{if(!localStorage.trip){const s=JSON.parse(q('load')||'{}');for(const k of keys)if(s[k]&&!localStorage[k])localStorage[k]=s[k]}}catch(e){}
    })();
    """

    override func viewDidLoad() {
        super.viewDidLoad()
        view.backgroundColor = .systemGroupedBackground
        let c = WKWebViewConfiguration()
        c.setURLSchemeHandler(PackHandler(pack), forURLScheme: "pack")
        c.userContentController.addUserScript(WKUserScript(source: Self.bridge, injectionTime: .atDocumentStart, forMainFrameOnly: true))
        web = WKWebView(frame: .zero, configuration: c)
        web.uiDelegate = self; web.navigationDelegate = self
        web.isOpaque = false; web.backgroundColor = .clear
        web.scrollView.contentInsetAdjustmentBehavior = .never
        web.translatesAutoresizingMaskIntoConstraints = false
        view.addSubview(web)
        NSLayoutConstraint.activate([web.topAnchor.constraint(equalTo: view.safeAreaLayoutGuide.topAnchor), web.bottomAnchor.constraint(equalTo: view.bottomAnchor),
                                     web.leadingAnchor.constraint(equalTo: view.leadingAnchor), web.trailingAnchor.constraint(equalTo: view.trailingAnchor)])
        NotificationCenter.default.addObserver(self, selector: #selector(active), name: UIApplication.didBecomeActiveNotification, object: nil)
        readNotify { self.web.load(URLRequest(url: URL(string: "pack://app/index.html")!)) }
    }

    @objc private func active() { readNotify { self.web.evaluateJavaScript("window.refresh&&refresh()") } }

    private func readNotify(_ then: @escaping () -> Void) {
        UNUserNotificationCenter.current().getNotificationSettings { s in
            DispatchQueue.main.async { self.notify = s.authorizationStatus == .authorized; then() }
        }
    }

    func webView(_ w: WKWebView, decidePolicyFor a: WKNavigationAction, decisionHandler h: @escaping (WKNavigationActionPolicy) -> Void) {
        h(a.request.url?.scheme == "pack" ? .allow : .cancel)
    }
    func webViewWebContentProcessDidTerminate(_ w: WKWebView) { w.reload() }

    func webView(_ w: WKWebView, runJavaScriptTextInputPanelWithPrompt p: String, defaultText t: String?, initiatedByFrame f: WKFrameInfo,
                 completionHandler done: @escaping (String?) -> Void) {
        guard p == "bridge", f.isMainFrame, f.securityOrigin.protocol == "pack",
              let a = (try? JSONSerialization.jsonObject(with: Data((t ?? "").utf8))) as? [Any], let m = a.first as? String else { return done(nil) }
        done(call(m, Array(a.dropFirst())))
    }

    private func call(_ m: String, _ a: [Any]) -> String {
        func s(_ i: Int) -> String { i < a.count ? a[i] as? String ?? "" : "" }
        switch m {
        case "info":
            let o: [String: Any] = ["model": UIDevice.current.model, "ios": UIDevice.current.systemVersion, "notify": notify, "apps": pack.apps.filter { can($0.value) }.map { $0.key }]
            return String(data: (try? JSONSerialization.data(withJSONObject: o)) ?? Data("{}".utf8), encoding: .utf8)!
        case "get": fetch(s(0), s(1), a.count > 2 && a[2] as? Bool == true); return "ok"
        case "open": return open(s(0).replacingOccurrences(of: "^(sms:[^?]*)\\?", with: "$1&", options: .regularExpression))
        case "share":
            let v = UIActivityViewController(activityItems: [s(0)], applicationActivities: nil)
            v.popoverPresentationController?.sourceView = view
            present(v, animated: true); return "ok"
        case "copy": UIPasteboard.general.string = s(0); return "ok"
        case "launch":
            guard let u = pack.apps[s(0)], can(u) else { return "нет приложения" }
            return open(u)
        case "askNotify": askNotify(); return "ok"
        case "remind":
            guard let id = a.first as? Int, a.count > 4, let sec = a[1] as? Int else { return "ошибка" }
            Reminders.add("r\(id)", at: Date().addingTimeInterval(Double(sec)), title: s(3), text: s(4), url: ""); return "ok"
        case "syncPlan": Reminders.replace(s(0)); return "ok"
        case "save":
            if let b = try? AES.GCM.seal(Data(s(0).utf8), using: SymmetricKey(data: pack.key)).combined { try? b.write(to: Store.state, options: .atomic) }
            return "ok"
        case "load":
            guard let b = try? Data(contentsOf: Store.state), let x = try? AES.GCM.SealedBox(combined: b),
                  let d = try? AES.GCM.open(x, using: SymmetricKey(data: pack.key)) else { return "" }
            return String(data: d, encoding: .utf8) ?? ""
        case "reset": DispatchQueue.main.async { self.reset() }; return "ok"
        default: return "ошибка"
        }
    }

    private func can(_ u: String) -> Bool { URL(string: u).map { UIApplication.shared.canOpenURL($0) } ?? false }

    private func open(_ s: String) -> String {
        guard let u = URL(string: s), let c = u.scheme, ["https", "tel", "sms"].contains(c) || pack.apps.values.contains(s) else { return "плохая ссылка" }
        UIApplication.shared.open(u); return "ok"
    }

    private func askNotify() {
        UNUserNotificationCenter.current().getNotificationSettings { s in
            if s.authorizationStatus == .notDetermined {
                UNUserNotificationCenter.current().requestAuthorization(options: [.alert, .sound]) { _, _ in DispatchQueue.main.async { self.active() } }
            } else {
                DispatchQueue.main.async { UIApplication.shared.open(URL(string: UIApplication.openNotificationSettingsURLString)!) }
            }
        }
    }

    private func fetch(_ id: String, _ url: String, _ sealed: Bool) {
        func reply(_ text: String, _ err: String) {
            let j = (try? JSONSerialization.data(withJSONObject: [id, text, err])).flatMap { String(data: $0, encoding: .utf8) } ?? "[]"
            DispatchQueue.main.async { self.web.evaluateJavaScript("window.got&&got(...\(j))") }
        }
        guard let u = URL(string: url), u.scheme == "https", pack.hosts.contains(u.host ?? "") else { return reply("", "чужой адрес") }
        var r = URLRequest(url: u, cachePolicy: .reloadIgnoringLocalCacheData, timeoutInterval: 25)
        r.setValue("FamilyTripPlanner/0.7 (private iOS app, low volume)", forHTTPHeaderField: "User-Agent")
        let key = pack.key
        URLSession.shared.dataTask(with: r) { d, q, e in
            guard let d = d, let h = q as? HTTPURLResponse else { return reply("", e?.localizedDescription ?? "нет связи") }
            guard h.statusCode == 200 else { return reply("", "ответ \(h.statusCode)") }
            guard sealed else { return reply(String(decoding: d, as: UTF8.self), "") }
            guard let b = try? AES.GCM.SealedBox(combined: d), let z = try? AES.GCM.open(b, using: SymmetricKey(data: key)), z.count > 18,
                  let t = try? (z.subdata(in: 10..<z.count - 8) as NSData).decompressed(using: .zlib) else { return reply("", "файл не открылся") }
            reply(String(decoding: t as Data, as: UTF8.self), "")
        }.resume()
    }
}

// MARK: reminders. iOS keeps at most 64 pending per app, so the nearest ones are set and renewed on every opening.

enum Reminders {
    static let limit = 58

    static func add(_ id: String, at: Date, title: String, text: String, url: String) {
        let c = UNMutableNotificationContent()
        c.title = title; c.body = text; c.sound = .default; c.userInfo = ["url": url]
        let t = UNTimeIntervalNotificationTrigger(timeInterval: max(1, at.timeIntervalSinceNow), repeats: false)
        UNUserNotificationCenter.current().add(UNNotificationRequest(identifier: id, content: c, trigger: t))
    }
    static func replace(_ json: String) {
        guard let l = (try? JSONSerialization.jsonObject(with: Data(json.utf8))) as? [[String: Any]] else { return }
        UNUserNotificationCenter.current().removePendingNotificationRequests(withIdentifiers: (0...limit).map { "p\($0)" })
        for (i, o) in l.prefix(limit + 1).enumerated() {
            guard let ms = o["at"] as? Double else { continue }
            let at = Date(timeIntervalSince1970: ms / 1000)
            if i == limit { add("p\(i)", at: at, title: "Откройте приложение", text: "Следующие напоминания поставятся, когда вы его откроете.", url: "") }
            else { add("p\(i)", at: at, title: o["title"] as? String ?? "", text: o["text"] as? String ?? "", url: o["url"] as? String ?? "") }
        }
    }
}

// MARK: first start: file and key

final class ImportController: UIViewController, UIDocumentPickerDelegate, UITextFieldDelegate {
    var opened: (Pack) -> Void = { _ in }
    private var sealed: Data?
    private let status = UILabel(), field = UITextField(), fileButton = UIButton(configuration: .filled()), openButton = UIButton(configuration: .filled())

    override func viewDidLoad() {
        super.viewDidLoad()
        view.backgroundColor = .systemGroupedBackground
        func label(_ t: String, _ style: UIFont.TextStyle, _ c: UIColor = .label) -> UILabel {
            let l = UILabel(); l.text = t; l.numberOfLines = 0; l.textColor = c; l.font = .preferredFont(forTextStyle: style); l.adjustsFontForContentSizeCategory = true; return l
        }
        fileButton.configuration?.title = "Выбрать файл с данными"; fileButton.configuration?.buttonSize = .large
        fileButton.addAction(UIAction { [weak self] _ in self?.pick() }, for: .touchUpInside)
        openButton.configuration?.title = "Открыть"; openButton.configuration?.buttonSize = .large
        openButton.addAction(UIAction { [weak self] _ in self?.tryOpen() }, for: .touchUpInside)
        field.placeholder = "XXXX-XXXX-XXXX-XXXX-XXXX-XXXX"; field.borderStyle = .roundedRect; field.autocorrectionType = .no; field.autocapitalizationType = .none
        field.spellCheckingType = .no; field.font = .monospacedSystemFont(ofSize: 17, weight: .regular); field.clearButtonMode = .always; field.returnKeyType = .done; field.delegate = self
        field.heightAnchor.constraint(equalToConstant: 50).isActive = true
        status.numberOfLines = 0; status.font = .preferredFont(forTextStyle: .subheadline); status.textColor = .secondaryLabel
        let s = UIStackView(arrangedSubviews: [label("Загрузите данные", .largeTitle), label("Приложение пустое. Данные зашифрованы и откроются только вашим ключом. Это нужно один раз.", .body, .secondaryLabel),
                                               label("1. Файл", .headline), fileButton, label("2. Ключ", .headline), field, openButton, status])
        s.axis = .vertical; s.spacing = 14; s.translatesAutoresizingMaskIntoConstraints = false
        view.addSubview(s)
        NSLayoutConstraint.activate([s.topAnchor.constraint(equalTo: view.safeAreaLayoutGuide.topAnchor, constant: 32),
                                     s.leadingAnchor.constraint(equalTo: view.leadingAnchor, constant: 20), s.trailingAnchor.constraint(equalTo: view.trailingAnchor, constant: -20)])
        if let d = try? Data(contentsOf: Store.pack) { take(d, "Файл уже загружен, нужен только ключ.") }
    }

    func textFieldShouldReturn(_ f: UITextField) -> Bool { f.resignFirstResponder(); return true }
    private func pick() {
        let p = UIDocumentPickerViewController(forOpeningContentTypes: [.data], asCopy: true)
        p.delegate = self; present(p, animated: true)
    }
    func documentPicker(_ c: UIDocumentPickerViewController, didPickDocumentsAt urls: [URL]) { if let u = urls.first { read(u) } }

    func read(_ u: URL) {
        loadViewIfNeeded()
        let scoped = u.startAccessingSecurityScopedResource()
        defer { if scoped { u.stopAccessingSecurityScopedResource() } }
        if let d = try? Data(contentsOf: u), d.count > 28 { take(d, "Файл загружен: \(u.lastPathComponent)") } else { say("Не получилось прочитать файл.", true) }
    }
    private func take(_ d: Data, _ t: String) { sealed = d; say(t, false); fileButton.configuration?.title = "Выбрать другой файл"; fileButton.configuration?.baseBackgroundColor = .systemGray }
    private func say(_ t: String, _ bad: Bool) { status.text = t; status.textColor = bad ? .systemRed : .secondaryLabel }

    private func tryOpen() {
        field.resignFirstResponder()
        guard let d = sealed else { return say("Сначала выберите файл.", true) }
        guard let k = derive(field.text ?? "", d) else { return say("В ключе должно быть 24 буквы и цифры. Проверьте, что он введён целиком.", true) }
        guard let p = Pack(sealed: d, key: k) else { return say("Ключ не подходит к этому файлу.", true) }
        do { try d.write(to: Store.pack, options: [.atomic, .completeFileProtection]) } catch { return say("Не хватает места в телефоне.", true) }
        Store.saveKey(k); field.text = ""; opened(p)
    }
}

// MARK: start

final class SceneDelegate: UIResponder, UIWindowSceneDelegate {
    var window: UIWindow?

    func scene(_ s: UIScene, willConnectTo _: UISceneSession, options o: UIScene.ConnectionOptions) {
        guard let s = s as? UIWindowScene else { return }
        window = UIWindow(windowScene: s)
        #if targetEnvironment(simulator)
        let e = ProcessInfo.processInfo.environment
        if let f = e["TEST_PACK"], let k = e["TEST_KEY"], let d = try? Data(contentsOf: URL(fileURLWithPath: f)) { try? d.write(to: Store.pack); Store.saveKey(derive(k, d)!) }
        #endif
        if let u = o.urlContexts.first?.url { start(u) }
        else if let d = try? Data(contentsOf: Store.pack), let k = Store.loadKey(), let p = Pack(sealed: d, key: k) { page(p) }
        else { start(nil) }
        window?.makeKeyAndVisible()
    }
    func scene(_ s: UIScene, openURLContexts c: Set<UIOpenURLContext>) { if let u = c.first?.url { start(u) } }

    private func start(_ file: URL?) {
        let c = ImportController()
        c.opened = { [weak self] in self?.page($0) }
        window?.rootViewController = c
        if let u = file { c.read(u) }
    }
    private func page(_ p: Pack) {
        let c = PageController(p)
        c.reset = { [weak self] in Store.clear(); self?.start(nil) }
        window?.rootViewController = c
    }
}

@main
final class AppDelegate: UIResponder, UIApplicationDelegate, UNUserNotificationCenterDelegate {
    func application(_ a: UIApplication, didFinishLaunchingWithOptions o: [UIApplication.LaunchOptionsKey: Any]?) -> Bool {
        UNUserNotificationCenter.current().delegate = self; return true
    }
    func application(_ a: UIApplication, configurationForConnecting s: UISceneSession, options: UIScene.ConnectionOptions) -> UISceneConfiguration {
        let c = UISceneConfiguration(name: nil, sessionRole: s.role); c.delegateClass = SceneDelegate.self; return c
    }
    func userNotificationCenter(_ c: UNUserNotificationCenter, willPresent n: UNNotification, withCompletionHandler h: @escaping (UNNotificationPresentationOptions) -> Void) { h([.banner, .list, .sound]) }
    func userNotificationCenter(_ c: UNUserNotificationCenter, didReceive r: UNNotificationResponse, withCompletionHandler h: @escaping () -> Void) {
        if let s = r.notification.request.content.userInfo["url"] as? String, s.hasPrefix("https://"), let u = URL(string: s) { UIApplication.shared.open(u) }
        h()
    }
}
