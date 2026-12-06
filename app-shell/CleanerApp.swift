// 清理助手 · 原生外壳（Swift + WKWebView）
// 负责：启动本地 Python 后端 → 等就绪 → 原生窗口里显示界面 → 退出时关掉后端
import AppKit
import WebKit

var PORT = 8890
var BASE_URL = URL(string: "http://127.0.0.1:8890/")!

final class AppDelegate: NSObject, NSApplicationDelegate, WKNavigationDelegate, WKScriptMessageHandler, WKUIDelegate {
    var window: NSWindow!
    var web: WKWebView!
    var backend: Process?
    var ready = false
    var started = Date()

    let home = FileManager.default.homeDirectoryForCurrentUser
    var appSupport: URL { home.appendingPathComponent("Library/Application Support/副产物清理助手") }
    var logURL: URL { appSupport.appendingPathComponent("state/native.log") }

    var watchdogTimer: Timer?
    var restarting = false
    var quitting = false

    func applicationDidFinishLaunching(_ notification: Notification) {
        NSApp.setActivationPolicy(.regular)
        buildMenu()
        buildWindow()
        showLoading("正在启动清理助手…")
        PORT = pickPort(start: 8890)
        BASE_URL = URL(string: "http://127.0.0.1:\(PORT)/")!
        startBackend()
        pollBackend()
        Timer.scheduledTimer(withTimeInterval: 3.0, repeats: true) { [weak self] _ in
            self?.healthTick()
        }
    }

    /// 找一个没被占用的端口（8890 起）
    func pickPort(start: Int) -> Int {
        for p in start...(start + 12) {
            var req = URLRequest(url: URL(string: "http://127.0.0.1:\(p)/api/ping")!)
            req.timeoutInterval = 0.5
            let sem = DispatchSemaphore(value: 0)
            var occupied = false
            URLSession.shared.dataTask(with: req) { data, resp, err in
                if let http = resp as? HTTPURLResponse, http.statusCode == 200 { occupied = true }
                else if err == nil, resp != nil { occupied = true }
                sem.signal()
            }.resume()
            _ = sem.wait(timeout: .now() + 1.2)
            if !occupied { return p }
        }
        return start
    }

    /// 后端健康检查：意外退出就自动重启一次
    func healthTick() {
        guard ready, !quitting, !restarting else { return }
        if ping() { return }
        restarting = true
        showLoading("后端意外退出，正在重启…")
        backend?.terminate()
        startBackend()
        DispatchQueue.main.asyncAfter(deadline: .now() + 0.5) { [weak self] in
            guard let self = self else { return }
            self.ready = false
            self.pollBackend()
            self.restarting = false
        }
    }
    func applicationShouldTerminateAfterLastWindowClosed(_ sender: NSApplication) -> Bool { true }
    func applicationWillTerminate(_ notification: Notification) {
        quitting = true
        watchdogTimer?.invalidate()
        shutDownBackend()
    }

    func buildWindow() {
        let frame = NSRect(x: 0, y: 0, width: 1120, height: 760)
        window = NSWindow(contentRect: frame,
                          styleMask: [.titled, .closable, .miniaturizable, .resizable],
                          backing: .buffered, defer: false)
        window.title = "清理助手"
        window.minSize = NSSize(width: 900, height: 600)
        window.center()
        window.setFrameAutosaveName("CleanerMainWindow")

        let cfg = WKWebViewConfiguration()
        let prefs = WKWebpagePreferences()
        prefs.allowsContentJavaScript = true
        cfg.defaultWebpagePreferences = prefs
        cfg.websiteDataStore = .default()
        cfg.userContentController.add(self, name: "quit")

        web = WKWebView(frame: .zero, configuration: cfg)
        web.navigationDelegate = self
        web.uiDelegate = self
        web.translatesAutoresizingMaskIntoConstraints = false
        window.contentView?.addSubview(web)
        NSLayoutConstraint.activate([
            web.leadingAnchor.constraint(equalTo: window.contentView!.leadingAnchor),
            web.trailingAnchor.constraint(equalTo: window.contentView!.trailingAnchor),
            web.topAnchor.constraint(equalTo: window.contentView!.topAnchor),
            web.bottomAnchor.constraint(equalTo: window.contentView!.bottomAnchor),
        ])
        window.makeKeyAndOrderFront(nil)
        NSApp.activate(ignoringOtherApps: true)
    }

    func showLoading(_ msg: String) {
        web.loadHTMLString("""
        <html><head><meta charset="utf-8"><style>
        body{margin:0;height:100vh;display:grid;place-items:center;background:#f4f1eb;color:#8a8278;
        font:14px -apple-system,'PingFang SC',sans-serif}
        .ring{width:28px;height:28px;border-radius:50%;border:3px solid #e7e1d5;border-top-color:#7a6244;
        margin:0 auto 14px;animation:spin 1s linear infinite}@keyframes spin{to{transform:rotate(360deg)}}
        </style></head><body><div style="text-align:center"><div class="ring"></div>\(msg)</div></body></html>
        """, baseURL: nil)
    }

    func showError(_ msg: String) {
        let safe = msg.replacingOccurrences(of: "<", with: "&lt;")
        web.loadHTMLString("""
        <html><head><meta charset="utf-8"><style>
        body{margin:0;height:100vh;display:grid;place-items:center;background:#f4f1eb;color:#6b6257;
        font:14px -apple-system,'PingFang SC',sans-serif;padding:40px}
        .box{max-width:520px;line-height:1.8}code{background:#efe9dd;padding:1px 5px;border-radius:4px;font-size:12px}
        </style></head><body><div class="box"><h2>启动失败</h2><p>\(safe)</p>
        <p>日志：<code>~/Library/Application Support/副产物清理助手/state/native.log</code></p></div></body></html>
        """, baseURL: nil)
    }

    func startBackend() {
        if ping() { ready = true; return }
        let script = appSupport.appendingPathComponent("cleaner.py")
        guard FileManager.default.fileExists(atPath: script.path) else { showError("后端程序不存在"); return }
        let p = Process()
        p.executableURL = URL(fileURLWithPath: "/usr/bin/python3")
        p.arguments = ["-u", script.path, "review", "--port", "\(PORT)", "--no-open"]
        var env = ProcessInfo.processInfo.environment
        env["CLEANER_PARENT_PID"] = String(ProcessInfo.processInfo.processIdentifier)
        p.environment = env
        p.currentDirectoryURL = appSupport
        try? FileManager.default.createDirectory(at: logURL.deletingLastPathComponent(),
                                                 withIntermediateDirectories: true)
        FileManager.default.createFile(atPath: logURL.path, contents: nil)
        if let h = FileHandle(forWritingAtPath: logURL.path) {
            _ = try? h.seekToEnd()
            p.standardOutput = h; p.standardError = h
        }
        do { try p.run(); backend = p } catch { showError("无法启动后端：\(error.localizedDescription)") }
    }

    func shutDownBackend() {
        if let url = URL(string: "http://127.0.0.1:\(PORT)/api/quit") {
            var req = URLRequest(url: url); req.httpMethod = "POST"
            req.httpBody = Data("{}".utf8); req.setValue("application/json", forHTTPHeaderField: "Content-Type")
            let sem = DispatchSemaphore(value: 0)
            URLSession.shared.dataTask(with: req) { _, _, _ in sem.signal() }.resume()
            _ = sem.wait(timeout: .now() + 2)
        }
        if let p = backend, p.isRunning {
            p.terminate()
            let deadline = Date().addingTimeInterval(2)
            while p.isRunning && Date() < deadline { usleep(100_000) }
            if p.isRunning { kill(p.processIdentifier, SIGKILL) }
        }
    }

    func ping() -> Bool {
        var ok = false
        let sem = DispatchSemaphore(value: 0)
        var req = URLRequest(url: URL(string: "http://127.0.0.1:\(PORT)/api/ping")!)
        req.timeoutInterval = 1
        URLSession.shared.dataTask(with: req) { data, _, _ in
            if let d = data, let o = try? JSONSerialization.jsonObject(with: d) as? [String: Any],
               (o["ok"] as? Bool) == true { ok = true }
            sem.signal()
        }.resume()
        _ = sem.wait(timeout: .now() + 2)
        return ok
    }

    func pollBackend() {
        if ready { web.load(URLRequest(url: BASE_URL)); return }
        if Date().timeIntervalSince(started) > 60 { showError("后端 60 秒内没有启动成功。"); return }
        if ping() {
            ready = true
            DispatchQueue.main.asyncAfter(deadline: .now() + 0.2) { self.web.load(URLRequest(url: BASE_URL)) }
            return
        }
        DispatchQueue.main.asyncAfter(deadline: .now() + 0.4) { self.pollBackend() }
    }

    func buildMenu() {
        let mainMenu = NSMenu()
        let appItem = NSMenuItem(); mainMenu.addItem(appItem)
        let appMenu = NSMenu(); appItem.submenu = appMenu
        appMenu.addItem(withTitle: "关于清理助手", action: #selector(showAbout), keyEquivalent: "").target = self
        appMenu.addItem(.separator())
        appMenu.addItem(withTitle: "打开隔离区", action: #selector(openQuarantine), keyEquivalent: "").target = self
        appMenu.addItem(withTitle: "打开数据目录", action: #selector(openDataDir), keyEquivalent: "").target = self
        appMenu.addItem(.separator())
        appMenu.addItem(withTitle: "重新扫描", action: #selector(rescan), keyEquivalent: "r").target = self
        appMenu.addItem(withTitle: "打开清理页", action: #selector(goClean), keyEquivalent: "1").target = self
        appMenu.addItem(withTitle: "打开卸载页", action: #selector(goUninstall), keyEquivalent: "2").target = self
        appMenu.addItem(.separator())
        appMenu.addItem(withTitle: "退出清理助手", action: #selector(NSApplication.terminate(_:)), keyEquivalent: "q")

        let editItem = NSMenuItem(); mainMenu.addItem(editItem)
        let editMenu = NSMenu(title: "编辑"); editItem.submenu = editMenu
        editMenu.addItem(withTitle: "撤销", action: Selector(("undo:")), keyEquivalent: "z")
        editMenu.addItem(withTitle: "重做", action: Selector(("redo:")), keyEquivalent: "Z")
        editMenu.addItem(.separator())
        editMenu.addItem(withTitle: "剪切", action: #selector(NSText.cut(_:)), keyEquivalent: "x")
        editMenu.addItem(withTitle: "拷贝", action: #selector(NSText.copy(_:)), keyEquivalent: "c")
        editMenu.addItem(withTitle: "粘贴", action: #selector(NSText.paste(_:)), keyEquivalent: "v")
        editMenu.addItem(withTitle: "全选", action: #selector(NSText.selectAll(_:)), keyEquivalent: "a")

        let winItem = NSMenuItem(); mainMenu.addItem(winItem)
        let winMenu = NSMenu(title: "窗口"); winItem.submenu = winMenu
        winMenu.addItem(withTitle: "最小化", action: #selector(NSWindow.performMiniaturize(_:)), keyEquivalent: "m")
        winMenu.addItem(withTitle: "缩放", action: #selector(NSWindow.performZoom(_:)), keyEquivalent: "")
        NSApp.mainMenu = mainMenu
    }

    @objc func showAbout() { js("setTab('about')") }
    @objc func goClean() { js("setTab('clean')") }
    @objc func goUninstall() { js("setTab('uninstall')") }
    @objc func rescan() { js("(async()=>{toast('正在重新扫描…');await fetch('/api/scan',{method:'POST'});await loadState();})()") }
    @objc func openQuarantine() { NSWorkspace.shared.open(home.appendingPathComponent("清理隔离区")) }
    @objc func openDataDir() { NSWorkspace.shared.open(appSupport) }

    func js(_ code: String) { guard ready else { return }; web.evaluateJavaScript(code, completionHandler: nil) }

    func userContentController(_ uc: WKUserContentController, didReceive message: WKScriptMessage) {
        if message.name == "quit" { DispatchQueue.main.asyncAfter(deadline: .now() + 0.15) { NSApp.terminate(nil) } }
    }

    // ---------- JS alert / confirm / prompt → 原生弹窗 ----------
    func webView(_ webView: WKWebView, runJavaScriptAlertPanelWithMessage message: String,
                 initiatedByFrame frame: WKFrameInfo, completionHandler: @escaping () -> Void) {
        let alert = NSAlert()
        alert.messageText = "清理助手"
        alert.informativeText = message
        alert.addButton(withTitle: "好")
        alert.beginSheetModal(for: window) { _ in completionHandler() }
    }

    func webView(_ webView: WKWebView, runJavaScriptConfirmPanelWithMessage message: String,
                 initiatedByFrame frame: WKFrameInfo, completionHandler: @escaping (Bool) -> Void) {
        let alert = NSAlert()
        alert.messageText = "请确认"
        alert.informativeText = message
        alert.addButton(withTitle: "确定")
        alert.addButton(withTitle: "取消")
        alert.beginSheetModal(for: window) { resp in
            completionHandler(resp == .alertFirstButtonReturn)
        }
    }

    func webView(_ webView: WKWebView, runJavaScriptTextInputPanelWithPrompt prompt: String,
                 defaultText: String?, initiatedByFrame frame: WKFrameInfo,
                 completionHandler: @escaping (String?) -> Void) {
        let alert = NSAlert()
        alert.messageText = "清理助手"
        alert.informativeText = prompt
        let field = NSTextField(frame: NSRect(x: 0, y: 0, width: 260, height: 24))
        field.stringValue = defaultText ?? ""
        alert.accessoryView = field
        alert.addButton(withTitle: "确定")
        alert.addButton(withTitle: "取消")
        alert.beginSheetModal(for: window) { resp in
            completionHandler(resp == .alertFirstButtonReturn ? field.stringValue : nil)
        }
    }

    func webView(_ webView: WKWebView, decidePolicyFor navigationAction: WKNavigationAction,
                 decisionHandler: @escaping (WKNavigationActionPolicy) -> Void) {
        guard let url = navigationAction.request.url else { decisionHandler(.allow); return }
        if url.scheme == "http" || url.scheme == "https" {
            if url.host == "127.0.0.1" || url.host == "localhost" { decisionHandler(.allow) }
            else { NSWorkspace.shared.open(url); decisionHandler(.cancel) }
            return
        }
        decisionHandler(.allow)
    }
}

let app = NSApplication.shared
let delegate = AppDelegate()
app.delegate = delegate
app.run()
