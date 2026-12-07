// 清理助手 · 原生外壳（Swift + WKWebView）
// 安全要点（对应外部代码审查 F1–F14）：
//  - 后端脚本优先从 App Bundle Resources 读取（在签名保护内）
//  - 随机端口（--port 0 由内核分配）+ 后端身份/令牌校验（防本机进程伪造）
//  - stdin 管道看门狗（父进程死亡立即 EOF，防 PID 复用）
//  - 环境变量白名单（不继承 PYTHONPATH 等）
//  - 导航只允许本方 origin；跨站请求交给系统浏览器
//  - 单实例保护；内容进程崩溃自动重载
import AppKit
import WebKit

final class AppDelegate: NSObject, NSApplicationDelegate, WKNavigationDelegate,
                         WKUIDelegate, WKScriptMessageHandler {
    var window: NSWindow!
    var web: WKWebView!
    var backend: Process?
    var backendPipe: Pipe?
    var port = 0
    var token = ""
    var ready = false
    var restarting = false
    var quitting = false
    var started = Date()
    var pollTimer: Timer?
    var watchdogTimer: Timer?

    let home = FileManager.default.homeDirectoryForCurrentUser
    var appSupport: URL { home.appendingPathComponent("Library/Application Support/副产物清理助手") }
    var stateDir: URL { appSupport.appendingPathComponent("state") }
    var logURL: URL { stateDir.appendingPathComponent("native.log") }
    var baseURL: URL? { port > 0 ? URL(string: "http://127.0.0.1:\(port)/") : nil }

    // MARK: - 生命周期

    func applicationDidFinishLaunching(_ notification: Notification) {
        NSApp.setActivationPolicy(.regular)
        if let other = otherInstanceRunning() {
            other.activate(options: [])
            NSApp.terminate(nil)
            return
        }
        try? FileManager.default.createDirectory(at: stateDir, withIntermediateDirectories: true)
        // 重新安装后清掉上一次「卸载自己」的哨兵
        try? FileManager.default.removeItem(at: stateDir.appendingPathComponent("SELF_UNINSTALLED"))
        buildMenu()
        buildWindow()
        showLoading("正在启动清理助手…")
        started = Date()
        startBackend()
        pollBackend()
        watchdogTimer = Timer.scheduledTimer(withTimeInterval: 3.0, repeats: true) { [weak self] _ in
            self?.healthTick()
        }
    }

    func applicationShouldTerminateAfterLastWindowClosed(_ sender: NSApplication) -> Bool { true }

    func applicationWillTerminate(_ notification: Notification) {
        quitting = true
        watchdogTimer?.invalidate()
        pollTimer?.invalidate()
        shutDownBackend()
    }

    func otherInstanceRunning() -> NSRunningApplication? {
        let bid = Bundle.main.bundleIdentifier ?? "local.cleaner.app"
        return NSRunningApplication.runningApplications(withBundleIdentifier: bid)
            .first { $0.processIdentifier != ProcessInfo.processInfo.processIdentifier }
    }

    // MARK: - 窗口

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
        let safe = msg.replacingOccurrences(of: "<", with: "&lt;")
        web.loadHTMLString("""
        <html><head><meta charset="utf-8"><style>
        body{margin:0;height:100vh;display:grid;place-items:center;background:#f4f1eb;color:#8a8278;
        font:14px -apple-system,'PingFang SC',sans-serif}
        .ring{width:28px;height:28px;border-radius:50%;border:3px solid #e7e1d5;border-top-color:#7a6244;
        margin:0 auto 14px;animation:spin 1s linear infinite}@keyframes spin{to{transform:rotate(360deg)}}
        </style></head><body><div style="text-align:center"><div class="ring"></div>\(safe)</div></body></html>
        """, baseURL: nil)
    }

    func showError(_ msg: String) {
        let safe = msg.replacingOccurrences(of: "<", with: "&lt;")
        web.loadHTMLString("""
        <html><head><meta charset="utf-8"><style>
        body{margin:0;height:100vh;display:grid;place-items:center;background:#f4f1eb;color:#6b6257;
        font:14px -apple-system,'PingFang SC',sans-serif;padding:40px}
        .box{max-width:560px;line-height:1.8}code{background:#efe9dd;padding:1px 5px;border-radius:4px;font-size:12px}
        </style></head><body><div class="box"><h2>启动失败</h2><p>\(safe)</p>
        <p>日志：<code>~/Library/Application Support/副产物清理助手/state/native.log</code></p></div></body></html>
        """, baseURL: nil)
    }

    // MARK: - 后端

    func backendScript() -> URL? {
        if let bundled = Bundle.main.url(forResource: "cleaner", withExtension: "py") {
            return bundled
        }
        let fallback = appSupport.appendingPathComponent("cleaner.py")
        return FileManager.default.fileExists(atPath: fallback.path) ? fallback : nil
    }

    func startBackend() {
        guard let script = backendScript() else { showError("找不到后端程序 cleaner.py"); return }
        port = 0
        ready = false
        token = UUID().uuidString.replacingOccurrences(of: "-", with: "")

        let p = Process()
        p.executableURL = URL(fileURLWithPath: "/usr/bin/python3")
        p.arguments = ["-u", script.path,
                       "--config", appSupport.appendingPathComponent("config.json").path,
                       "--state-dir", stateDir.path,
                       "review", "--port", "0", "--no-open"]
        p.currentDirectoryURL = appSupport
        p.environment = [
            "PATH": "/usr/bin:/bin:/usr/sbin:/sbin",
            "HOME": home.path,
            "LANG": "zh_CN.UTF-8",
            "TMPDIR": NSTemporaryDirectory(),
            "CLEANER_PARENT_PID": String(ProcessInfo.processInfo.processIdentifier),
            "CLEANER_TOKEN": token,
            "CLEANER_WATCH_STDIN": "1",
        ]
        // 父进程写端保持打开；外壳退出/被杀 → 子进程 stdin EOF → 后端自行退出
        let pipe = Pipe()
        p.standardInput = pipe.fileHandleForReading
        backendPipe = pipe

        try? FileManager.default.createDirectory(at: stateDir, withIntermediateDirectories: true)
        // 重新安装后清掉上一次「卸载自己」的哨兵
        try? FileManager.default.removeItem(at: stateDir.appendingPathComponent("SELF_UNINSTALLED"))
        FileManager.default.createFile(atPath: logURL.path, contents: nil)
        if let h = FileHandle(forWritingAtPath: logURL.path) {
            _ = try? h.seekToEnd()
            p.standardOutput = h
            p.standardError = h
        }
        do {
            try p.run()
            backend = p
        } catch {
            showError("无法启动后端：\(error.localizedDescription)")
        }
    }

    func readBackendPort() -> Int? {
        guard let text = try? String(contentsOf: logURL, encoding: .utf8) else { return nil }
        let pattern = try! NSRegularExpression(pattern: "CLEANER_PORT=(\\d+)")
        let ns = text as NSString
        let matches = pattern.matches(in: text, range: NSRange(location: 0, length: ns.length))
        guard let last = matches.last else { return nil }
        return Int(ns.substring(with: last.range(at: 1)))
    }

    func ping(completion: @escaping (Bool) -> Void) {
        guard let base = baseURL else {
            DispatchQueue.main.async { completion(false) }
            return
        }
        var req = URLRequest(url: base.appendingPathComponent("api/ping"))
        req.timeoutInterval = 1.5
        req.setValue(token, forHTTPHeaderField: "X-Cleaner-Token")
        let expectToken = token
        URLSession.shared.dataTask(with: req) { data, _, _ in
            var ok = false
            if let d = data,
               let obj = try? JSONSerialization.jsonObject(with: d) as? [String: Any],
               (obj["ok"] as? Bool) == true,
               (obj["app"] as? String) == "cleaner",
               (obj["token"] as? String) == expectToken {
                ok = true
            }
            DispatchQueue.main.async { completion(ok) }   // F6：异步回调，不阻塞主线程
        }.resume()
    }

    func pollBackend() {
        if quitting { return }
        if ready { return }
        if Date().timeIntervalSince(started) > 25 {
            showError("后端 25 秒内没有启动成功。")
            return
        }
        if port == 0, let p = readBackendPort() { port = p }
        guard port > 0 else {
            DispatchQueue.main.asyncAfter(deadline: .now() + 0.35) { [weak self] in
                self?.pollBackend()
            }
            return
        }
        ping { [weak self] ok in
            guard let self = self else { return }
            if ok {
                self.ready = true
                self.restarting = false
                if let base = self.baseURL { self.web.load(URLRequest(url: base)) }
                return
            }
            self.pollBackend()
        }
    }

    func healthTick() {
        if FileManager.default.fileExists(atPath: stateDir.appendingPathComponent("SELF_UNINSTALLED").path) {
            quitting = true
            NSApp.terminate(nil)
            return
        }
        guard ready, !quitting, !restarting else { return }
        ping { [weak self] ok in
            guard let self = self, !ok, !self.quitting, !self.restarting else { return }
            self.restarting = true
            self.showLoading("后端意外退出，正在重启…")
            self.backendPipe = nil
            if let p = self.backend, p.isRunning {
                p.terminate()
                let deadline = Date().addingTimeInterval(2)
                while p.isRunning && Date() < deadline { usleep(100_000) }
                if p.isRunning { kill(p.processIdentifier, SIGKILL) }
            }
            self.backend = nil
            self.started = Date()               // F2：重启必须重置启动计时
            self.startBackend()
            self.pollBackend()
        }
    }

    func shutDownBackend() {
        backendPipe = nil
        if let base = baseURL {
            var req = URLRequest(url: base.appendingPathComponent("api/quit"))
            req.httpMethod = "POST"
            req.httpBody = Data("{}".utf8)
            req.setValue("application/json", forHTTPHeaderField: "Content-Type")
            req.setValue(token, forHTTPHeaderField: "X-Cleaner-Token")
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

    // MARK: - 菜单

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
    @objc func rescan() { js("(async()=>{toast('正在重新扫描…');await fetch('/api/scan',{method:'POST',headers:{'Content-Type':'application/json','X-Cleaner-Token':window.__TOKEN||''},body:'{}'});await loadState();})()") }
    @objc func openQuarantine() { NSWorkspace.shared.open(home.appendingPathComponent("清理隔离区")) }
    @objc func openDataDir() { NSWorkspace.shared.open(appSupport) }
    func js(_ code: String) { guard ready else { return }; web.evaluateJavaScript(code, completionHandler: nil) }

    // MARK: - JS → 原生

    func userContentController(_ uc: WKUserContentController, didReceive message: WKScriptMessage) {
        guard message.name == "quit" else { return }
        // F9：只接受本方 origin 的 quit
        guard let url = message.frameInfo.request.url,
              url.host == "127.0.0.1", url.port == port else { return }
        DispatchQueue.main.asyncAfter(deadline: .now() + 0.15) { NSApp.terminate(nil) }
    }

    // MARK: - 导航

    func webView(_ webView: WKWebView, decidePolicyFor navigationAction: WKNavigationAction,
                 decisionHandler: @escaping (WKNavigationActionPolicy) -> Void) {
        guard let url = navigationAction.request.url else { decisionHandler(.cancel); return }
        if url.absoluteString == "about:blank" { decisionHandler(.allow); return }
        let scheme = url.scheme?.lowercased() ?? ""
        if scheme == "http" && url.host == "127.0.0.1" && url.port == port {
            decisionHandler(.allow); return
        }
        if scheme == "http" || scheme == "https" {
            NSWorkspace.shared.open(url)
        }
        decisionHandler(.cancel)
    }

    func webViewWebContentProcessDidTerminate(_ webView: WKWebView) {
        if ready, let base = baseURL { webView.load(URLRequest(url: base)) }
    }

    func webView(_ webView: WKWebView, didFailProvisionalNavigation navigation: WKNavigation!, withError error: Error) {
        if ready { showError("页面加载失败：\(error.localizedDescription)") }
    }

    // MARK: - JS 弹窗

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
        alert.beginSheetModal(for: window) { resp in completionHandler(resp == .alertFirstButtonReturn) }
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
}

let app = NSApplication.shared
let delegate = AppDelegate()
app.delegate = delegate
app.run()
