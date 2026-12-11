import AppKit
import DesktopCore
import SwiftUI
@preconcurrency import WebKit

struct RestrictedWeb: NSViewRepresentable {
    let origin: URL
    let path: String
    let router: Bool

    func makeCoordinator() -> Browser { Browser(origin: origin, router: router) }

    func makeNSView(context: Context) -> WKWebView {
        let config = WKWebViewConfiguration()
        config.websiteDataStore = .nonPersistent()
        config.preferences.javaScriptCanOpenWindowsAutomatically = false
        if !router {
            // Keep Flask's sign-out form when authentication is configured.
            config.userContentController.addUserScript(WKUserScript(source: """
                const header = document.querySelector('.app-header');
                if (header && !header.querySelector('form')) {
                    header.remove();
                } else if (header) {
                    header.querySelector('.brand')?.remove();
                    header.querySelector('.main-nav')?.remove();
                    header.querySelector('.health-link')?.remove();
                }
                """, injectionTime: .atDocumentEnd, forMainFrameOnly: true, in: .defaultClient))
        }
        let web = WKWebView(frame: .zero, configuration: config)
        web.navigationDelegate = context.coordinator
        web.underPageBackgroundColor = NSColor(red: 0.058, green: 0.064, blue: 0.084, alpha: 1)
        web.customUserAgent = nil
        context.coordinator.prepare(web, path: path)
        return web
    }

    func updateNSView(_ view: WKWebView, context: Context) {
        context.coordinator.navigate(view, path: path)
    }

    final class Browser: NSObject, WKNavigationDelegate, WKDownloadDelegate {
        private let origin: URL
        private let router: Bool
        private var ready = false
        private var desiredPath = "/"
        private var loadedPath: String?

        init(origin: URL, router: Bool) { self.origin = origin; self.router = router }

        func prepare(_ view: WKWebView, path: String) {
            desiredPath = path
            guard let port = origin.port else { return }
            let allowed = "^http://127[.]0[.]0[.]1:\(port)/"
            let rules = """
            [
              {"trigger":{"url-filter":".*"},"action":{"type":"block"}},
              {"trigger":{"url-filter":"\(allowed)"},"action":{"type":"ignore-previous-rules"}}
            ]
            """
            WKContentRuleListStore.default().compileContentRuleList(forIdentifier: "dcnmc-loopback-\(port)", encodedContentRuleList: rules) {
                [weak self, weak view] compiled, error in
                guard let self, let view else { return }
                if let compiled {
                    view.configuration.userContentController.add(compiled)
                    self.ready = true
                    self.navigate(view, path: self.desiredPath)
                } else {
                    self.failure(view, "The isolated web view could not be initialized.")
                }
            }
        }

        func navigate(_ view: WKWebView, path: String) {
            desiredPath = path
            guard ready, path != loadedPath,
                  let url = URL(string: path, relativeTo: origin)?.absoluteURL,
                  sameOrigin(url, origin) else { return }
            loadedPath = path
            view.load(URLRequest(url: url))
        }

        private func failure(_ view: WKWebView, _ message: String) {
            view.loadHTMLString("""
            <!doctype html><meta name="color-scheme" content="dark"><body style="padding:30px;font:15px system-ui">
            <h2>DCNMC connection</h2><p>\(message)</p></body>
            """, baseURL: nil)
        }

        func webView(_ webView: WKWebView, decidePolicyFor action: WKNavigationAction,
                     decisionHandler: @escaping (WKNavigationActionPolicy) -> Void) {
            guard let url = action.request.url else { decisionHandler(.cancel); return }
            if url.absoluteString == "about:blank" { decisionHandler(.allow); return }
            guard sameOrigin(url, origin) else { decisionHandler(.cancel); return }
            if action.targetFrame == nil {
                webView.load(action.request)
                decisionHandler(.cancel)
                return
            }
            decisionHandler(action.shouldPerformDownload && !router ? .download : .allow)
        }

        func webView(_ webView: WKWebView, decidePolicyFor navigationResponse: WKNavigationResponse,
                     decisionHandler: @escaping (WKNavigationResponsePolicy) -> Void) {
            guard let url = navigationResponse.response.url,
                  url.absoluteString == "about:blank" || sameOrigin(url, origin) else { decisionHandler(.cancel); return }
            let disposition = (navigationResponse.response as? HTTPURLResponse)?.value(forHTTPHeaderField: "Content-Disposition")
            if !router && (disposition?.lowercased().contains("attachment") == true || !navigationResponse.canShowMIMEType) {
                decisionHandler(.download)
            } else {
                decisionHandler(navigationResponse.canShowMIMEType ? .allow : .cancel)
            }
        }

        func webView(_ webView: WKWebView, didFailProvisionalNavigation navigation: WKNavigation!, withError error: Error) {
            if (error as NSError).code != NSURLErrorCancelled {
                failure(webView, "The page could not be loaded. Check the verified connection in System.")
            }
        }

        func webView(_ webView: WKWebView, navigationAction: WKNavigationAction, didBecome download: WKDownload) {
            download.delegate = self
        }

        func webView(_ webView: WKWebView, navigationResponse: WKNavigationResponse, didBecome download: WKDownload) {
            download.delegate = self
        }

        func download(_ download: WKDownload, decideDestinationUsing response: URLResponse, suggestedFilename: String,
                      completionHandler: @escaping (URL?) -> Void) {
            guard !router, let url = response.url, sameOrigin(url, origin) else { completionHandler(nil); return }
            let panel = NSSavePanel()
            panel.nameFieldStringValue = URL(fileURLWithPath: suggestedFilename).lastPathComponent
            panel.begin { result in completionHandler(result == .OK ? panel.url : nil) }
        }
    }
}
