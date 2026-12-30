//! D20: least-privilege validation of the shipped Tauri security config.
//!
//! These tests assert the *configuration* (CSP directives + capability
//! permissions) stays least-privilege: no wildcard sources, no
//! `unsafe-eval`, scripts only from `'self'`, and no shell/fs/http/dialog
//! permissions granted to the webview (all privileged work goes through
//! the app's own Tauri commands).
//!
//! Runtime enforcement is UNVERIFIED: whether each platform webview
//! (WebKitGTK / WebView2 / WKWebView / Android WebView) actually enforces
//! this CSP and capability set can only be shown by running the packaged
//! app on that platform, which this test does not do. Do not label D20
//! runtime-verified on the strength of these config assertions.

#[cfg(test)]
mod tests {
    const TAURI_CONF: &str = include_str!("../tauri.conf.json");
    const CAP_DEFAULT: &str = include_str!("../capabilities/default.json");
    const CAP_MOBILE: &str = include_str!("../capabilities/mobile.json");

    /// Extract the CSP string from tauri.conf.json without a JSON parser
    /// dependency: the value of the single `"csp": "..."` entry.
    fn csp() -> &'static str {
        let start = TAURI_CONF.find("\"csp\": \"").expect("csp configured") + "\"csp\": \"".len();
        let end = TAURI_CONF[start..].find('"').expect("csp terminated") + start;
        &TAURI_CONF[start..end]
    }

    fn directive<'a>(csp: &'a str, name: &str) -> Vec<&'a str> {
        csp.split(';')
            .map(str::trim)
            .find(|d| d.split_whitespace().next() == Some(name))
            .unwrap_or_else(|| panic!("CSP missing directive {name}: {csp}"))
            .split_whitespace()
            .skip(1)
            .collect()
    }

    #[test]
    fn csp_is_least_privilege() {
        let csp = csp();
        assert!(!csp.contains('*'), "no wildcard sources: {csp}");
        assert!(!csp.contains("unsafe-eval"), "no unsafe-eval: {csp}");
        assert_eq!(directive(csp, "default-src"), ["'self'"]);
        // Scripts: self only — no unsafe-inline (the one directive that
        // would neutralise CSP against injected markup).
        assert_eq!(directive(csp, "script-src"), ["'self'"]);
        // Svelte emits inline styles; that is the single documented
        // relaxation, confined to style-src.
        assert_eq!(directive(csp, "style-src"), ["'self'", "'unsafe-inline'"]);
        assert_eq!(directive(csp, "object-src"), ["'none'"]);
        assert_eq!(directive(csp, "frame-ancestors"), ["'none'"]);
        assert_eq!(directive(csp, "base-uri"), ["'self'"]);
        assert_eq!(directive(csp, "img-src"), ["'self'", "data:"]);
        assert_eq!(directive(csp, "font-src"), ["'self'", "data:"]);
        // connect-src: Tauri IPC plus the one external origin the update
        // checker needs (api.github.com). Anything else is a regression.
        assert_eq!(
            directive(csp, "connect-src"),
            [
                "'self'",
                "ipc:",
                "http://ipc.localhost",
                "https://api.github.com"
            ]
        );
    }

    /// Permission strings granted by a capability file (the quoted entries
    /// of its `"permissions": [...]` array).
    fn permissions(cap: &str) -> Vec<&str> {
        let start = cap.find("\"permissions\"").expect("permissions present");
        let array = &cap[start..];
        let array = &array[..array.find(']').expect("permissions array closed")];
        array
            .split('"')
            .filter(|s| s.contains(':') && !s.contains(' ') && *s != "permissions")
            .collect()
    }

    #[test]
    fn capabilities_are_least_privilege() {
        // Desktop/default: core defaults + showing the window + app version.
        // No shell, filesystem, http, dialog or opener permissions for the
        // webview — privileged actions go through app commands only.
        assert_eq!(
            permissions(CAP_DEFAULT),
            [
                "core:default",
                "core:window:allow-show",
                "core:app:allow-version"
            ]
        );
        // Mobile adds only the OS share sheet, scoped to Android.
        assert_eq!(permissions(CAP_MOBILE), ["sharesheet:allow-share-text"]);
        assert!(CAP_MOBILE.contains("\"platforms\": [\"android\"]"));
        for cap in [CAP_DEFAULT, CAP_MOBILE] {
            assert!(
                cap.contains("\"windows\": [\"main\"]"),
                "single main window only"
            );
            for forbidden in ["shell:", "fs:", "http:", "dialog:", "opener:", "process:"] {
                assert!(!cap.contains(forbidden), "forbidden permission {forbidden}");
            }
        }
    }
}
