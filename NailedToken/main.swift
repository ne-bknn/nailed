// SPDX-License-Identifier: Apache-2.0
import AppKit
import SwiftUI

if CommandLine.arguments.dropFirst().first == "--ctk-signer" {
    do { try SigningJob.run() }
    catch { NSLog("NailedCTK XPC startup failed"); exit(1) }
    exit(0)
}


final class MenuDelegate: NSObject, NSApplicationDelegate {
    func applicationDidFinishLaunching(_ notification: Notification) {
        do {
            if try TokenMenu.registered() { try SigningJob.shared.start() }
        } catch { NSAlert(error: error).runModal() }
    }

    func applicationWillTerminate(_ notification: Notification) {
        SigningJob.shared.stop()
    }
}

struct TokenApp: App {
    @NSApplicationDelegateAdaptor(MenuDelegate.self) var delegate

    var body: some Scene {
        MenuBarExtra("nailed Hardware Token", systemImage: "key.fill") { TokenMenu() }
    }
}

NSApplication.shared.setActivationPolicy(.accessory)
TokenApp.main()
