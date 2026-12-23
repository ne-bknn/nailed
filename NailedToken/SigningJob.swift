// SPDX-License-Identifier: Apache-2.0
import AppKit
import CryptoKit
import CryptoTokenKit

// Registered only in this user's GUI session. No login item or on-disk LaunchAgent.
final class SigningJob {
    static let shared = SigningJob()
    private var target: String?
    private static let domain = "gui/\(getuid())"
    private static let prefix = TokenXPC.host + ".signer."

    private static func launchctl(_ arguments: [String]) throws {
        let p = Process()
        p.executableURL = URL(fileURLWithPath: "/bin/launchctl")
        p.arguments = arguments
        try p.run()
        p.waitUntilExit()
        guard p.terminationStatus == 0 else {
            throw NSError(domain: "NailedCTK", code: Int(p.terminationStatus),
                          userInfo: [NSLocalizedDescriptionKey: "XPC \(arguments[0]) failed. Quit other NailedCTK instances and retry."])
        }
    }

    func start() throws {
        guard target == nil else { return }
        let group = try TokenXPC.group()
        let label = Self.prefix + UUID().uuidString
        guard let path = Bundle.main.executablePath else { throw TKError(.badParameter) }
        let job: [String: Any] = [
            "Label": label, "MachServices": [group + ".sign": true], "RunAtLoad": true,
            "ProgramArguments": [path, "--ctk-signer", String(getpid()), label]
        ]
        let file = FileManager.default.temporaryDirectory.appendingPathComponent(label + ".plist")
        try PropertyListSerialization.data(fromPropertyList: job, format: .xml, options: 0).write(to: file, options: .withoutOverwriting)
        defer { try? FileManager.default.removeItem(at: file) }
        try Self.launchctl(["bootstrap", Self.domain, file.path])
        target = Self.domain + "/" + label
    }

    func stop() {
        if let target {
            do { try Self.launchctl(["bootout", target]) }
            catch { NSLog("Check temporary job with launchctl print %@", target) }
            self.target = nil
        }
    }

    static func run() throws {
        let args = CommandLine.arguments
        guard args.count == 4, let owner = Int32(args[2]), owner > 1,
              args[3].hasPrefix(prefix), UUID(uuidString: String(args[3].dropFirst(prefix.count))) != nil
        else { throw TKError(.badParameter) }
        // Also unload after Xcode Stop or a crashed menu app.
        let watch = DispatchSource.makeProcessSource(identifier: owner, eventMask: .exit, queue: .main)
        let unload: () -> Void = {
            try? launchctl(["bootout", domain + "/" + args[3]])
            exit(0)
        }
        watch.setEventHandler { unload() }
        watch.resume()
        guard kill(owner, 0) == 0 else { unload(); return }
        NSApplication.shared.setActivationPolicy(.prohibited)
        let group = try TokenXPC.group()
        let signer = TokenSigner(owner: owner)
        let listener = NSXPCListener(machServiceName: group + ".sign")
        listener.delegate = signer
        listener.setConnectionCodeSigningRequirement(TokenXPC.requirement(TokenXPC.driverID, group: group))
        listener.resume()
        withExtendedLifetime((listener, signer, watch)) { NSApp.run() }
    }
}

final class TokenSigner: NSObject, NSXPCListenerDelegate, TokenSigning {
    private let owner: pid_t
    private let lock = NSLock()
    init(owner: pid_t) { self.owner = owner }

    func listener(_ listener: NSXPCListener, shouldAcceptNewConnection connection: NSXPCConnection) -> Bool {
        guard connection.effectiveUserIdentifier == geteuid() else { return false }
        connection.exportedInterface = NSXPCInterface(with: TokenSigning.self)
        connection.exportedObject = self
        connection.resume()
        return true
    }

    private func activeCertificate(_ id: Data) throws -> Data {
        guard kill(owner, 0) == 0,
              let config = TKTokenDriver.Configuration.driverConfigurations[TokenXPC.driverID]?.tokenConfigurations[TokenXPC.instance],
              config.configurationData == TokenXPC.version,
              let item = config.keychainItems.compactMap({ $0 as? TKTokenKeychainCertificate }).first,
              item.objectID as? Data == id, Data(SHA256.hash(data: item.data)) == id
        else { throw TKError(.tokenNotFound) }
        return item.data
    }

    func sign(_ certificateID: Data, digest: Data, reply: @escaping (Data) -> Void) {
        guard digest.count == 32, certificateID.count == 32, lock.try() else { reply(Data()); return }
        defer { lock.unlock() }
        do {
            _ = try activeCertificate(certificateID)
            let core = try NailedCore()
            let identity = try TokenIdentity(core: core)
            guard identity.id == certificateID else { throw TKError(.objectNotFound) }
            let signature = try TokenAccess.withPIN(id: certificateID) { pin in
                _ = try activeCertificate(certificateID)
                return try identity.sign(digest, pin: pin, core: core)
            }
            reply(signature)
        } catch { reply(Data()) }
    }
}
