// SPDX-License-Identifier: Apache-2.0
import CryptoTokenKit
import CryptoKit

@objc(NailedTokenDriver)
final class NailedTokenDriver: TKTokenDriver, TKTokenDriverDelegate {
    override init() {
        super.init()
        delegate = self
    }

    func tokenDriver(_ driver: TKTokenDriver, tokenFor configuration: TKToken.Configuration) throws -> TKToken {
        guard configuration.instanceID == TokenXPC.instance else { throw TKError(.tokenNotFound) }
        return NailedToken(tokenDriver: driver, instanceID: configuration.instanceID)
    }
}

final class NailedToken: TKToken, TKTokenDelegate {
    override init(tokenDriver: TKTokenDriver, instanceID: TKToken.InstanceID) {
        super.init(tokenDriver: tokenDriver, instanceID: instanceID)
        delegate = self
    }

    func createSession(_ token: TKToken) throws -> TKTokenSession {
        guard configuration.configurationData == TokenXPC.version,
              let cert = configuration.keychainItems.compactMap({ $0 as? TKTokenKeychainCertificate }).first,
              let certificate = SecCertificateCreateWithData(nil, cert.data as CFData)
        else { throw TKError(.corruptedData) }
        return NailedSession(token: self, certificate: certificate)
    }
}

final class NailedSession: TKTokenSession, TKTokenSessionDelegate {
    let certificate: SecCertificate
    let id: Data

    init(token: TKToken, certificate: SecCertificate) {
        self.certificate = certificate
        id = Data(SHA256.hash(data: SecCertificateCopyData(certificate) as Data))
        super.init(token: token)
        delegate = self
    }

    func tokenSession(_ session: TKTokenSession, supports operation: TKTokenOperation,
                      keyObjectID: Any, algorithm: TKTokenKeyAlgorithm) -> Bool {
        operation == .signData && keyObjectID as? Data == id &&
            (algorithm.isAlgorithm(.ecdsaSignatureDigestX962SHA256) ||
             algorithm.isAlgorithm(.ecdsaSignatureDigestX962))
    }

    func tokenSession(_ session: TKTokenSession, sign digest: Data, keyObjectID: Any,
                      algorithm: TKTokenKeyAlgorithm) throws -> Data {
        guard digest.count == 32,
              tokenSession(session, supports: .signData, keyObjectID: keyObjectID, algorithm: algorithm)
        else { throw TKError(.badParameter) }
        let group = try TokenXPC.group()
        let channel = NSXPCConnection(machServiceName: group + ".sign", options: [])
        channel.setCodeSigningRequirement(TokenXPC.requirement(TokenXPC.host, group: group))
        channel.remoteObjectInterface = NSXPCInterface(with: TokenSigning.self)
        channel.resume()
        defer { channel.invalidate() }
        let result = Response()
        let proxy = channel.remoteObjectProxyWithErrorHandler { _ in result.done.signal() }
        guard let peer = proxy as? TokenSigning else { throw TKError(.authenticationFailed) }
        peer.sign(id, digest: digest) { signature in
            result.lock.withLock { result.signature = signature }
            result.done.signal()
        }
        guard result.done.wait(timeout: .now() + 45) == .success else { throw TKError(.authenticationFailed) }
        let signature = result.lock.withLock { result.signature }
        guard TokenXPC.verify(signature, digest: digest, certificate: certificate) else { throw TKError(.authenticationFailed) }
        return signature
    }

    private final class Response: @unchecked Sendable {
        let done = DispatchSemaphore(value: 0)
        let lock = NSLock()
        var signature = Data()
    }
}
