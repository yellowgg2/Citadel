import Foundation
import Crypto
import NIOSSH
import Testing
@testable import Citadel

private let rsaSHA2OpenSSHEnvironmentKeys = [
    "CITADEL_RSA_SHA2_HOST",
    "CITADEL_RSA_SHA2_PORT",
    "CITADEL_RSA_SHA2_USERNAME",
    "CITADEL_RSA_SHA2_PRIVATE_KEY_PATH",
    "CITADEL_RSA_SHA2_PASSPHRASE_PATH",
    "CITADEL_RSA_SHA2_HOST_PUBLIC_KEY_PATH",
]

private let isRSASHA2OpenSSHEnvironmentConfigured = rsaSHA2OpenSSHEnvironmentKeys.allSatisfy {
    ProcessInfo.processInfo.environment[$0] != nil
}

@Suite(.serialized)
struct RSASHA2OpenSSHIntegrationTests {
    /// Encrypted RSA key는 잘못된 passphrase로 네트워크 연결 전에 파싱에 실패한다.
    @Test(.enabled(if: isRSASHA2OpenSSHEnvironmentConfigured))
    func encryptedRSAKey_wrongPassphraseIsRejected() throws {
        let environment = ProcessInfo.processInfo.environment
        let privateKeyPath = try #require(environment["CITADEL_RSA_SHA2_PRIVATE_KEY_PATH"])
        let privateKeyBytes = try Data(contentsOf: URL(fileURLWithPath: privateKeyPath))

        #expect(throws: InvalidOpenSSHKey.self) {
            _ = try Insecure.RSA.PrivateKey(
                sshRsa: privateKeyBytes,
                decryptionKey: Data("incorrect-passphrase".utf8)
            )
        }
    }

    /// RSA SHA-2-only OpenSSH endpoint에서 encrypted RSA key 인증이 성공한다.
    @Test(.enabled(if: isRSASHA2OpenSSHEnvironmentConfigured))
    func rsaSHA2_onlyEndpoint_authenticatesWithoutLegacyFallback() async throws {
        let environment = ProcessInfo.processInfo.environment
        let host = try #require(environment["CITADEL_RSA_SHA2_HOST"])
        let port = try #require(environment["CITADEL_RSA_SHA2_PORT"].flatMap(Int.init))
        let username = try #require(environment["CITADEL_RSA_SHA2_USERNAME"])
        let privateKeyPath = try #require(environment["CITADEL_RSA_SHA2_PRIVATE_KEY_PATH"])
        let passphrasePath = try #require(environment["CITADEL_RSA_SHA2_PASSPHRASE_PATH"])
        let hostPublicKeyPath = try #require(environment["CITADEL_RSA_SHA2_HOST_PUBLIC_KEY_PATH"])

        let privateKeyBytes = try Data(contentsOf: URL(fileURLWithPath: privateKeyPath))
        let passphraseBytes = try Data(contentsOf: URL(fileURLWithPath: passphrasePath))
        let passphrase = try #require(String(data: passphraseBytes, encoding: .utf8))
            .trimmingCharacters(in: .whitespacesAndNewlines)
        let hostPublicKeyText = try String(
            contentsOf: URL(fileURLWithPath: hostPublicKeyPath),
            encoding: .utf8
        )
        let privateKey = try Insecure.RSA.PrivateKey(
            sshRsa: privateKeyBytes,
            decryptionKey: Data(passphrase.utf8)
        )
        let trustedHostKey = try NIOSSHPublicKey(openSSHPublicKey: hostPublicKeyText)

        let client = try await SSHClient.connect(
            host: host,
            port: port,
            authenticationMethod: .rsa(username: username, privateKey: privateKey),
            hostKeyValidator: .trustedKeys([trustedHostKey]),
            reconnect: .never
        )

        #expect(client.isConnected)
        try await client.close()
    }

    /// RSA SHA-2 endpoint는 등록되지 않은 RSA 공개키 인증을 거부한다.
    @Test(.enabled(if: isRSASHA2OpenSSHEnvironmentConfigured))
    func rsaSHA2_endpointRejectsUnauthorizedRSAKey() async throws {
        let environment = ProcessInfo.processInfo.environment
        let host = try #require(environment["CITADEL_RSA_SHA2_HOST"])
        let port = try #require(environment["CITADEL_RSA_SHA2_PORT"].flatMap(Int.init))
        let username = try #require(environment["CITADEL_RSA_SHA2_USERNAME"])
        let hostPublicKeyPath = try #require(environment["CITADEL_RSA_SHA2_HOST_PUBLIC_KEY_PATH"])
        let hostPublicKeyText = try String(
            contentsOf: URL(fileURLWithPath: hostPublicKeyPath),
            encoding: .utf8
        )
        let trustedHostKey = try NIOSSHPublicKey(openSSHPublicKey: hostPublicKeyText)
        let unauthorizedKey = try Insecure.RSA.PrivateKey(sshRsa: rsaOpenSSHTestKey)

        await #expect(throws: (any Error).self) {
            let client = try await SSHClient.connect(
                host: host,
                port: port,
                authenticationMethod: .rsa(username: username, privateKey: unauthorizedKey),
                hostKeyValidator: .trustedKeys([trustedHostKey]),
                reconnect: .never
            )
            try await client.close()
        }
    }
}
