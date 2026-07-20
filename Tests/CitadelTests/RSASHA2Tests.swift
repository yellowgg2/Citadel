import Foundation
import Crypto
import NIOSSH
import Testing
@testable import Citadel

struct RSASHA2Tests {
    /// RSA user authentication과 signature wrapper는 RFC 8332 SHA-512 algorithm을 선언한다.
    @Test
    func rsaSHA2_algorithmIdentifiers_useRSAWithSHA512() {
        #expect(Insecure.RSA.Signature.signaturePrefix == "rsa-sha2-512")
    }

    /// RSA SHA-2를 사용해도 OpenSSH public-key blob의 key type은 ssh-rsa로 유지한다.
    @Test
    func rsaSHA2_publicKeySerialization_keepsLegacyKeyType() {
        #expect(Insecure.RSA.PrivateKey.keyPrefix == "ssh-rsa")
        #expect(Insecure.RSA.PublicKey.publicKeyPrefix == "ssh-rsa")
    }

    /// RSA SHA-2 signature는 원본 payload에서만 검증된다.
    @Test
    func rsaSHA2_signature_validatesOriginalPayloadAndRejectsTampering() throws {
        let privateKey = try Insecure.RSA.PrivateKey(sshRsa: rsaOpenSSHTestKey)
        let payload = Data("pixterm-rsa-sha2-vector".utf8)

        let signature: Insecure.RSA.Signature = try privateKey.signature(for: payload)

        #expect(privateKey._publicKey.isValidSignature(signature, for: payload))
        #expect(!privateKey._publicKey.isValidSignature(signature, for: payload + [0x00]))

        var tamperedSignature = signature.rawRepresentation
        tamperedSignature[tamperedSignature.startIndex] ^= 0x01
        #expect(!privateKey._publicKey.isValidSignature(
            Insecure.RSA.Signature(rawRepresentation: tamperedSignature),
            for: payload
        ))
    }
}

struct ExactNIOSSHDependencyPinTests {
    /// Citadel은 검토된 NIOSSH fork commit을 branch나 version range가 아닌 exact revision으로 고정한다.
    @Test
    func packageManifest_usesReviewedForkExactRevision() throws {
        let packageURL = URL(fileURLWithPath: #filePath)
            .deletingLastPathComponent()
            .deletingLastPathComponent()
            .deletingLastPathComponent()
            .appendingPathComponent("Package.swift")
        let manifest = try String(contentsOf: packageURL, encoding: .utf8)
        let exactForkPattern = #"\.package\(\s*url:\s*\"https://github\.com/yellowgg2/swift-nio-ssh\.git\",\s*revision:\s*\"[0-9a-f]{40}\"\s*\)"#

        #expect(manifest.range(of: exactForkPattern, options: .regularExpression) != nil)
        #expect(!manifest.contains(#""0.3.4" ..< "0.4.0""#))
    }
}
