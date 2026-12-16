import Crypto
import NIO
import NIOSSH
import XCTest
@testable import Citadel

/// The login timeout bounds how long the server may keep the client waiting. Time the
/// application spends answering a host key or credential question must not count against it.
final class LoginTimeoutTests: XCTestCase {
    private let loginTimeout = TimeAmount.milliseconds(800)
    private let userDelay = TimeAmount.milliseconds(1_600)

    func testSlowCredentialAnswerDoesNotTimeOut() async throws {
        try await withServer { port in
            let client = try await SSHClient.connect(
                to: self.settings(port: port, credentialDelay: self.userDelay)
            )
            try await client.close()
        }
    }

    func testSlowHostKeyAnswerDoesNotTimeOut() async throws {
        try await withServer { port in
            let client = try await SSHClient.connect(
                to: self.settings(port: port, hostKeyDelay: self.userDelay)
            )
            try await client.close()
        }
    }

    func testServerThatNeverSpeaksStillTimesOut() async throws {
        let server = try await ServerBootstrap(group: MultiThreadedEventLoopGroup.singleton)
            .bind(host: "127.0.0.1", port: 0)
            .get()
        let port = try XCTUnwrap(server.localAddress?.port)
        await assertLoginTimesOut(settings(port: port))
        try await server.close()
    }

    func testServerThatStallsAfterCredentialAnswerStillTimesOut() async throws {
        try await withServer(answersAuthentication: false) { port in
            await self.assertLoginTimesOut(
                self.settings(port: port, credentialDelay: self.userDelay)
            )
        }
    }

    func testServerThatHangsUpWhileCredentialIsPendingFailsWithoutWaitingForTheAnswer() async throws {
        let started = NIODeadline.now()
        try await withServer(hangsUpAfter: .milliseconds(300)) { port in
            do {
                let client = try await SSHClient.connect(
                    to: self.settings(port: port, credentialDelay: .seconds(4))
                )
                try? await client.close()
                XCTFail("Expected the connection to fail")
            } catch ChannelError.connectTimeout {
                XCTFail("The server hung up; this is not a login timeout")
            } catch {
                XCTAssertLessThan(NIODeadline.now() - started, .seconds(2))
            }
        }
    }

    // MARK: - Fixtures

    private func settings(
        port: Int,
        hostKeyDelay: TimeAmount = .zero,
        credentialDelay: TimeAmount = .zero
    ) -> SSHClientSettings {
        var settings = SSHClientSettings(
            host: "127.0.0.1",
            port: port,
            authenticationMethod: { .custom(DelayedPassword(delay: credentialDelay)) },
            hostKeyValidator: .custom(DelayedHostKeyApproval(delay: hostKeyDelay))
        )
        settings.loginTimeout = loginTimeout
        return settings
    }

    private func assertLoginTimesOut(
        _ settings: SSHClientSettings,
        file: StaticString = #filePath,
        line: UInt = #line
    ) async {
        do {
            let client = try await SSHClient.connect(to: settings)
            try? await client.close()
            XCTFail("Expected the login to time out", file: file, line: line)
        } catch ChannelError.connectTimeout(let timeout) {
            XCTAssertEqual(timeout, loginTimeout, file: file, line: line)
        } catch {
            XCTFail("Expected connectTimeout, got \(error)", file: file, line: line)
        }
    }

    /// With `hangsUpAfter`, a relay in front of the server drops the connection.
    private func withServer(
        answersAuthentication: Bool = true,
        hangsUpAfter hangUpDelay: TimeAmount? = nil,
        _ body: (Int) async throws -> Void
    ) async throws {
        let port = try await unusedPort()
        let server = try await SSHServer.host(
            host: "127.0.0.1",
            port: port,
            hostKeys: [NIOSSHPrivateKey(ed25519Key: .init())],
            authenticationDelegate: PasswordServer(answers: answersAuthentication)
        )
        do {
            if let hangUpDelay {
                let relay = try await startRelay(to: port, hangsUpAfter: hangUpDelay)
                try await body(XCTUnwrap(relay.localAddress?.port))
                try await relay.close()
            } else {
                try await body(port)
            }
        } catch {
            try? await server.close()
            throw error
        }
        try await server.close()
    }

    private func startRelay(to port: Int, hangsUpAfter delay: TimeAmount) async throws -> Channel {
        try await ServerBootstrap(group: MultiThreadedEventLoopGroup.singleton)
            .childChannelInitializer { inbound in
                inbound.eventLoop.scheduleTask(in: delay) { inbound.close(promise: nil) }
                return ClientBootstrap(group: inbound.eventLoop)
                    .channelInitializer { $0.pipeline.addHandler(Forwarder(to: inbound)) }
                    .connect(host: "127.0.0.1", port: port)
                    .flatMap { inbound.pipeline.addHandler(Forwarder(to: $0)) }
            }
            .bind(host: "127.0.0.1", port: 0)
            .get()
    }

    private func unusedPort() async throws -> Int {
        let probe = try await ServerBootstrap(group: MultiThreadedEventLoopGroup.singleton)
            .bind(host: "127.0.0.1", port: 0)
            .get()
        let port = try XCTUnwrap(probe.localAddress?.port)
        try await probe.close()
        return port
    }
}

private final class Forwarder: ChannelInboundHandler, Sendable {
    typealias InboundIn = ByteBuffer

    let peer: Channel

    init(to peer: Channel) {
        self.peer = peer
    }

    func channelRead(context: ChannelHandlerContext, data: NIOAny) {
        peer.writeAndFlush(unwrapInboundIn(data), promise: nil)
    }

    func channelInactive(context: ChannelHandlerContext) {
        peer.close(promise: nil)
    }
}

private final class DelayedPassword: NIOSSHClientUserAuthenticationDelegate, Sendable {
    let delay: TimeAmount

    init(delay: TimeAmount) {
        self.delay = delay
    }

    func nextAuthenticationType(
        availableMethods: NIOSSHAvailableUserAuthenticationMethods,
        nextChallengePromise: EventLoopPromise<NIOSSHUserAuthenticationOffer?>
    ) {
        nextChallengePromise.futureResult.eventLoop.scheduleTask(in: delay) {
            nextChallengePromise.succeed(
                NIOSSHUserAuthenticationOffer(
                    username: "fixture",
                    serviceName: "",
                    offer: .password(.init(password: "fixture"))
                )
            )
        }
    }
}

private final class DelayedHostKeyApproval: NIOSSHClientServerAuthenticationDelegate, Sendable {
    let delay: TimeAmount

    init(delay: TimeAmount) {
        self.delay = delay
    }

    func validateHostKey(hostKey: NIOSSHPublicKey, validationCompletePromise: EventLoopPromise<Void>) {
        validationCompletePromise.futureResult.eventLoop.scheduleTask(in: delay) {
            validationCompletePromise.succeed(())
        }
    }
}

private final class PasswordServer: NIOSSHServerUserAuthenticationDelegate, Sendable {
    let answers: Bool
    let supportedAuthenticationMethods: NIOSSHAvailableUserAuthenticationMethods = .password

    init(answers: Bool) {
        self.answers = answers
    }

    func requestReceived(
        request: NIOSSHUserAuthenticationRequest,
        responsePromise: EventLoopPromise<NIOSSHUserAuthenticationOutcome>
    ) {
        if answers {
            responsePromise.succeed(.success)
        } else {
            // Stays silent until the client has given up, then releases the promise.
            responsePromise.futureResult.eventLoop.scheduleTask(in: .seconds(5)) {
                responsePromise.succeed(.failure)
            }
        }
    }
}
