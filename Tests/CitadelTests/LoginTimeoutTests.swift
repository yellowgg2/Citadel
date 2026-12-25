import Crypto
#if canImport(Darwin)
import Darwin
#endif
import NIO
import NIOConcurrencyHelpers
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

    func testServerThatStallsAfterHostKeyAnswerStillTimesOut() async throws {
        try await withServer(answersAuthentication: false) { port in
            await self.assertLoginTimesOut(self.settings(port: port, hostKeyDelay: self.userDelay))
        }
    }

    func testServerGetsTheFullLimitAfterAnAnswer() async throws {
        // 500 ms of server work on each side of the answer is within the limit, although the sum is not.
        try await withServer(authenticationDelay: .milliseconds(500)) { port in
            let client = try await SSHClient.connect(
                to: self.settings(port: port, hostKeyDelay: .milliseconds(500), credentialDelay: self.userDelay)
            )
            try await client.close()
        }
    }

    func testServerThatHangsUpWhileCredentialIsPendingFailsWithoutWaitingForTheAnswer() async throws {
        try await withServer(hangsUpAfter: .milliseconds(500)) { port in
            let password = DelayedPassword(delay: .seconds(4))
            let settings = self.settings(port: port, password: password)
            await self.assertHangUpFails { try await SSHClient.connect(to: settings) }
            XCTAssertTrue(password.wasAsked.withLockedValue { $0 })
        }
    }

    func testExistingChannelConnectsAfterSlowAnswer() async throws {
        try await withServer { port in
            let channel = try await self.rawChannel(to: port)
            let client = try await SSHClient.connect(
                on: channel,
                settings: self.settings(port: port, credentialDelay: self.userDelay)
            )
            try await client.close()
        }
    }

    func testExistingChannelThatHangsUpWhileCredentialIsPendingFails() async throws {
        try await withServer(hangsUpAfter: .milliseconds(500)) { port in
            let channel = try await self.rawChannel(to: port)
            let password = DelayedPassword(delay: .seconds(4))
            let settings = self.settings(port: port, password: password)
            await self.assertHangUpFails { try await SSHClient.connect(on: channel, settings: settings) }
            XCTAssertTrue(password.wasAsked.withLockedValue { $0 })
        }
    }

    func testTimeoutClosesTheConnection() async throws {
        let server = try await ServerBootstrap(group: MultiThreadedEventLoopGroup.singleton)
            .bind(host: "127.0.0.1", port: 0)
            .get()
        let port = try XCTUnwrap(server.localAddress?.port)
        let channel = try await rawChannel(to: port)
        do {
            _ = try await SSHClient.connect(on: channel, settings: settings(port: port))
            XCTFail("Expected the login to time out")
        } catch {}
        try await channel.closeFuture.get()
        XCTAssertFalse(channel.isActive)
        try await server.close()
    }

    func testRejectedCredentialClosesTheConnection() async throws {
        try await withServer(outcome: .failure) { port in
            await self.assertLoginFailureCloses(try await self.rawChannel(to: port), self.settings(port: port)) {
                if case SSHClientError.allAuthenticationOptionsFailed = $0 { true } else { false }
            }
        }
    }

    func testCredentialThatCannotBeGivenClosesTheConnection() async throws {
        try await withServer { port in
            var settings = self.settings(port: port)
            settings.authenticationMethod = { .custom(NoPassword()) }
            await self.assertLoginFailureCloses(try await self.rawChannel(to: port), settings) {
                $0 is NoPassword.Cancelled
            }
        }
    }

    func testRejectedHostKeyClosesTheConnection() async throws {
        try await withServer { port in
            var settings = self.settings(port: port)
            settings.hostKeyValidator = .trustedKeys([])
            await self.assertLoginFailureCloses(try await self.rawChannel(to: port), settings) { $0 is InvalidHostKey }
        }
    }

    #if canImport(Darwin)
    func testHostThatNeverAcceptsTheConnectionReportsATimeout() async throws {
        // A listener whose backlog is full leaves further connection attempts unanswered.
        let listener = socket(AF_INET, SOCK_STREAM, 0)
        defer { close(listener) }
        var address = sockaddr_in()
        address.sin_family = sa_family_t(AF_INET)
        address.sin_addr.s_addr = inet_addr("127.0.0.1")
        var length = socklen_t(MemoryLayout<sockaddr_in>.size)
        let bound = withUnsafeMutablePointer(to: &address) { pointer in
            pointer.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                Darwin.bind(listener, $0, length) == 0 && listen(listener, 1) == 0
                    && getsockname(listener, $0, &length) == 0
            }
        }
        XCTAssertTrue(bound)
        var fillers: [Int32] = []
        defer { fillers.forEach { close($0) } }
        for _ in 0..<16 {
            let filler = socket(AF_INET, SOCK_STREAM, 0)
            _ = fcntl(filler, F_SETFL, O_NONBLOCK)
            _ = withUnsafePointer(to: &address) { pointer in
                pointer.withMemoryRebound(to: sockaddr.self, capacity: 1) { Darwin.connect(filler, $0, length) }
            }
            fillers.append(filler)
        }

        do {
            _ = try await SSHClient.connect(to: settings(port: Int(UInt16(bigEndian: address.sin_port))))
            XCTFail("Expected the connection to time out")
        } catch let error as NIOConnectionError {
            guard case ChannelError.connectTimeout? = error.connectionErrors.last?.error as? ChannelError else {
                return XCTFail("Expected connectTimeout, got \(error)")
            }
        } catch ChannelError.connectTimeout {
        } catch {
            XCTFail("Expected connectTimeout, got \(error)")
        }
    }
    #endif

    func testExistingChannelWithAuthenticationMethodConnects() async throws {
        try await withServer { port in
            let channel = try await self.rawChannel(to: port)
            let client = try await SSHClient.connect(
                on: channel,
                authenticationMethod: .passwordBased(username: "fixture", password: "fixture"),
                hostKeyValidator: .acceptAnything()
            )
            XCTAssertTrue(client.isConnected)
            try await client.close()
        }
    }

    private func rawChannel(to port: Int) async throws -> Channel {
        try await ClientBootstrap(group: MultiThreadedEventLoopGroup.singleton)
            .connect(host: "127.0.0.1", port: port)
            .get()
    }

    /// The server in these tests never hangs up itself. The error shows that the login clock did not end the login.
    private func assertLoginFailureCloses(
        _ channel: Channel,
        _ settings: SSHClientSettings,
        file: StaticString = #filePath,
        line: UInt = #line,
        isExpected: (any Error) -> Bool
    ) async {
        do {
            _ = try await SSHClient.connect(on: channel, settings: settings)
            XCTFail("Expected the login to fail", file: file, line: line)
        } catch {
            XCTAssertTrue(isExpected(error), "\(error)", file: file, line: line)
        }
        let closed = expectation(description: "connection closed")
        channel.closeFuture.whenComplete { _ in closed.fulfill() }
        await fulfillment(of: [closed], timeout: 1)
    }

    private func assertHangUpFails(
        _ connect: @escaping @Sendable () async throws -> SSHClient,
        file: StaticString = #filePath,
        line: UInt = #line
    ) async {
        let finished = expectation(description: "connect finished")
        Task {
            defer { finished.fulfill() }
            do {
                let client = try await connect()
                try? await client.close()
                XCTFail("Expected the connection to fail", file: file, line: line)
            } catch ChannelError.connectTimeout {
                XCTFail("The server hung up; this is not a login timeout", file: file, line: line)
            } catch {}
        }
        await fulfillment(of: [finished], timeout: 2)
    }

    // MARK: - Fixtures

    private func settings(
        port: Int,
        hostKeyDelay: TimeAmount = .zero,
        credentialDelay: TimeAmount = .zero,
        password: DelayedPassword? = nil
    ) -> SSHClientSettings {
        let password = password ?? DelayedPassword(delay: credentialDelay)
        var settings = SSHClientSettings(
            host: "127.0.0.1",
            port: port,
            authenticationMethod: { .custom(password) },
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
        let started = NIODeadline.now()
        do {
            let client = try await SSHClient.connect(to: settings)
            try? await client.close()
            XCTFail("Expected the login to time out", file: file, line: line)
        } catch ChannelError.connectTimeout(let timeout) {
            XCTAssertEqual(timeout, loginTimeout, file: file, line: line)
            XCTAssertLessThan(
                NIODeadline.now() - started, userDelay + loginTimeout + .seconds(1), file: file, line: line
            )
        } catch {
            XCTFail("Expected connectTimeout, got \(error)", file: file, line: line)
        }
    }

    /// With `hangsUpAfter`, a relay in front of the server drops the connection.
    private func withServer(
        answersAuthentication: Bool = true,
        outcome: NIOSSHUserAuthenticationOutcome = .success,
        authenticationDelay: TimeAmount = .zero,
        hangsUpAfter hangUpDelay: TimeAmount? = nil,
        _ body: (Int) async throws -> Void
    ) async throws {
        let port = try await unusedPort()
        let server = try await SSHServer.host(
            host: "127.0.0.1",
            port: port,
            hostKeys: [NIOSSHPrivateKey(ed25519Key: .init())],
            authenticationDelegate: PasswordServer(
                answers: answersAuthentication, outcome: outcome, delay: authenticationDelay
            )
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
    let wasAsked = NIOLockedValueBox(false)

    init(delay: TimeAmount) {
        self.delay = delay
    }

    func nextAuthenticationType(
        availableMethods: NIOSSHAvailableUserAuthenticationMethods,
        nextChallengePromise: EventLoopPromise<NIOSSHUserAuthenticationOffer?>
    ) {
        wasAsked.withLockedValue { $0 = true }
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

private struct NoPassword: NIOSSHClientUserAuthenticationDelegate {
    struct Cancelled: Error {}

    func nextAuthenticationType(
        availableMethods: NIOSSHAvailableUserAuthenticationMethods,
        nextChallengePromise: EventLoopPromise<NIOSSHUserAuthenticationOffer?>
    ) {
        nextChallengePromise.fail(Cancelled())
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
    let outcome: NIOSSHUserAuthenticationOutcome
    let delay: TimeAmount
    let supportedAuthenticationMethods: NIOSSHAvailableUserAuthenticationMethods = .password

    init(answers: Bool, outcome: NIOSSHUserAuthenticationOutcome, delay: TimeAmount) {
        self.answers = answers
        self.outcome = outcome
        self.delay = delay
    }

    func requestReceived(
        request: NIOSSHUserAuthenticationRequest,
        responsePromise: EventLoopPromise<NIOSSHUserAuthenticationOutcome>
    ) {
        if answers {
            responsePromise.futureResult.eventLoop.scheduleTask(in: delay) {
                responsePromise.succeed(self.outcome)
            }
        } else {
            // Stays silent until the client has given up, then releases the promise.
            responsePromise.futureResult.eventLoop.scheduleTask(in: .seconds(5)) {
                responsePromise.succeed(.failure)
            }
        }
    }
}
