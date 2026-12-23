#if canImport(Darwin)
import Darwin
#elseif canImport(Glibc)
import Glibc
#endif
import Crypto
import NIO
import NIOSSH
import XCTest
@testable import Citadel

/// A quiet connection to a server that is gone looks alive until something checks it.
final class TCPKeepaliveTests: XCTestCase {
    func testKeepaliveIsAppliedToTheSocket() async throws {
        let options = try await socketOptions(
            keepalive: .init(idleSeconds: 45, intervalSeconds: 15, maximumMissedChecks: 3)
        )
        XCTAssertNotEqual(options.isEnabled, 0)
        XCTAssertEqual(options.idle, 45)
        XCTAssertEqual(options.interval, 15)
        XCTAssertEqual(options.count, 3)
    }

    func testKeepaliveStaysOffByDefault() async throws {
        let options = try await socketOptions(keepalive: nil)
        XCTAssertEqual(options.isEnabled, 0)
    }

    private func socketOptions(
        keepalive: SSHTCPKeepalive?
    ) async throws -> (isEnabled: Int32, idle: Int32, interval: Int32, count: Int32) {
        let server = try await ServerBootstrap(group: MultiThreadedEventLoopGroup.singleton)
            .childChannelInitializer { channel in
                let configuration = SSHServerConfiguration(
                    hostKeys: [NIOSSHPrivateKey(ed25519Key: .init())],
                    userAuthDelegate: AcceptEveryone()
                )
                return channel.eventLoop.makeCompletedFuture {
                    try channel.pipeline.syncOperations.addHandler(NIOSSHHandler(
                        role: .server(configuration), allocator: channel.allocator,
                        inboundChildChannelInitializer: nil
                    ))
                }
            }
            .bind(host: "127.0.0.1", port: 0).get()
        var settings = SSHClientSettings(
            host: "127.0.0.1", port: try XCTUnwrap(server.localAddress?.port),
            authenticationMethod: { .passwordBased(username: "user", password: "password") },
            hostKeyValidator: .acceptAnything()
        )
        settings.tcpKeepalive = keepalive
        let client = try await SSHClient.connect(to: settings)
        let channel = client.session.channel
        func option(_ level: Int32, _ name: Int32) async throws -> Int32 {
            try await channel.getOption(ChannelOptions.socket(SocketOptionLevel(level), SocketOptionName(name))).get()
        }
        let result = (
            try await option(SOL_SOCKET, SO_KEEPALIVE),
            try await option(Int32(IPPROTO_TCP), SSHTCPKeepalive.idleOption),
            try await option(Int32(IPPROTO_TCP), TCP_KEEPINTVL),
            try await option(Int32(IPPROTO_TCP), TCP_KEEPCNT)
        )
        try await client.close()
        try await server.close()
        return result
    }
}

private final class AcceptEveryone: NIOSSHServerUserAuthenticationDelegate {
    let supportedAuthenticationMethods: NIOSSHAvailableUserAuthenticationMethods = .password

    func requestReceived(
        request: NIOSSHUserAuthenticationRequest,
        responsePromise: EventLoopPromise<NIOSSHUserAuthenticationOutcome>
    ) {
        responsePromise.succeed(.success)
    }
}
