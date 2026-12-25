@testable import Citadel
import NIO
import NIOConcurrencyHelpers
@preconcurrency import NIOSSH
import XCTest

/// A server prints as fast as it is let. What it has written shows how much the client took in.
@available(macOS 15.0, *)
final class TTYOutputPacingTests: XCTestCase {
    private static let chunkSize = 16 * 1024

    func testServerWaitsWhileOutputIsUnreadAndNothingIsLost() async throws {
        let shell = PrintingShell(chunks: 512)
        try await withClient(shell) { client in
            try await client.withPTY(.fixture) { inbound, _ in
                var iterator = inbound.makeAsyncIterator()
                var received = ReceivedOutput(chunkSize: Self.chunkSize)
                received.append(try await iterator.next())

                let written = try await shell.writtenByteCountOnceStill()
                XCTAssertLessThan(written, 1024 * 1024)

                while let output = try await iterator.next() { received.append(output) }
                XCTAssertEqual(received.byteCount, 512 * Self.chunkSize)
                XCTAssertTrue(received.isInOrder)
            }
        }
    }

    func testOutputThatIsUnreadWhenTheServerClosesIsStillRead() async throws {
        let shell = PrintingShell(chunks: 20)
        try await withClient(shell) { client in
            try await client.withPTY(.fixture) { inbound, _ in
                var iterator = inbound.makeAsyncIterator()
                var received = ReceivedOutput(chunkSize: Self.chunkSize)
                received.append(try await iterator.next())
                _ = try await shell.writtenByteCountOnceStill()

                while let output = try await iterator.next() { received.append(output) }
                XCTAssertEqual(received.byteCount, 20 * Self.chunkSize)
                XCTAssertTrue(received.isInOrder)
            }
        }
    }

    func testAnotherSessionGoesOnWhileOneIsHeldBackAndEitherCanBeLeft() async throws {
        let shell = PrintingShell(chunks: 512)
        try await withClient(shell) { client in
            try await client.withPTY(.fixture) { heldBack, _ in
                var iterator = heldBack.makeAsyncIterator()
                _ = try await iterator.next()
                _ = try await shell.writtenByteCountOnceStill()

                try await client.withPTY(.fixture) { inbound, _ in
                    var byteCount = 0
                    for try await output in inbound {
                        byteCount += output.buffer.readableBytes
                        if byteCount > 4 * 1024 * 1024 { break }
                    }
                    XCTAssertGreaterThan(byteCount, 4 * 1024 * 1024)
                }
            }
        }
    }

    // MARK: - Helpers

    private func withClient(_ shell: PrintingShell, perform: (SSHClient) async throws -> Void) async throws {
        let server = try await SSHServer.host(
            host: "localhost",
            port: 0,
            hostKeys: [NIOSSHPrivateKey(ed25519Key: .init())],
            authenticationDelegate: AuthDelegate(supportedAuthenticationMethods: .password) { _, promise in
                promise.succeed(.success)
            }
        )
        server.enableShell(withDelegate: shell)
        let client = try await SSHClient.connect(
            host: "localhost",
            port: try XCTUnwrap(server.channel.localAddress?.port),
            authenticationMethod: .passwordBased(username: "citadel", password: "test"),
            hostKeyValidator: .acceptAnything(),
            reconnect: .never
        )
        let result: Result<Void, Error>
        do { result = .success(try await perform(client)) } catch { result = .failure(error) }
        try? await client.close()
        try? await server.close()
        try result.get()
    }
}

private struct ReceivedOutput {
    let chunkSize: Int
    private(set) var byteCount = 0
    private(set) var isInOrder = true

    mutating func append(_ output: ExecCommandOutput?) {
        for byte in output?.buffer.readableBytesView ?? ByteBufferView() {
            if byte != PrintingShell.byte(at: byteCount / chunkSize) { isInOrder = false }
            byteCount += 1
        }
    }
}

private extension ExecCommandOutput {
    var buffer: ByteBuffer {
        switch self { case .stdout(let buffer), .stderr(let buffer): buffer }
    }
}

private extension SSHChannelRequestEvent.PseudoTerminalRequest {
    static var fixture: Self {
        .init(
            wantReply: true, term: "xterm", terminalCharacterWidth: 80, terminalRowHeight: 24,
            terminalPixelWidth: 0, terminalPixelHeight: 0, terminalModes: .init([:])
        )
    }
}

/// Counts only what the SSH window let through.
private final class PrintingShell: ShellDelegate {
    private let chunks: Int
    private let written = NIOLockedValueBox(0)

    init(chunks: Int) { self.chunks = chunks }

    static func byte(at chunk: Int) -> UInt8 { UInt8(truncatingIfNeeded: chunk) }

    func startShell(
        inbound: AsyncStream<ShellClientEvent>, outbound: ShellOutboundWriter, context: SSHShellContext
    ) async throws {
        for chunk in 0..<chunks {
            let data = ByteBuffer(repeating: Self.byte(at: chunk), count: 16 * 1024)
            try await context.channel.writeAndFlush(data)
            written.withLockedValue { $0 += data.readableBytes }
        }
    }

    /// Waits until the server has written nothing for half a second.
    func writtenByteCountOnceStill() async throws -> Int {
        var last = -1
        while true {
            let now = written.withLockedValue { $0 }
            if now == last { return now }
            last = now
            try await Task.sleep(for: .milliseconds(500))
        }
    }
}
