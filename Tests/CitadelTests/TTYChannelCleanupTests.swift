import XCTest
@testable import Citadel

final class TTYChannelCleanupTests: XCTestCase {
    func testCleanupFailureDoesNotMaskCommandExitStatus() async {
        do {
            try await withTTYChannelCleanup(
                operation: {
                    throw SSHClient.CommandFailed(exitCode: 7)
                },
                cleanup: {
                    throw FixtureError.cleanup
                }
            )
            XCTFail("Expected the PTY operation to fail")
        } catch let error as SSHClient.CommandFailed {
            XCTAssertEqual(error.exitCode, 7)
        } catch {
            XCTFail("Expected CommandFailed(7), got \(error)")
        }
    }

    func testCleanupFailureStillSurfacesAfterSuccessfulOperation() async {
        do {
            try await withTTYChannelCleanup(
                operation: {},
                cleanup: {
                    throw FixtureError.cleanup
                }
            )
            XCTFail("Expected cleanup to fail")
        } catch let error as FixtureError {
            XCTAssertEqual(error, .cleanup)
        } catch {
            XCTFail("Expected cleanup error, got \(error)")
        }
    }
}

private enum FixtureError: Error, Equatable {
    case cleanup
}
