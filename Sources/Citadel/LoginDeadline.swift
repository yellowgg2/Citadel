import NIO
import NIOSSH

/// Bounds how long the server may keep a login waiting.
///
/// The clock stops while the application answers a host key or credential question, because the answer
/// may come from a person. The server gets the full limit again after each answer, so time it already
/// used cannot turn a slow answer into a failed login.
///
/// All state is confined to `eventLoop`.
final class LoginDeadline: @unchecked Sendable {
    private let eventLoop: EventLoop
    private let onExpiry: @Sendable () -> Void
    private let timeout: TimeAmount
    private var expiry: Scheduled<Void>?
    private var isFinished = false

    init(eventLoop: EventLoop, timeout: TimeAmount, onExpiry: @escaping @Sendable () -> Void) {
        self.eventLoop = eventLoop
        self.timeout = timeout
        self.onExpiry = onExpiry
    }

    func start() {
        eventLoop.preconditionInEventLoop()
        guard !isFinished, expiry == nil else { return }
        expiry = eventLoop.scheduleTask(in: timeout) { [self] in
            finish()
            onExpiry()
        }
    }

    func finish() {
        eventLoop.preconditionInEventLoop()
        isFinished = true
        expiry?.cancel()
        expiry = nil
    }

    /// Stops the clock until `answer` completes.
    func pause<Answer>(until answer: EventLoopFuture<Answer>) {
        eventLoop.preconditionInEventLoop()
        expiry?.cancel()
        expiry = nil
        answer.hop(to: eventLoop).whenComplete { [self] _ in start() }
    }
}

/// Stops the login clock while the wrapped validator decides on a host key.
struct DeadlinePausingHostKeyValidator: NIOSSHClientServerAuthenticationDelegate {
    let validator: SSHHostKeyValidator
    let deadline: LoginDeadline

    func validateHostKey(hostKey: NIOSSHPublicKey, validationCompletePromise: EventLoopPromise<Void>) {
        deadline.pause(until: validationCompletePromise.futureResult)
        validator.validateHostKey(hostKey: hostKey, validationCompletePromise: validationCompletePromise)
    }
}

/// Stops the login clock while the wrapped method produces a credential.
struct DeadlinePausingAuthenticationDelegate: NIOSSHClientUserAuthenticationDelegate {
    let method: SSHAuthenticationMethod
    let deadline: LoginDeadline

    func nextAuthenticationType(
        availableMethods: NIOSSHAvailableUserAuthenticationMethods,
        nextChallengePromise: EventLoopPromise<NIOSSHUserAuthenticationOffer?>
    ) {
        deadline.pause(until: nextChallengePromise.futureResult)
        method.nextAuthenticationType(
            availableMethods: availableMethods,
            nextChallengePromise: nextChallengePromise
        )
    }
}
