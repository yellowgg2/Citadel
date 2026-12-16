import NIO
import NIOSSH

/// Bounds how long the server may keep a login waiting.
///
/// The clock stops while the application answers a host key or credential question, because the answer
/// may come from a person, and continues with the remaining time once the answer is available.
///
/// All state is confined to `eventLoop`.
final class LoginDeadline: @unchecked Sendable {
    private let eventLoop: EventLoop
    private let onExpiry: @Sendable () -> Void
    private var remaining: TimeAmount
    private var startedAt: NIODeadline?
    private var expiry: Scheduled<Void>?
    private var isFinished = false

    init(eventLoop: EventLoop, timeout: TimeAmount, onExpiry: @escaping @Sendable () -> Void) {
        self.eventLoop = eventLoop
        self.remaining = timeout
        self.onExpiry = onExpiry
    }

    func start() {
        eventLoop.preconditionInEventLoop()
        guard !isFinished, expiry == nil else { return }
        startedAt = .now()
        expiry = eventLoop.scheduleTask(in: remaining) { [self] in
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
        if let startedAt {
            remaining = max(.zero, remaining - (.now() - startedAt))
        }
        startedAt = nil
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
