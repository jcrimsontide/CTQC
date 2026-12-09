package ai.crimsontide.ctai;

import java.lang.foreign.MemorySegment;
import java.lang.ref.Cleaner;
import java.lang.ref.Reference;
import java.util.Arrays;
import java.util.Objects;
import java.util.concurrent.locks.StampedLock;

/**
 * Bidirectional stateful {@code 0x05 SessionChannel} handle ({@code CtaiSessionChannel *}) with
 * symmetric {@code Key Phase} ratcheting and initiator-owned async Triple-Hedge PQ PCS rekeying.
 *
 * <p>Thread-safe across platform and virtual threads via {@link StampedLock}: concurrent
 * read-only queries ({@link #info()}, {@link #frameWireLen(int)}) run under a shared read lock,
 * while stateful frame/rekey mutations and {@link #close()} run under an exclusive write lock.
 * Implements {@link AutoCloseable} with a {@link Cleaner} fallback so native session keys are
 * cryptographically zeroized and released exactly once.
 */
public final class SessionChannel implements AutoCloseable {

    /** Minimum symmetric {@code Key Phase} frame rotation threshold ({@code CTAI_SESSION_KEY_PHASE_MIN}). */
    public static final long KEY_PHASE_MIN = Ctqc.SESSION_KEY_PHASE_MIN;

    /** Maximum symmetric {@code Key Phase} frame rotation threshold ({@code CTAI_SESSION_KEY_PHASE_MAX}). */
    public static final long KEY_PHASE_MAX = Ctqc.SESSION_KEY_PHASE_MAX;

    private final NativeBindings nativeBindings;
    private final MemorySegment handle;
    private final StampedLock lock = new StampedLock();
    private final Cleaner.Cleanable cleanable;
    private boolean closed;

    SessionChannel(NativeBindings nativeBindings, MemorySegment handle) {
        this.nativeBindings = Objects.requireNonNull(nativeBindings, "nativeBindings");
        if (handle == null || handle.address() == 0L) {
            throw new IllegalArgumentException("Native CtaiSessionChannel handle must not be null");
        }
        this.handle = handle;
        this.cleanable = CtaiCleaners.CLEANER.register(this, new ChannelCleaner(nativeBindings, handle));
    }

    /**
     * Configures the symmetric {@code Key Phase} frame rotation threshold in
     * {@code [KEY_PHASE_MIN ..= KEY_PHASE_MAX]} ({@code 64..=1,048,576}).
     *
     * @param limit number of frames per symmetric key phase
     * @throws CtaiException with {@link CtaiException#ERR_INVALID_ARGUMENT} if {@code limit} is out of range
     */
    public void setKeyPhaseLimit(long limit) {
        long stamp = lock.writeLock();
        try {
            ensureOpen("SessionChannel.setKeyPhaseLimit");
            nativeBindings.sessionSetKeyPhaseLimit(handle, limit);
        } finally {
            Reference.reachabilityFence(this);
            lock.unlockWrite(stamp);
        }
    }

    /**
     * Computes the exact wire byte length produced when sealing {@code plaintextLen} bytes on this channel.
     *
     * @param plaintextLen plaintext length in bytes (must be non-negative)
     * @return exact {@code 0x05} wire frame length in bytes
     */
    public int frameWireLen(int plaintextLen) {
        if (plaintextLen < 0) {
            throw new IllegalArgumentException("plaintextLen must be non-negative: " + plaintextLen);
        }
        long stamp = lock.readLock();
        try {
            ensureOpen("SessionChannel.frameWireLen");
            return nativeBindings.sessionFrameWireLen(handle, plaintextLen);
        } finally {
            Reference.reachabilityFence(this);
            lock.unlockRead(stamp);
        }
    }

    /**
     * Authenticates and encrypts {@code plaintext} into a newly allocated {@code 0x05} data frame.
     *
     * @param plaintext frame payload bytes (may be empty)
     * @return authenticated wire {@code 0x05} data frame
     */
    public byte[] sealFrame(byte[] plaintext) {
        Objects.requireNonNull(plaintext, "plaintext");
        long stamp = lock.writeLock();
        try {
            ensureOpen("SessionChannel.sealFrame");
            int wireLen = nativeBindings.sessionFrameWireLen(handle, plaintext.length);
            byte[] out = new byte[wireLen];
            int written = nativeBindings.sessionSealFrameInto(handle, plaintext, out, 0, out.length);
            return written == out.length ? out : Arrays.copyOf(out, written);
        } finally {
            Reference.reachabilityFence(this);
            lock.unlockWrite(stamp);
        }
    }

    /**
     * Zero-allocation caller-buffer {@code 0x05} data frame seal into {@code outBuf[outOffset .. outOffset + outLen)}.
     *
     * <p>Uses a thread-local 64 KiB off-heap scratch buffer on the hot path (spilling cleanly to a
     * confined arena for frames exceeding 64 KiB and unconditionally zeroizing off-heap bytes).
     * If {@code outLen} is smaller than required, throws {@link CtaiException} with
     * {@link CtaiException#ERR_BUFFER_TOO_SMALL} and {@link CtaiException#requiredLength()} set to
     * the exact required wire length while leaving channel state unchanged.
     *
     * @param plaintext frame payload bytes (may be empty)
     * @param outBuf    caller-owned destination array
     * @param outOffset starting offset in {@code outBuf}
     * @param outLen    available byte capacity starting at {@code outOffset}
     * @return number of wire bytes written into {@code outBuf}
     */
    public int sealFrameInto(byte[] plaintext, byte[] outBuf, int outOffset, int outLen) {
        Objects.requireNonNull(plaintext, "plaintext");
        Objects.requireNonNull(outBuf, "outBuf");
        Objects.checkFromIndexSize(outOffset, outLen, outBuf.length);
        long stamp = lock.writeLock();
        try {
            ensureOpen("SessionChannel.sealFrameInto");
            return nativeBindings.sessionSealFrameInto(handle, plaintext, outBuf, outOffset, outLen);
        } finally {
            Reference.reachabilityFence(this);
            lock.unlockWrite(stamp);
        }
    }

    /**
     * Zero-allocation caller-buffer {@code 0x05} data frame seal into {@code outBuf[0 .. outBuf.length)}.
     */
    public int sealFrameInto(byte[] plaintext, byte[] outBuf) {
        Objects.requireNonNull(outBuf, "outBuf");
        return sealFrameInto(plaintext, outBuf, 0, outBuf.length);
    }

    /**
     * Authenticates and decrypts a {@code 0x05} data frame into a newly allocated plaintext array.
     *
     * @param frame authenticated {@code 0x05} wire data frame
     * @return decrypted plaintext bytes
     */
    public byte[] openFrame(byte[] frame) {
        Objects.requireNonNull(frame, "frame");
        long stamp = lock.writeLock();
        try {
            ensureOpen("SessionChannel.openFrame");
            return nativeBindings.sessionOpenFrame(handle, frame);
        } finally {
            Reference.reachabilityFence(this);
            lock.unlockWrite(stamp);
        }
    }

    /**
     * Zero-allocation caller-buffer {@code 0x05} data frame open into {@code outBuf[outOffset .. outOffset + outLen)}.
     *
     * <p>Uses a thread-local 64 KiB off-heap scratch buffer on the hot path (spilling cleanly to a
     * confined arena for frames exceeding 64 KiB and unconditionally zeroizing off-heap bytes).
     * If {@code outLen} is smaller than the decrypted plaintext length, throws {@link CtaiException}
     * with {@link CtaiException#ERR_BUFFER_TOO_SMALL} and {@link CtaiException#requiredLength()}
     * populated while leaving replay window and channel state unchanged. On authentication failure,
     * no unauthenticated bytes are copied into {@code outBuf}.
     *
     * @param frame     authenticated {@code 0x05} wire data frame
     * @param outBuf    caller-owned destination array
     * @param outOffset starting offset in {@code outBuf}
     * @param outLen    available byte capacity starting at {@code outOffset}
     * @return number of decrypted plaintext bytes written into {@code outBuf}
     */
    public int openFrameInto(byte[] frame, byte[] outBuf, int outOffset, int outLen) {
        Objects.requireNonNull(frame, "frame");
        Objects.requireNonNull(outBuf, "outBuf");
        Objects.checkFromIndexSize(outOffset, outLen, outBuf.length);
        long stamp = lock.writeLock();
        try {
            ensureOpen("SessionChannel.openFrameInto");
            return nativeBindings.sessionOpenFrameInto(handle, frame, outBuf, outOffset, outLen);
        } finally {
            Reference.reachabilityFence(this);
            lock.unlockWrite(stamp);
        }
    }

    /**
     * Zero-allocation caller-buffer {@code 0x05} data frame open into {@code outBuf[0 .. outBuf.length)}.
     */
    public int openFrameInto(byte[] frame, byte[] outBuf) {
        Objects.requireNonNull(outBuf, "outBuf");
        return openFrameInto(frame, outBuf, 0, outBuf.length);
    }

    /**
     * Initiates an initiator-owned single-flight async Triple-Hedge PQ PCS rekey on this channel.
     *
     * <p>Only the session initiator may invoke this method; invoking it on a responder channel or
     * while another PQ rekey is pending fails with {@link CtaiException#ERR_STREAM_STATE_VIOLATION}.
     *
     * @param policy minimum security policy for the rekey encapsulation key
     * @param peerEk responder's canonical wire encapsulation key
     * @return pending local rekey handle and wire control message to transmit to the responder
     */
    public SessionRekeyResult initiatePqRekey(Policy policy, byte[] peerEk) {
        Objects.requireNonNull(policy, "policy");
        Objects.requireNonNull(peerEk, "peerEk");
        long stamp = lock.writeLock();
        try {
            ensureOpen("SessionChannel.initiatePqRekey");
            return nativeBindings.sessionInitiatePqRekey(handle, policy, peerEk);
        } finally {
            Reference.reachabilityFence(this);
            lock.unlockWrite(stamp);
        }
    }

    /**
     * Applies an incoming {@code 0x05} PQ PCS rekey control message on the session responder
     * using a cached {@link ExpandedKemKey} whose suite matches this channel.
     *
     * @param policy    minimum security policy enforced on rekey decapsulation
     * @param ownDk     responder's cached {@link ExpandedKemKey}
     * @param rekeyWire canonical {@code 0x05} PQ rekey wire control message
     */
    public void applyPqRekeyExpanded(Policy policy, ExpandedKemKey ownDk, byte[] rekeyWire) {
        Objects.requireNonNull(policy, "policy");
        Objects.requireNonNull(ownDk, "ownDk");
        Objects.requireNonNull(rekeyWire, "rekeyWire");
        long stamp = lock.writeLock();
        try {
            ensureOpen("SessionChannel.applyPqRekeyExpanded");
            nativeBindings.sessionApplyPqRekeyExpanded(handle, policy, ownDk, rekeyWire);
        } finally {
            Reference.reachabilityFence(this);
            lock.unlockWrite(stamp);
        }
    }

    /**
     * Atomically activates a previously prepared {@link SessionPendingRekey} on the session initiator.
     *
     * <p>Callers MUST still close {@code pendingRekey} after activation (or cancellation).
     *
     * @param pendingRekey pending rekey handle returned by {@link #initiatePqRekey(Policy, byte[])}
     */
    public void activatePqRekey(SessionPendingRekey pendingRekey) {
        Objects.requireNonNull(pendingRekey, "pendingRekey");
        long stamp = lock.writeLock();
        try {
            ensureOpen("SessionChannel.activatePqRekey");
            pendingRekey.withExclusiveHandle("SessionChannel.activatePqRekey",
                    rekeyHandle -> nativeBindings.sessionActivatePqRekey(handle, rekeyHandle));
        } finally {
            Reference.reachabilityFence(this);
            lock.unlockWrite(stamp);
        }
    }

    /**
     * Cancels an unactivated local PQ PCS rekey on the session initiator so a fresh rekey may be initiated.
     */
    public void cancelPendingPqRekey() {
        long stamp = lock.writeLock();
        try {
            ensureOpen("SessionChannel.cancelPendingPqRekey");
            nativeBindings.sessionCancelPendingPqRekey(handle);
        } finally {
            Reference.reachabilityFence(this);
            lock.unlockWrite(stamp);
        }
    }

    /**
     * Queries live cryptographic metadata for this session channel.
     *
     * @return immutable {@link SessionInfo} snapshot
     */
    public SessionInfo info() {
        long stamp = lock.readLock();
        try {
            ensureOpen("SessionChannel.info");
            return nativeBindings.sessionInfo(handle);
        } finally {
            Reference.reachabilityFence(this);
            lock.unlockRead(stamp);
        }
    }

    /** Returns {@code true} if {@link #close()} has already released this handle. */
    public boolean isClosed() {
        long stamp = lock.readLock();
        try {
            return closed;
        } finally {
            lock.unlockRead(stamp);
        }
    }

    /** Zeroizes all native session key/ratchet material and frees the native handle. Idempotent. */
    @Override
    public void close() {
        long stamp = lock.writeLock();
        try {
            if (!closed) {
                closed = true;
                cleanable.clean();
            }
        } finally {
            lock.unlockWrite(stamp);
        }
    }

    private void ensureOpen(String operation) {
        if (closed) {
            int code = CtaiException.ERR_STREAM_STATE_VIOLATION;
            throw new CtaiException(code, nativeBindings.statusMessage(code), operation);
        }
    }

    private static final class ChannelCleaner implements Runnable {
        private final NativeBindings nativeBindings;
        private final MemorySegment handle;

        private ChannelCleaner(NativeBindings nativeBindings, MemorySegment handle) {
            this.nativeBindings = nativeBindings;
            this.handle = handle;
        }

        @Override
        public void run() {
            nativeBindings.sessionChannelFree(handle);
        }
    }
}
