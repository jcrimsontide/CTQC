package ai.crimsontide.ctai;

import java.lang.foreign.Arena;
import java.lang.foreign.FunctionDescriptor;
import java.lang.foreign.Linker;
import java.lang.foreign.MemoryLayout;
import java.lang.foreign.MemoryLayout.PathElement;
import java.lang.foreign.MemorySegment;
import java.lang.foreign.StructLayout;
import java.lang.foreign.SymbolLookup;
import java.lang.foreign.ValueLayout;
import java.lang.invoke.MethodHandle;
import java.lang.invoke.MethodHandles;
import java.lang.invoke.MethodType;
import java.lang.invoke.VarHandle;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.util.List;
import java.util.Objects;

/**
 * Low-level Java 22–25 Foreign Function & Memory ({@code java.lang.foreign}) bindings
 * matching {@code bindings/c/ctai.h} 1-to-1.
 *
 * <p><strong>DarwinPCS / AAPCS64 sub-word ABI invariant:</strong> Apple Silicon (macOS ARM64
 * DarwinPCS) sign-extends signed sub-word Java arguments passed via {@link ValueLayout#JAVA_SHORT}
 * ({@code uint16_t}) and {@link ValueLayout#JAVA_BYTE} ({@code uint8_t}). All {@link Suite#id()}
 * codepoints ({@code 0x0101..0x0301}) are strictly {@code < 0x8000} (non-negative signed
 * {@code short}) and all {@code JAVA_BYTE} boolean/flag arguments ({@code detached}, {@code isFinal},
 * {@code require_sender_signature}) are {@code 0} or {@code 1} (strictly {@code < 0x80}, non-negative
 * signed {@code byte}), so zero-extension and sign-extension produce identical register values
 * across DarwinPCS, AAPCS64, SysV AMD64, and Win64.
 */
@SuppressWarnings("restricted")
final class NativeBindings {

    static final int MAX_RECIPIENTS = 64;

    private static final Linker LINKER = Linker.nativeLinker();
    private static final ValueLayout SIZE_T_LAYOUT = resolveSizeTLayout();
    private static final boolean SIZE_T_IS_64 = SIZE_T_LAYOUT.byteSize() == 8L;

    static final StructLayout CTAI_BUFFER_LAYOUT = MemoryLayout.structLayout(
            ValueLayout.ADDRESS.withName("ptr"),
            SIZE_T_LAYOUT.withName("len"),
            SIZE_T_LAYOUT.withName("cap")
    );

    static final StructLayout CTAI_BYTE_SLICE_LAYOUT = MemoryLayout.structLayout(
            ValueLayout.ADDRESS.withName("ptr"),
            SIZE_T_LAYOUT.withName("len")
    );

    static final StructLayout CTAI_POLICY_LAYOUT = MemoryLayout.structLayout(
            ValueLayout.JAVA_INT.withName("preset"),
            ValueLayout.JAVA_INT.withName("min_key_epoch"),
            ValueLayout.JAVA_BYTE.withName("require_sender_signature"),
            MemoryLayout.sequenceLayout(3, ValueLayout.JAVA_BYTE).withName("_reserved")
    );

    static final StructLayout CTAI_HEADER_INFO_LAYOUT = MemoryLayout.structLayout(
            ValueLayout.JAVA_SHORT.withName("suite_id"),
            ValueLayout.JAVA_BYTE.withName("envelope_type"),
            ValueLayout.JAVA_BYTE.withName("_pad0"),
            ValueLayout.JAVA_SHORT.withName("flags"),
            ValueLayout.JAVA_SHORT.withName("_pad1"),
            ValueLayout.JAVA_INT.withName("key_epoch")
    );

    private static final VarHandle BUF_PTR_VH = CTAI_BUFFER_LAYOUT.varHandle(PathElement.groupElement("ptr"));
    private static final VarHandle BUF_LEN_VH = CTAI_BUFFER_LAYOUT.varHandle(PathElement.groupElement("len"));

    private static final VarHandle SLICE_PTR_VH = CTAI_BYTE_SLICE_LAYOUT.varHandle(PathElement.groupElement("ptr"));
    private static final VarHandle SLICE_LEN_VH = CTAI_BYTE_SLICE_LAYOUT.varHandle(PathElement.groupElement("len"));

    private static final VarHandle POLICY_PRESET_VH = CTAI_POLICY_LAYOUT.varHandle(PathElement.groupElement("preset"));
    private static final VarHandle POLICY_MIN_EPOCH_VH = CTAI_POLICY_LAYOUT.varHandle(PathElement.groupElement("min_key_epoch"));
    private static final VarHandle POLICY_REQ_SIG_VH = CTAI_POLICY_LAYOUT.varHandle(PathElement.groupElement("require_sender_signature"));

    private static final VarHandle INFO_SUITE_ID_VH = CTAI_HEADER_INFO_LAYOUT.varHandle(PathElement.groupElement("suite_id"));
    private static final VarHandle INFO_ENV_TYPE_VH = CTAI_HEADER_INFO_LAYOUT.varHandle(PathElement.groupElement("envelope_type"));
    private static final VarHandle INFO_FLAGS_VH = CTAI_HEADER_INFO_LAYOUT.varHandle(PathElement.groupElement("flags"));
    private static final VarHandle INFO_KEY_EPOCH_VH = CTAI_HEADER_INFO_LAYOUT.varHandle(PathElement.groupElement("key_epoch"));

    private final MethodHandle ctaiVersion;
    private final MethodHandle ctaiStatusMessage;
    private final MethodHandle ctaiBufferFree;
    private final MethodHandle ctaiKemKeygen;
    private final MethodHandle ctaiSigKeygen;
    private final MethodHandle ctaiSeal;
    private final MethodHandle ctaiOpen;
    private final MethodHandle ctaiMultiSeal;
    private final MethodHandle ctaiMultiOpen;
    private final MethodHandle ctaiSign;
    private final MethodHandle ctaiVerify;
    private final MethodHandle ctaiStreamSealerNew;
    private final MethodHandle ctaiStreamSealerSealChunk;
    private final MethodHandle ctaiStreamSealerFree;
    private final MethodHandle ctaiStreamOpenerNew;
    private final MethodHandle ctaiStreamOpenerOpenChunk;
    private final MethodHandle ctaiStreamOpenerFinish;
    private final MethodHandle ctaiStreamOpenerFree;
    private final MethodHandle ctaiInspectHeader;

    private NativeBindings(SymbolLookup lookup) {
        this.ctaiVersion = downcall(lookup, "ctai_version", FunctionDescriptor.of(ValueLayout.ADDRESS));
        this.ctaiStatusMessage = downcall(lookup, "ctai_status_message",
                FunctionDescriptor.of(ValueLayout.ADDRESS, ValueLayout.JAVA_INT));
        this.ctaiBufferFree = downcall(lookup, "ctai_buffer_free",
                FunctionDescriptor.ofVoid(ValueLayout.ADDRESS));

        this.ctaiKemKeygen = downcall(lookup, "ctai_kem_keygen", FunctionDescriptor.of(
                ValueLayout.JAVA_INT,
                ValueLayout.JAVA_SHORT,
                ValueLayout.JAVA_INT,
                ValueLayout.ADDRESS,
                ValueLayout.ADDRESS));

        this.ctaiSigKeygen = downcall(lookup, "ctai_sig_keygen", FunctionDescriptor.of(
                ValueLayout.JAVA_INT,
                ValueLayout.JAVA_SHORT,
                ValueLayout.JAVA_INT,
                ValueLayout.ADDRESS,
                ValueLayout.ADDRESS));

        this.ctaiSeal = downcall(lookup, "ctai_seal", FunctionDescriptor.of(
                ValueLayout.JAVA_INT,
                ValueLayout.JAVA_SHORT,
                ValueLayout.ADDRESS,
                ValueLayout.ADDRESS,
                SIZE_T_LAYOUT,
                ValueLayout.ADDRESS,
                ValueLayout.JAVA_INT,
                ValueLayout.ADDRESS,
                SIZE_T_LAYOUT,
                ValueLayout.ADDRESS,
                SIZE_T_LAYOUT,
                ValueLayout.ADDRESS));

        this.ctaiOpen = downcall(lookup, "ctai_open", FunctionDescriptor.of(
                ValueLayout.JAVA_INT,
                ValueLayout.JAVA_SHORT,
                ValueLayout.ADDRESS,
                ValueLayout.ADDRESS,
                ValueLayout.JAVA_INT,
                ValueLayout.ADDRESS,
                SIZE_T_LAYOUT,
                ValueLayout.ADDRESS,
                SIZE_T_LAYOUT,
                ValueLayout.ADDRESS,
                SIZE_T_LAYOUT,
                ValueLayout.ADDRESS));

        this.ctaiMultiSeal = downcall(lookup, "ctai_multi_seal", FunctionDescriptor.of(
                ValueLayout.JAVA_INT,
                ValueLayout.JAVA_SHORT,
                ValueLayout.ADDRESS,
                ValueLayout.ADDRESS,
                SIZE_T_LAYOUT,
                ValueLayout.JAVA_INT,
                ValueLayout.ADDRESS,
                ValueLayout.JAVA_INT,
                ValueLayout.ADDRESS,
                SIZE_T_LAYOUT,
                ValueLayout.ADDRESS,
                SIZE_T_LAYOUT,
                ValueLayout.ADDRESS));

        this.ctaiMultiOpen = downcall(lookup, "ctai_multi_open", FunctionDescriptor.of(
                ValueLayout.JAVA_INT,
                ValueLayout.JAVA_SHORT,
                ValueLayout.ADDRESS,
                ValueLayout.ADDRESS,
                ValueLayout.JAVA_INT,
                ValueLayout.ADDRESS,
                SIZE_T_LAYOUT,
                ValueLayout.ADDRESS,
                SIZE_T_LAYOUT,
                ValueLayout.ADDRESS,
                SIZE_T_LAYOUT,
                ValueLayout.ADDRESS));

        this.ctaiSign = downcall(lookup, "ctai_sign", FunctionDescriptor.of(
                ValueLayout.JAVA_INT,
                ValueLayout.JAVA_SHORT,
                ValueLayout.ADDRESS,
                ValueLayout.ADDRESS,
                ValueLayout.JAVA_INT,
                ValueLayout.ADDRESS,
                SIZE_T_LAYOUT,
                ValueLayout.ADDRESS,
                SIZE_T_LAYOUT,
                ValueLayout.JAVA_BYTE,
                ValueLayout.ADDRESS));

        this.ctaiVerify = downcall(lookup, "ctai_verify", FunctionDescriptor.of(
                ValueLayout.JAVA_INT,
                ValueLayout.JAVA_SHORT,
                ValueLayout.ADDRESS,
                ValueLayout.ADDRESS,
                SIZE_T_LAYOUT,
                ValueLayout.ADDRESS,
                SIZE_T_LAYOUT,
                ValueLayout.ADDRESS,
                SIZE_T_LAYOUT,
                ValueLayout.ADDRESS,
                SIZE_T_LAYOUT,
                ValueLayout.ADDRESS));

        this.ctaiStreamSealerNew = downcall(lookup, "ctai_stream_sealer_new", FunctionDescriptor.of(
                ValueLayout.JAVA_INT,
                ValueLayout.JAVA_SHORT,
                ValueLayout.ADDRESS,
                ValueLayout.ADDRESS,
                SIZE_T_LAYOUT,
                ValueLayout.ADDRESS,
                SIZE_T_LAYOUT,
                ValueLayout.ADDRESS));

        this.ctaiStreamSealerSealChunk = downcall(lookup, "ctai_stream_sealer_seal_chunk", FunctionDescriptor.of(
                ValueLayout.JAVA_INT,
                ValueLayout.ADDRESS,
                ValueLayout.ADDRESS,
                SIZE_T_LAYOUT,
                ValueLayout.JAVA_BYTE,
                ValueLayout.ADDRESS));

        this.ctaiStreamSealerFree = downcall(lookup, "ctai_stream_sealer_free",
                FunctionDescriptor.ofVoid(ValueLayout.ADDRESS));

        this.ctaiStreamOpenerNew = downcall(lookup, "ctai_stream_opener_new", FunctionDescriptor.of(
                ValueLayout.JAVA_INT,
                ValueLayout.JAVA_SHORT,
                ValueLayout.ADDRESS,
                ValueLayout.ADDRESS,
                ValueLayout.JAVA_INT,
                ValueLayout.ADDRESS,
                SIZE_T_LAYOUT,
                ValueLayout.ADDRESS));

        this.ctaiStreamOpenerOpenChunk = downcall(lookup, "ctai_stream_opener_open_chunk", FunctionDescriptor.of(
                ValueLayout.JAVA_INT,
                ValueLayout.ADDRESS,
                ValueLayout.ADDRESS,
                SIZE_T_LAYOUT,
                ValueLayout.ADDRESS));

        this.ctaiStreamOpenerFinish = downcall(lookup, "ctai_stream_opener_finish",
                FunctionDescriptor.of(ValueLayout.JAVA_INT, ValueLayout.ADDRESS));

        this.ctaiStreamOpenerFree = downcall(lookup, "ctai_stream_opener_free",
                FunctionDescriptor.ofVoid(ValueLayout.ADDRESS));

        this.ctaiInspectHeader = downcall(lookup, "ctai_inspect_header", FunctionDescriptor.of(
                ValueLayout.JAVA_INT,
                ValueLayout.ADDRESS,
                SIZE_T_LAYOUT,
                ValueLayout.ADDRESS));
    }

    static NativeBindings fromPath(Path libraryPath) {
        SymbolLookup lookup = SymbolLookup.libraryLookup(libraryPath.toAbsolutePath().normalize(), Arena.global());
        return new NativeBindings(lookup);
    }

    static NativeBindings fromSystemLibraryName(String libraryName) {
        SymbolLookup lookup = SymbolLookup.libraryLookup(libraryName, Arena.global());
        return new NativeBindings(lookup);
    }

    String version() {
        try {
            MemorySegment ptr = (MemorySegment) ctaiVersion.invokeExact();
            return readCString(ptr);
        } catch (Throwable t) {
            throw rethrowUnchecked(t);
        }
    }

    String statusMessage(int status) {
        try {
            MemorySegment ptr = (MemorySegment) ctaiStatusMessage.invokeExact(status);
            return readCString(ptr);
        } catch (Throwable t) {
            throw rethrowUnchecked(t);
        }
    }

    KemKeypair kemKeygen(Suite suite, int epoch) {
        Objects.requireNonNull(suite, "suite");
        requireNonNegativeEpoch(epoch, "epoch");
        try (Arena arena = Arena.ofConfined()) {
            MemorySegment outEk = arena.allocate(CTAI_BUFFER_LAYOUT);
            MemorySegment seedSeg = arena.allocate(Ctqc.SEED_BYTES);
            try {
                int status = (int) ctaiKemKeygen.invokeExact(suite.id(), epoch, seedSeg, outEk);
                checkStatus(status, "ctai_kem_keygen");
                byte[] seed = seedSeg.toArray(ValueLayout.JAVA_BYTE);
                byte[] ek = copyBuffer(arena, outEk);
                return new KemKeypair(suite, epoch, seed, ek);
            } catch (Throwable t) {
                throw rethrowUnchecked(t);
            } finally {
                seedSeg.fill((byte) 0);
                freeBuffer(outEk);
            }
        }
    }

    SigKeypair sigKeygen(Suite suite, int epoch) {
        Objects.requireNonNull(suite, "suite");
        requireNonNegativeEpoch(epoch, "epoch");
        try (Arena arena = Arena.ofConfined()) {
            MemorySegment outVk = arena.allocate(CTAI_BUFFER_LAYOUT);
            MemorySegment seedSeg = arena.allocate(Ctqc.SEED_BYTES);
            try {
                int status = (int) ctaiSigKeygen.invokeExact(suite.id(), epoch, seedSeg, outVk);
                checkStatus(status, "ctai_sig_keygen");
                byte[] seed = seedSeg.toArray(ValueLayout.JAVA_BYTE);
                byte[] vk = copyBuffer(arena, outVk);
                return new SigKeypair(suite, epoch, seed, vk);
            } catch (Throwable t) {
                throw rethrowUnchecked(t);
            } finally {
                seedSeg.fill((byte) 0);
                freeBuffer(outVk);
            }
        }
    }

    byte[] seal(
            Suite suite,
            Policy policy,
            byte[] recipientEk,
            byte[] senderSeed,
            int senderEpoch,
            byte[] plaintext,
            byte[] aad) {
        Objects.requireNonNull(suite, "suite");
        Objects.requireNonNull(policy, "policy");
        Objects.requireNonNull(recipientEk, "recipientEk");
        requireNonNegativeEpoch(senderEpoch, "senderEpoch");
        Objects.requireNonNull(plaintext, "plaintext");

        try (Arena arena = Arena.ofConfined()) {
            MemorySegment policySeg = writePolicy(arena, policy);
            SliceArg ekArg = requiredSlice(arena, recipientEk);
            SliceArg ptArg = slice(arena, plaintext);
            SliceArg aadArg = slice(arena, aad);
            MemorySegment outEnv = arena.allocate(CTAI_BUFFER_LAYOUT);
            MemorySegment senderSeedSeg = writeOptionalSeed(arena, senderSeed, "senderSeed");
            try {
                int status = (int) ctaiSeal.invokeExact(
                        suite.id(),
                        policySeg,
                        ekArg.ptr(),
                        ekArg.len(),
                        senderSeedSeg,
                        senderEpoch,
                        ptArg.ptr(),
                        ptArg.len(),
                        aadArg.ptr(),
                        aadArg.len(),
                        outEnv);
                checkStatus(status, "ctai_seal");
                return copyBuffer(arena, outEnv);
            } catch (Throwable t) {
                throw rethrowUnchecked(t);
            } finally {
                zeroizeSeedSegment(senderSeedSeg);
                freeBuffer(outEnv);
            }
        }
    }

    byte[] open(
            Suite suite,
            Policy policy,
            byte[] recipientSeed,
            int recipientEpoch,
            byte[] expectedSenderVk,
            byte[] envelope,
            byte[] aad) {
        Objects.requireNonNull(suite, "suite");
        Objects.requireNonNull(policy, "policy");
        requireNonNegativeEpoch(recipientEpoch, "recipientEpoch");
        Objects.requireNonNull(envelope, "envelope");

        try (Arena arena = Arena.ofConfined()) {
            MemorySegment policySeg = writePolicy(arena, policy);
            SliceArg vkArg = optionalSlice(arena, expectedSenderVk);
            SliceArg envArg = slice(arena, envelope);
            SliceArg aadArg = slice(arena, aad);
            MemorySegment outPt = arena.allocate(CTAI_BUFFER_LAYOUT);
            MemorySegment recipSeedSeg = writeRequiredSeed(arena, recipientSeed, "recipientSeed");
            try {
                int status = (int) ctaiOpen.invokeExact(
                        suite.id(),
                        policySeg,
                        recipSeedSeg,
                        recipientEpoch,
                        vkArg.ptr(),
                        vkArg.len(),
                        envArg.ptr(),
                        envArg.len(),
                        aadArg.ptr(),
                        aadArg.len(),
                        outPt);
                checkStatus(status, "ctai_open");
                return copyBuffer(arena, outPt);
            } catch (Throwable t) {
                throw rethrowUnchecked(t);
            } finally {
                zeroizeSeedSegment(recipSeedSeg);
                freeBuffer(outPt);
            }
        }
    }

    byte[] multiSeal(
            Suite suite,
            Policy policy,
            List<byte[]> recipientEks,
            RecipientMode mode,
            byte[] senderSeed,
            int senderEpoch,
            byte[] plaintext,
            byte[] aad) {
        Objects.requireNonNull(suite, "suite");
        Objects.requireNonNull(policy, "policy");
        Objects.requireNonNull(recipientEks, "recipientEks");
        Objects.requireNonNull(mode, "mode");
        requireNonNegativeEpoch(senderEpoch, "senderEpoch");
        Objects.requireNonNull(plaintext, "plaintext");
        if (recipientEks.size() > MAX_RECIPIENTS) {
            int code = CtaiException.ERR_MALFORMED_HEADER;
            throw new CtaiException(code, statusMessage(code), "ctai_multi_seal");
        }

        try (Arena arena = Arena.ofConfined()) {
            MemorySegment policySeg = writePolicy(arena, policy);
            SliceArg ekSlicesArg = buildByteSliceArray(arena, recipientEks);
            SliceArg ptArg = slice(arena, plaintext);
            SliceArg aadArg = slice(arena, aad);
            MemorySegment outEnv = arena.allocate(CTAI_BUFFER_LAYOUT);
            MemorySegment senderSeedSeg = writeOptionalSeed(arena, senderSeed, "senderSeed");
            try {
                int status = (int) ctaiMultiSeal.invokeExact(
                        suite.id(),
                        policySeg,
                        ekSlicesArg.ptr(),
                        ekSlicesArg.len(),
                        mode.code(),
                        senderSeedSeg,
                        senderEpoch,
                        ptArg.ptr(),
                        ptArg.len(),
                        aadArg.ptr(),
                        aadArg.len(),
                        outEnv);
                checkStatus(status, "ctai_multi_seal");
                return copyBuffer(arena, outEnv);
            } catch (Throwable t) {
                throw rethrowUnchecked(t);
            } finally {
                zeroizeSeedSegment(senderSeedSeg);
                freeBuffer(outEnv);
            }
        }
    }

    byte[] multiOpen(
            Suite suite,
            Policy policy,
            byte[] recipientSeed,
            int recipientEpoch,
            byte[] expectedSenderVk,
            byte[] envelope,
            byte[] aad) {
        Objects.requireNonNull(suite, "suite");
        Objects.requireNonNull(policy, "policy");
        requireNonNegativeEpoch(recipientEpoch, "recipientEpoch");
        Objects.requireNonNull(envelope, "envelope");

        try (Arena arena = Arena.ofConfined()) {
            MemorySegment policySeg = writePolicy(arena, policy);
            SliceArg vkArg = optionalSlice(arena, expectedSenderVk);
            SliceArg envArg = slice(arena, envelope);
            SliceArg aadArg = slice(arena, aad);
            MemorySegment outPt = arena.allocate(CTAI_BUFFER_LAYOUT);
            MemorySegment recipSeedSeg = writeRequiredSeed(arena, recipientSeed, "recipientSeed");
            try {
                int status = (int) ctaiMultiOpen.invokeExact(
                        suite.id(),
                        policySeg,
                        recipSeedSeg,
                        recipientEpoch,
                        vkArg.ptr(),
                        vkArg.len(),
                        envArg.ptr(),
                        envArg.len(),
                        aadArg.ptr(),
                        aadArg.len(),
                        outPt);
                checkStatus(status, "ctai_multi_open");
                return copyBuffer(arena, outPt);
            } catch (Throwable t) {
                throw rethrowUnchecked(t);
            } finally {
                zeroizeSeedSegment(recipSeedSeg);
                freeBuffer(outPt);
            }
        }
    }

    byte[] sign(
            Suite suite,
            Policy policy,
            byte[] senderSeed,
            int senderEpoch,
            byte[] message,
            byte[] aad,
            boolean detached) {
        Objects.requireNonNull(suite, "suite");
        Objects.requireNonNull(policy, "policy");
        requireNonNegativeEpoch(senderEpoch, "senderEpoch");
        Objects.requireNonNull(message, "message");

        try (Arena arena = Arena.ofConfined()) {
            MemorySegment policySeg = writePolicy(arena, policy);
            SliceArg msgArg = slice(arena, message);
            SliceArg aadArg = slice(arena, aad);
            MemorySegment outEnv = arena.allocate(CTAI_BUFFER_LAYOUT);
            MemorySegment senderSeedSeg = writeRequiredSeed(arena, senderSeed, "senderSeed");
            try {
                int status = (int) ctaiSign.invokeExact(
                        suite.id(),
                        policySeg,
                        senderSeedSeg,
                        senderEpoch,
                        msgArg.ptr(),
                        msgArg.len(),
                        aadArg.ptr(),
                        aadArg.len(),
                        (byte) (detached ? 1 : 0),
                        outEnv);
                checkStatus(status, "ctai_sign");
                return copyBuffer(arena, outEnv);
            } catch (Throwable t) {
                throw rethrowUnchecked(t);
            } finally {
                zeroizeSeedSegment(senderSeedSeg);
                freeBuffer(outEnv);
            }
        }
    }

    byte[] verify(
            Suite suite,
            Policy policy,
            byte[] senderVk,
            byte[] envelope,
            byte[] detachedMessage,
            byte[] aad) {
        Objects.requireNonNull(suite, "suite");
        Objects.requireNonNull(policy, "policy");
        Objects.requireNonNull(senderVk, "senderVk");
        Objects.requireNonNull(envelope, "envelope");

        try (Arena arena = Arena.ofConfined()) {
            MemorySegment policySeg = writePolicy(arena, policy);
            SliceArg vkArg = requiredSlice(arena, senderVk);
            SliceArg envArg = slice(arena, envelope);
            SliceArg detachedArg = optionalSlice(arena, detachedMessage);
            SliceArg aadArg = slice(arena, aad);
            MemorySegment outMsg = arena.allocate(CTAI_BUFFER_LAYOUT);
            try {
                int status = (int) ctaiVerify.invokeExact(
                        suite.id(),
                        policySeg,
                        vkArg.ptr(),
                        vkArg.len(),
                        envArg.ptr(),
                        envArg.len(),
                        detachedArg.ptr(),
                        detachedArg.len(),
                        aadArg.ptr(),
                        aadArg.len(),
                        outMsg);
                checkStatus(status, "ctai_verify");
                return copyBuffer(arena, outMsg);
            } catch (Throwable t) {
                throw rethrowUnchecked(t);
            } finally {
                freeBuffer(outMsg);
            }
        }
    }

    StreamSealer createStreamSealer(Suite suite, Policy policy, byte[] recipientEk, byte[] aad) {
        Objects.requireNonNull(suite, "suite");
        Objects.requireNonNull(policy, "policy");
        Objects.requireNonNull(recipientEk, "recipientEk");

        try (Arena arena = Arena.ofConfined()) {
            MemorySegment policySeg = writePolicy(arena, policy);
            SliceArg ekArg = requiredSlice(arena, recipientEk);
            SliceArg aadArg = slice(arena, aad);
            MemorySegment outPtr = arena.allocate(ValueLayout.ADDRESS);
            try {
                int status = (int) ctaiStreamSealerNew.invokeExact(
                        suite.id(),
                        policySeg,
                        ekArg.ptr(),
                        ekArg.len(),
                        aadArg.ptr(),
                        aadArg.len(),
                        outPtr);
                checkStatus(status, "ctai_stream_sealer_new");
                MemorySegment handle = outPtr.get(ValueLayout.ADDRESS, 0L);
                return new StreamSealer(this, handle);
            } catch (Throwable t) {
                throw rethrowUnchecked(t);
            }
        }
    }

    byte[] streamSealerSealChunk(MemorySegment handle, byte[] plaintext, boolean isFinal) {
        try (Arena arena = Arena.ofConfined()) {
            SliceArg ptArg = slice(arena, plaintext);
            MemorySegment outChunk = arena.allocate(CTAI_BUFFER_LAYOUT);
            try {
                int status = (int) ctaiStreamSealerSealChunk.invokeExact(
                        handle,
                        ptArg.ptr(),
                        ptArg.len(),
                        (byte) (isFinal ? 1 : 0),
                        outChunk);
                checkStatus(status, "ctai_stream_sealer_seal_chunk");
                return copyBuffer(arena, outChunk);
            } catch (Throwable t) {
                throw rethrowUnchecked(t);
            } finally {
                freeBuffer(outChunk);
            }
        }
    }

    void streamSealerFree(MemorySegment handle) {
        if (handle == null || handle.address() == 0L) {
            return;
        }
        try {
            ctaiStreamSealerFree.invokeExact(handle);
        } catch (Throwable t) {
            throw rethrowUnchecked(t);
        }
    }

    StreamOpener createStreamOpener(
            Suite suite,
            Policy policy,
            byte[] recipientSeed,
            int recipientEpoch,
            byte[] aad) {
        Objects.requireNonNull(suite, "suite");
        Objects.requireNonNull(policy, "policy");
        requireNonNegativeEpoch(recipientEpoch, "recipientEpoch");

        try (Arena arena = Arena.ofConfined()) {
            MemorySegment policySeg = writePolicy(arena, policy);
            SliceArg aadArg = slice(arena, aad);
            MemorySegment outPtr = arena.allocate(ValueLayout.ADDRESS);
            MemorySegment recipSeedSeg = writeRequiredSeed(arena, recipientSeed, "recipientSeed");
            try {
                int status = (int) ctaiStreamOpenerNew.invokeExact(
                        suite.id(),
                        policySeg,
                        recipSeedSeg,
                        recipientEpoch,
                        aadArg.ptr(),
                        aadArg.len(),
                        outPtr);
                checkStatus(status, "ctai_stream_opener_new");
                MemorySegment handle = outPtr.get(ValueLayout.ADDRESS, 0L);
                return new StreamOpener(this, handle);
            } catch (Throwable t) {
                throw rethrowUnchecked(t);
            } finally {
                zeroizeSeedSegment(recipSeedSeg);
            }
        }
    }

    byte[] streamOpenerOpenChunk(MemorySegment handle, byte[] chunk) {
        try (Arena arena = Arena.ofConfined()) {
            SliceArg chunkArg = slice(arena, chunk);
            MemorySegment outPt = arena.allocate(CTAI_BUFFER_LAYOUT);
            try {
                int status = (int) ctaiStreamOpenerOpenChunk.invokeExact(
                        handle,
                        chunkArg.ptr(),
                        chunkArg.len(),
                        outPt);
                checkStatus(status, "ctai_stream_opener_open_chunk");
                return copyBuffer(arena, outPt);
            } catch (Throwable t) {
                throw rethrowUnchecked(t);
            } finally {
                freeBuffer(outPt);
            }
        }
    }

    void streamOpenerFinish(MemorySegment handle) {
        try {
            int status = (int) ctaiStreamOpenerFinish.invokeExact(handle);
            checkStatus(status, "ctai_stream_opener_finish");
        } catch (Throwable t) {
            throw rethrowUnchecked(t);
        }
    }

    void streamOpenerFree(MemorySegment handle) {
        if (handle == null || handle.address() == 0L) {
            return;
        }
        try {
            ctaiStreamOpenerFree.invokeExact(handle);
        } catch (Throwable t) {
            throw rethrowUnchecked(t);
        }
    }

    HeaderInfo inspectHeader(byte[] envelope) {
        Objects.requireNonNull(envelope, "envelope");
        try (Arena arena = Arena.ofConfined()) {
            SliceArg envArg = slice(arena, envelope);
            MemorySegment outInfo = arena.allocate(CTAI_HEADER_INFO_LAYOUT);
            try {
                int status = (int) ctaiInspectHeader.invokeExact(envArg.ptr(), envArg.len(), outInfo);
                checkStatus(status, "ctai_inspect_header");
                int suiteId = Short.toUnsignedInt((short) INFO_SUITE_ID_VH.get(outInfo, 0L));
                int envType = Byte.toUnsignedInt((byte) INFO_ENV_TYPE_VH.get(outInfo, 0L));
                int flags = Short.toUnsignedInt((short) INFO_FLAGS_VH.get(outInfo, 0L));
                int keyEpoch = (int) INFO_KEY_EPOCH_VH.get(outInfo, 0L);
                return new HeaderInfo(Suite.fromId(suiteId), EnvelopeType.fromCode(envType), flags, keyEpoch);
            } catch (Throwable t) {
                throw rethrowUnchecked(t);
            }
        }
    }

    private void checkStatus(int status, String operation) {
        if (status != CtaiException.OK) {
            throw new CtaiException(status, statusMessage(status), operation);
        }
    }

    private void freeBuffer(MemorySegment buf) {
        if (buf == null || buf.address() == 0L) {
            return;
        }
        try {
            ctaiBufferFree.invokeExact(buf);
        } catch (Throwable t) {
            throw rethrowUnchecked(t);
        }
    }

    private static byte[] copyBuffer(Arena arena, MemorySegment outBuf) {
        long len = readSizeT(BUF_LEN_VH, outBuf, 0L);
        if (len == 0L) {
            return new byte[0];
        }
        MemorySegment ptr = (MemorySegment) BUF_PTR_VH.get(outBuf, 0L);
        if (ptr == null || ptr.address() == 0L) {
            return new byte[0];
        }
        int byteLen = Math.toIntExact(len);
        MemorySegment view = ptr.reinterpret(byteLen, arena, null);
        return view.toArray(ValueLayout.JAVA_BYTE);
    }

    private static MemorySegment writePolicy(Arena arena, Policy policy) {
        MemorySegment seg = arena.allocate(CTAI_POLICY_LAYOUT);
        POLICY_PRESET_VH.set(seg, 0L, policy.preset().code());
        POLICY_MIN_EPOCH_VH.set(seg, 0L, policy.minKeyEpoch());
        POLICY_REQ_SIG_VH.set(seg, 0L, (byte) (policy.requireSenderSignature() ? 1 : 0));
        return seg;
    }

    private MemorySegment writeRequiredSeed(Arena arena, byte[] seed, String paramName) {
        Objects.requireNonNull(seed, paramName);
        if (seed.length != Ctqc.SEED_BYTES) {
            int code = CtaiException.ERR_INVALID_KEY_LENGTH;
            throw new CtaiException(code, statusMessage(code), paramName + " length=" + seed.length);
        }
        return arena.allocateFrom(ValueLayout.JAVA_BYTE, seed);
    }

    private MemorySegment writeOptionalSeed(Arena arena, byte[] seed, String paramName) {
        if (seed == null) {
            return MemorySegment.NULL;
        }
        return writeRequiredSeed(arena, seed, paramName);
    }

    private static void zeroizeSeedSegment(MemorySegment seedSeg) {
        if (seedSeg != null && seedSeg.address() != 0L && seedSeg.byteSize() > 0L) {
            seedSeg.fill((byte) 0);
        }
    }

    private static void requireNonNegativeEpoch(int epoch, String paramName) {
        if (epoch < 0) {
            throw new IllegalArgumentException(paramName + " must be non-negative: " + epoch);
        }
    }

    private static SliceArg slice(Arena arena, byte[] bytes) {
        if (bytes == null || bytes.length == 0) {
            return new SliceArg(MemorySegment.NULL, 0L);
        }
        return new SliceArg(arena.allocateFrom(ValueLayout.JAVA_BYTE, bytes), (long) bytes.length);
    }

    private static SliceArg requiredSlice(Arena arena, byte[] bytes) {
        if (bytes.length == 0) {
            // Non-NULL 0-length pointer preserves distinction from C NULL for required key slices.
            return new SliceArg(arena.allocate(1L), 0L);
        }
        return new SliceArg(arena.allocateFrom(ValueLayout.JAVA_BYTE, bytes), (long) bytes.length);
    }

    private static SliceArg optionalSlice(Arena arena, byte[] bytes) {
        if (bytes == null) {
            return new SliceArg(MemorySegment.NULL, 0L);
        }
        if (bytes.length == 0) {
            // Non-NULL pointer with length 0 signals Some(&[]) rather than None across ctai-ffi.
            return new SliceArg(arena.allocate(1L), 0L);
        }
        return new SliceArg(arena.allocateFrom(ValueLayout.JAVA_BYTE, bytes), (long) bytes.length);
    }

    private static SliceArg buildByteSliceArray(Arena arena, List<byte[]> items) {
        int count = items.size();
        if (count == 0) {
            // Non-NULL pointer with count == 0 ensures empty list maps to MALFORMED_HEADER rather than NULL_POINTER.
            return new SliceArg(arena.allocate(1L), 0L);
        }
        long stride = CTAI_BYTE_SLICE_LAYOUT.byteSize();
        MemorySegment arraySeg = arena.allocate(CTAI_BYTE_SLICE_LAYOUT, count);
        for (int i = 0; i < count; i++) {
            byte[] item = Objects.requireNonNull(items.get(i), "recipientEks[" + i + "]");
            SliceArg itemArg = requiredSlice(arena, item);
            long offset = i * stride;
            SLICE_PTR_VH.set(arraySeg, offset, itemArg.ptr());
            writeSizeT(SLICE_LEN_VH, arraySeg, offset, itemArg.len());
        }
        return new SliceArg(arraySeg, (long) count);
    }

    private static ValueLayout resolveSizeTLayout() {
        MemoryLayout layout = LINKER.canonicalLayouts().get("size_t");
        if (layout instanceof ValueLayout vl && (vl instanceof ValueLayout.OfLong || vl instanceof ValueLayout.OfInt)) {
            return vl;
        }
        return ValueLayout.ADDRESS.byteSize() == 8L ? ValueLayout.JAVA_LONG : ValueLayout.JAVA_INT;
    }

    private static long readSizeT(VarHandle vh, MemorySegment seg, long offset) {
        if (SIZE_T_IS_64) {
            return (long) vh.get(seg, offset);
        }
        return Integer.toUnsignedLong((int) vh.get(seg, offset));
    }

    private static void writeSizeT(VarHandle vh, MemorySegment seg, long offset, long value) {
        if (SIZE_T_IS_64) {
            vh.set(seg, offset, value);
        } else {
            vh.set(seg, offset, Math.toIntExact(value));
        }
    }

    private static MethodHandle downcall(SymbolLookup lookup, String name, FunctionDescriptor descriptor) {
        MemorySegment symbol = lookup.find(name)
                .orElseThrow(() -> new UnsatisfiedLinkError("Missing symbol in ctai_ffi: " + name));
        MethodHandle mh = LINKER.downcallHandle(symbol, descriptor);
        if (!SIZE_T_IS_64) {
            MethodType mt = mh.type();
            Class<?>[] params = mt.parameterArray();
            List<MemoryLayout> argLayouts = descriptor.argumentLayouts();
            boolean changed = false;
            for (int i = 0; i < argLayouts.size(); i++) {
                if (argLayouts.get(i).equals(SIZE_T_LAYOUT) && params[i] == int.class) {
                    params[i] = long.class;
                    changed = true;
                }
            }
            if (changed) {
                mh = MethodHandles.explicitCastArguments(mh, MethodType.methodType(mt.returnType(), params));
            }
        }
        return mh;
    }

    private static String readCString(MemorySegment ptr) {
        if (ptr == null || ptr.address() == 0L) {
            return "";
        }
        return ptr.reinterpret(65536L).getString(0L, StandardCharsets.UTF_8);
    }

    private static RuntimeException rethrowUnchecked(Throwable t) {
        if (t instanceof RuntimeException re) {
            return re;
        }
        if (t instanceof Error err) {
            throw err;
        }
        return new IllegalStateException("Unexpected native invocation failure", t);
    }

    private record SliceArg(MemorySegment ptr, long len) {
    }
}
