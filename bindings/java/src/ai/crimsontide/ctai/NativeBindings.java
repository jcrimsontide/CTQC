package ai.crimsontide.ctai;

import java.lang.foreign.Arena;
import java.lang.foreign.FunctionDescriptor;
import java.lang.foreign.Linker;
import java.lang.foreign.MemoryLayout;
import java.lang.foreign.MemoryLayout.PathElement;
import java.lang.foreign.MemorySegment;
import java.lang.foreign.SegmentAllocator;
import java.lang.foreign.StructLayout;
import java.lang.foreign.SymbolLookup;
import java.lang.foreign.ValueLayout;
import java.lang.invoke.MethodHandle;
import java.lang.invoke.MethodHandles;
import java.lang.invoke.MethodType;
import java.lang.invoke.VarHandle;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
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
 * across DarwinPCS, AAPCS64, SysV AMD64, and Win64. Arbitrary unsigned 16-bit arguments
 * ({@code schema_kind}, {@code schema_version}) use {@link ValueLayout#JAVA_CHAR} so the entire
 * {@code 0..65535} range is zero-extended across all platforms.
 * <p><strong>Surgical {@link Linker.Option#critical(boolean)} ({@code false}) safety invariant:</strong>
 * {@code Linker.Option.critical(false)} elides the JVM thread-state transition without allowing
 * Java heap pinning ({@code allowHeapAccess = false}). It is applied <strong>strictly and only</strong>
 * to 9 guaranteed sub-50 µs, non-blocking, off-heap-only C ABI functions:
 * {@code ctai_version}, {@code ctai_status_message}, {@code ctai_inspect_header},
 * {@code ctai_session_frame_wire_len}, {@code ctai_session_info},
 * {@code ctai_session_seal_frame_into}, {@code ctai_session_open_frame_into},
 * {@code ctai_merkle_batch_leaf_count}, and {@code ctai_merkle_verify_item_proof} (with the three
 * payload-proportional calls capped at {@link #CRITICAL_FAST_PATH_MAX_BYTES} = 64 KiB and falling
 * back to standard safepoint-polling downcalls for larger inputs). Heavy or allocating PQC
 * functions ({@code keygen}, ML-DSA, SLH-DSA, FrodoKEM, {@code seal}/{@code open}, {@code multi_*},
 * {@code sign}/{@code verify}, {@code session_initiate}/{@code accept}/{@code rekey},
 * {@code merkle_sign_batch}, {@code merkle_verify_header}, {@code batch_*}, and {@code *_free})
 * NEVER use {@code Linker.Option.critical(...)}, ensuring JVM GC safepoints are never delayed.
 * Every pointer passed to a critical downcall is guaranteed to be an off-heap native
 * {@link MemorySegment} (from {@link ScratchArena}, native opaque handles, or
 * {@link MemorySegment#NULL}) — never {@link MemorySegment#ofArray}.
 */
@SuppressWarnings("restricted")
final class NativeBindings {

    static final int MAX_RECIPIENTS = 64;
    static final int MAX_BATCH_COUNT = 65_536;
    static final int MAX_MERKLE_BATCH_LEAVES = Ctqc.MAX_MERKLE_BATCH_LEAVES;
    static final int MAX_MERKLE_AGGREGATE_BYTES = Ctqc.MAX_MERKLE_AGGREGATE_BYTES;

    private static final int SCRATCH_BYTES = 64 * 1024;
    static final int CRITICAL_FAST_PATH_MAX_BYTES = SCRATCH_BYTES;
    private static final int OPEN_FRAME_SCRATCH_FAST_LIMIT = 32 * 1024;
    private static final ThreadLocal<ScratchSlot> THREAD_SCRATCH = ThreadLocal.withInitial(ScratchSlot::new);

    private static final Linker LINKER = Linker.nativeLinker();
    private static final Linker.Option CRITICAL_NO_HEAP = Linker.Option.critical(false);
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

    static final StructLayout CTAI_CONTEXT_ENTRY_LAYOUT = MemoryLayout.structLayout(
            ValueLayout.ADDRESS.withName("key"),
            SIZE_T_LAYOUT.withName("key_len"),
            ValueLayout.ADDRESS.withName("val"),
            SIZE_T_LAYOUT.withName("val_len")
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

    private static final VarHandle CTX_ENTRY_KEY_VH = CTAI_CONTEXT_ENTRY_LAYOUT.varHandle(PathElement.groupElement("key"));
    private static final VarHandle CTX_ENTRY_KEY_LEN_VH = CTAI_CONTEXT_ENTRY_LAYOUT.varHandle(PathElement.groupElement("key_len"));
    private static final VarHandle CTX_ENTRY_VAL_VH = CTAI_CONTEXT_ENTRY_LAYOUT.varHandle(PathElement.groupElement("val"));
    private static final VarHandle CTX_ENTRY_VAL_LEN_VH = CTAI_CONTEXT_ENTRY_LAYOUT.varHandle(PathElement.groupElement("val_len"));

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
    private final MethodHandle ctaiKemKeyExpand;
    private final MethodHandle ctaiKemKeyExpandCachedMatrixA;
    private final MethodHandle ctaiKemKeyFree;
    private final MethodHandle ctaiSigKeyPrepare;
    private final MethodHandle ctaiSigKeyFree;
    private final MethodHandle ctaiOpenExpanded;
    private final MethodHandle ctaiMultiOpenExpanded;
    private final MethodHandle ctaiStreamOpenerNewExpanded;
    private final MethodHandle ctaiSealPrepared;
    private final MethodHandle ctaiMultiSealPrepared;
    private final MethodHandle ctaiSignPrepared;
    private final MethodHandle ctaiStreamSealerSealChunkInto;
    private final MethodHandle ctaiStreamOpenerOpenChunkInto;
    private final MethodHandle ctaiOpenBatchExpanded;
    private final MethodHandle ctaiVerifyBatch;
    private final MethodHandle ctaiSessionInitiate;
    private final MethodHandle ctaiSessionAcceptExpanded;
    private final MethodHandle ctaiSessionFinishInitiator;
    private final MethodHandle ctaiSessionSetKeyPhaseLimit;
    private final MethodHandle ctaiSessionFrameWireLen;
    private final MethodHandle ctaiSessionSealFrameInto;
    private final MethodHandle ctaiSessionSealFrameIntoCritical;
    private final MethodHandle ctaiSessionOpenFrameInto;
    private final MethodHandle ctaiSessionOpenFrameIntoCritical;
    private final MethodHandle ctaiSessionInitiatePqRekey;
    private final MethodHandle ctaiSessionApplyPqRekeyExpanded;
    private final MethodHandle ctaiSessionActivatePqRekey;
    private final MethodHandle ctaiSessionCancelPendingPqRekey;
    private final MethodHandle ctaiSessionInfo;
    private final MethodHandle ctaiSessionPendingFree;
    private final MethodHandle ctaiSessionChannelFree;
    private final MethodHandle ctaiSessionPendingRekeyFree;
    private final MethodHandle ctaiMerkleSignBatchPrepared;
    private final MethodHandle ctaiMerkleBatchHeader;
    private final MethodHandle ctaiMerkleBatchLeafCount;
    private final MethodHandle ctaiMerkleBatchExtractProof;
    private final MethodHandle ctaiMerkleVerifyHeader;
    private final MethodHandle ctaiMerkleVerifyItemProof;
    private final MethodHandle ctaiMerkleVerifyItemProofCritical;
    private final MethodHandle ctaiMerkleBatchFree;
    private final MethodHandle ctaiMerkleVerifiedRootFree;
    private final MethodHandle ctaiContextEncodeCanonical;
    private final MethodHandle ctaiSealAuthenticatedObjectPrepared;
    private final MethodHandle ctaiOpenAuthenticatedObjectExpanded;
    private final MethodHandle ctaiOpenAuthenticatedObjectExpandedWithReceipt;
    private final MethodHandle ctaiVerifySteReceipt;
    private final MethodHandle ctaiAtomicStreamOpenerNewExpanded;
    private final MethodHandle ctaiAtomicStreamPushChunk;
    private final MethodHandle ctaiAtomicStreamFinishAndCommit;
    private final MethodHandle ctaiAtomicStreamOpenerFree;
    private final MethodHandle ctaiVerifyFaultHardened;

    private NativeBindings(SymbolLookup lookup) {
        this.ctaiVersion = downcallCritical(lookup, "ctai_version", FunctionDescriptor.of(ValueLayout.ADDRESS));
        this.ctaiStatusMessage = downcallCritical(lookup, "ctai_status_message",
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

        this.ctaiInspectHeader = downcallCritical(lookup, "ctai_inspect_header", FunctionDescriptor.of(
                ValueLayout.JAVA_INT,
                ValueLayout.ADDRESS,
                SIZE_T_LAYOUT,
                ValueLayout.ADDRESS));

        this.ctaiKemKeyExpand = downcall(lookup, "ctai_kem_key_expand", FunctionDescriptor.of(
                ValueLayout.JAVA_INT,
                ValueLayout.JAVA_SHORT,
                ValueLayout.ADDRESS,
                ValueLayout.JAVA_INT,
                ValueLayout.ADDRESS));

        this.ctaiKemKeyExpandCachedMatrixA = downcall(lookup, "ctai_kem_key_expand_cached_matrix_a",
                FunctionDescriptor.of(
                        ValueLayout.JAVA_INT,
                        ValueLayout.JAVA_SHORT,
                        ValueLayout.ADDRESS,
                        ValueLayout.JAVA_INT,
                        ValueLayout.ADDRESS));

        this.ctaiKemKeyFree = downcall(lookup, "ctai_kem_key_free",
                FunctionDescriptor.ofVoid(ValueLayout.ADDRESS));

        this.ctaiSigKeyPrepare = downcall(lookup, "ctai_sig_key_prepare", FunctionDescriptor.of(
                ValueLayout.JAVA_INT,
                ValueLayout.JAVA_SHORT,
                ValueLayout.ADDRESS,
                ValueLayout.JAVA_INT,
                ValueLayout.ADDRESS));

        this.ctaiSigKeyFree = downcall(lookup, "ctai_sig_key_free",
                FunctionDescriptor.ofVoid(ValueLayout.ADDRESS));

        this.ctaiOpenExpanded = downcall(lookup, "ctai_open_expanded", FunctionDescriptor.of(
                ValueLayout.JAVA_INT,
                ValueLayout.ADDRESS,
                ValueLayout.ADDRESS,
                ValueLayout.ADDRESS,
                SIZE_T_LAYOUT,
                ValueLayout.ADDRESS,
                SIZE_T_LAYOUT,
                ValueLayout.ADDRESS,
                SIZE_T_LAYOUT,
                ValueLayout.ADDRESS));

        this.ctaiMultiOpenExpanded = downcall(lookup, "ctai_multi_open_expanded", FunctionDescriptor.of(
                ValueLayout.JAVA_INT,
                ValueLayout.ADDRESS,
                ValueLayout.ADDRESS,
                ValueLayout.ADDRESS,
                SIZE_T_LAYOUT,
                ValueLayout.ADDRESS,
                SIZE_T_LAYOUT,
                ValueLayout.ADDRESS,
                SIZE_T_LAYOUT,
                ValueLayout.ADDRESS));

        this.ctaiStreamOpenerNewExpanded = downcall(lookup, "ctai_stream_opener_new_expanded", FunctionDescriptor.of(
                ValueLayout.JAVA_INT,
                ValueLayout.ADDRESS,
                ValueLayout.ADDRESS,
                ValueLayout.ADDRESS,
                SIZE_T_LAYOUT,
                ValueLayout.ADDRESS));

        this.ctaiSealPrepared = downcall(lookup, "ctai_seal_prepared", FunctionDescriptor.of(
                ValueLayout.JAVA_INT,
                ValueLayout.ADDRESS,
                ValueLayout.ADDRESS,
                ValueLayout.ADDRESS,
                SIZE_T_LAYOUT,
                ValueLayout.ADDRESS,
                SIZE_T_LAYOUT,
                ValueLayout.ADDRESS,
                SIZE_T_LAYOUT,
                ValueLayout.ADDRESS));

        this.ctaiMultiSealPrepared = downcall(lookup, "ctai_multi_seal_prepared", FunctionDescriptor.of(
                ValueLayout.JAVA_INT,
                ValueLayout.ADDRESS,
                ValueLayout.ADDRESS,
                ValueLayout.ADDRESS,
                SIZE_T_LAYOUT,
                ValueLayout.JAVA_INT,
                ValueLayout.ADDRESS,
                SIZE_T_LAYOUT,
                ValueLayout.ADDRESS,
                SIZE_T_LAYOUT,
                ValueLayout.ADDRESS));

        this.ctaiSignPrepared = downcall(lookup, "ctai_sign_prepared", FunctionDescriptor.of(
                ValueLayout.JAVA_INT,
                ValueLayout.ADDRESS,
                ValueLayout.ADDRESS,
                ValueLayout.ADDRESS,
                SIZE_T_LAYOUT,
                ValueLayout.ADDRESS,
                SIZE_T_LAYOUT,
                ValueLayout.JAVA_BYTE,
                ValueLayout.ADDRESS));

        this.ctaiStreamSealerSealChunkInto = downcall(lookup, "ctai_stream_sealer_seal_chunk_into",
                FunctionDescriptor.of(
                        ValueLayout.JAVA_INT,
                        ValueLayout.ADDRESS,
                        ValueLayout.ADDRESS,
                        SIZE_T_LAYOUT,
                        ValueLayout.JAVA_BYTE,
                        ValueLayout.ADDRESS,
                        SIZE_T_LAYOUT,
                        ValueLayout.ADDRESS));

        this.ctaiStreamOpenerOpenChunkInto = downcall(lookup, "ctai_stream_opener_open_chunk_into",
                FunctionDescriptor.of(
                        ValueLayout.JAVA_INT,
                        ValueLayout.ADDRESS,
                        ValueLayout.ADDRESS,
                        SIZE_T_LAYOUT,
                        ValueLayout.ADDRESS,
                        SIZE_T_LAYOUT,
                        ValueLayout.ADDRESS));

        this.ctaiOpenBatchExpanded = downcall(lookup, "ctai_open_batch_expanded", FunctionDescriptor.of(
                ValueLayout.JAVA_INT,
                ValueLayout.ADDRESS,
                ValueLayout.ADDRESS,
                ValueLayout.ADDRESS,
                SIZE_T_LAYOUT,
                ValueLayout.ADDRESS,
                ValueLayout.ADDRESS,
                SIZE_T_LAYOUT,
                ValueLayout.ADDRESS,
                ValueLayout.ADDRESS));

        this.ctaiVerifyBatch = downcall(lookup, "ctai_verify_batch", FunctionDescriptor.of(
                ValueLayout.JAVA_INT,
                ValueLayout.JAVA_SHORT,
                ValueLayout.ADDRESS,
                ValueLayout.ADDRESS,
                SIZE_T_LAYOUT,
                ValueLayout.ADDRESS,
                ValueLayout.ADDRESS,
                ValueLayout.ADDRESS,
                SIZE_T_LAYOUT,
                ValueLayout.ADDRESS));

        this.ctaiSessionInitiate = downcall(lookup, "ctai_session_initiate", FunctionDescriptor.of(
                ValueLayout.JAVA_INT,
                ValueLayout.JAVA_SHORT,
                ValueLayout.ADDRESS,
                ValueLayout.ADDRESS,
                SIZE_T_LAYOUT,
                ValueLayout.ADDRESS,
                SIZE_T_LAYOUT,
                ValueLayout.ADDRESS,
                ValueLayout.ADDRESS));

        this.ctaiSessionAcceptExpanded = downcall(lookup, "ctai_session_accept_expanded", FunctionDescriptor.of(
                ValueLayout.JAVA_INT,
                ValueLayout.JAVA_SHORT,
                ValueLayout.ADDRESS,
                ValueLayout.ADDRESS,
                ValueLayout.ADDRESS,
                SIZE_T_LAYOUT,
                ValueLayout.ADDRESS,
                SIZE_T_LAYOUT,
                ValueLayout.ADDRESS,
                ValueLayout.ADDRESS));

        this.ctaiSessionFinishInitiator = downcall(lookup, "ctai_session_finish_initiator", FunctionDescriptor.of(
                ValueLayout.JAVA_INT,
                ValueLayout.ADDRESS,
                ValueLayout.ADDRESS,
                SIZE_T_LAYOUT,
                ValueLayout.ADDRESS));

        this.ctaiSessionSetKeyPhaseLimit = downcall(lookup, "ctai_session_set_key_phase_limit", FunctionDescriptor.of(
                ValueLayout.JAVA_INT,
                ValueLayout.ADDRESS,
                ValueLayout.JAVA_LONG));

        this.ctaiSessionFrameWireLen = downcallCritical(lookup, "ctai_session_frame_wire_len", FunctionDescriptor.of(
                ValueLayout.JAVA_INT,
                ValueLayout.ADDRESS,
                SIZE_T_LAYOUT,
                ValueLayout.ADDRESS));

        FunctionDescriptor sessionFrameIntoDescriptor = FunctionDescriptor.of(
                ValueLayout.JAVA_INT,
                ValueLayout.ADDRESS,
                ValueLayout.ADDRESS,
                SIZE_T_LAYOUT,
                ValueLayout.ADDRESS,
                SIZE_T_LAYOUT,
                ValueLayout.ADDRESS);

        this.ctaiSessionSealFrameInto = downcall(lookup, "ctai_session_seal_frame_into", sessionFrameIntoDescriptor);
        this.ctaiSessionSealFrameIntoCritical = downcallCritical(
                lookup, "ctai_session_seal_frame_into", sessionFrameIntoDescriptor);

        this.ctaiSessionOpenFrameInto = downcall(lookup, "ctai_session_open_frame_into", sessionFrameIntoDescriptor);
        this.ctaiSessionOpenFrameIntoCritical = downcallCritical(
                lookup, "ctai_session_open_frame_into", sessionFrameIntoDescriptor);

        this.ctaiSessionInitiatePqRekey = downcall(lookup, "ctai_session_initiate_pq_rekey", FunctionDescriptor.of(
                ValueLayout.JAVA_INT,
                ValueLayout.ADDRESS,
                ValueLayout.ADDRESS,
                ValueLayout.ADDRESS,
                SIZE_T_LAYOUT,
                ValueLayout.ADDRESS,
                ValueLayout.ADDRESS));

        this.ctaiSessionApplyPqRekeyExpanded = downcall(lookup, "ctai_session_apply_pq_rekey_expanded",
                FunctionDescriptor.of(
                        ValueLayout.JAVA_INT,
                        ValueLayout.ADDRESS,
                        ValueLayout.ADDRESS,
                        ValueLayout.ADDRESS,
                        ValueLayout.ADDRESS,
                        SIZE_T_LAYOUT));

        this.ctaiSessionActivatePqRekey = downcall(lookup, "ctai_session_activate_pq_rekey", FunctionDescriptor.of(
                ValueLayout.JAVA_INT,
                ValueLayout.ADDRESS,
                ValueLayout.ADDRESS));

        this.ctaiSessionCancelPendingPqRekey = downcall(lookup, "ctai_session_cancel_pending_pq_rekey",
                FunctionDescriptor.of(ValueLayout.JAVA_INT, ValueLayout.ADDRESS));

        this.ctaiSessionInfo = downcallCritical(lookup, "ctai_session_info", FunctionDescriptor.of(
                ValueLayout.JAVA_INT,
                ValueLayout.ADDRESS,
                ValueLayout.ADDRESS,
                ValueLayout.ADDRESS,
                ValueLayout.ADDRESS,
                ValueLayout.ADDRESS));

        this.ctaiSessionPendingFree = downcall(lookup, "ctai_session_pending_free",
                FunctionDescriptor.ofVoid(ValueLayout.ADDRESS));

        this.ctaiSessionChannelFree = downcall(lookup, "ctai_session_channel_free",
                FunctionDescriptor.ofVoid(ValueLayout.ADDRESS));

        this.ctaiSessionPendingRekeyFree = downcall(lookup, "ctai_session_pending_rekey_free",
                FunctionDescriptor.ofVoid(ValueLayout.ADDRESS));

        this.ctaiMerkleSignBatchPrepared = downcall(lookup, "ctai_merkle_sign_batch_prepared", FunctionDescriptor.of(
                ValueLayout.JAVA_INT,
                ValueLayout.JAVA_SHORT,
                ValueLayout.ADDRESS,
                ValueLayout.ADDRESS,
                ValueLayout.ADDRESS,
                SIZE_T_LAYOUT,
                ValueLayout.ADDRESS,
                SIZE_T_LAYOUT,
                ValueLayout.ADDRESS));

        this.ctaiMerkleBatchHeader = downcall(lookup, "ctai_merkle_batch_header", FunctionDescriptor.of(
                ValueLayout.JAVA_INT,
                ValueLayout.ADDRESS,
                ValueLayout.ADDRESS));

        this.ctaiMerkleBatchLeafCount = downcallCritical(lookup, "ctai_merkle_batch_leaf_count", FunctionDescriptor.of(
                ValueLayout.JAVA_INT,
                ValueLayout.ADDRESS,
                ValueLayout.ADDRESS));

        this.ctaiMerkleBatchExtractProof = downcall(lookup, "ctai_merkle_batch_extract_proof", FunctionDescriptor.of(
                ValueLayout.JAVA_INT,
                ValueLayout.ADDRESS,
                SIZE_T_LAYOUT,
                ValueLayout.ADDRESS));

        this.ctaiMerkleVerifyHeader = downcall(lookup, "ctai_merkle_verify_header", FunctionDescriptor.of(
                ValueLayout.JAVA_INT,
                ValueLayout.JAVA_SHORT,
                ValueLayout.ADDRESS,
                ValueLayout.ADDRESS,
                SIZE_T_LAYOUT,
                ValueLayout.ADDRESS,
                SIZE_T_LAYOUT,
                ValueLayout.ADDRESS,
                SIZE_T_LAYOUT,
                ValueLayout.ADDRESS));

        FunctionDescriptor merkleVerifyItemDescriptor = FunctionDescriptor.of(
                ValueLayout.JAVA_INT,
                ValueLayout.ADDRESS,
                ValueLayout.ADDRESS,
                SIZE_T_LAYOUT,
                ValueLayout.ADDRESS,
                SIZE_T_LAYOUT);

        this.ctaiMerkleVerifyItemProof = downcall(lookup, "ctai_merkle_verify_item_proof", merkleVerifyItemDescriptor);
        this.ctaiMerkleVerifyItemProofCritical = downcallCritical(
                lookup, "ctai_merkle_verify_item_proof", merkleVerifyItemDescriptor);

        this.ctaiMerkleBatchFree = downcall(lookup, "ctai_merkle_batch_free",
                FunctionDescriptor.ofVoid(ValueLayout.ADDRESS));

        this.ctaiMerkleVerifiedRootFree = downcall(lookup, "ctai_merkle_verified_root_free",
                FunctionDescriptor.ofVoid(ValueLayout.ADDRESS));

        this.ctaiContextEncodeCanonical = downcall(lookup, "ctai_context_encode_canonical", FunctionDescriptor.of(
                ValueLayout.JAVA_INT,
                ValueLayout.JAVA_CHAR,
                ValueLayout.JAVA_CHAR,
                ValueLayout.ADDRESS,
                SIZE_T_LAYOUT,
                ValueLayout.ADDRESS));

        this.ctaiSealAuthenticatedObjectPrepared = downcall(
                lookup,
                "ctai_seal_authenticated_object_prepared",
                FunctionDescriptor.of(
                        ValueLayout.JAVA_INT,
                        ValueLayout.JAVA_SHORT,
                        ValueLayout.ADDRESS,
                        ValueLayout.ADDRESS,
                        SIZE_T_LAYOUT,
                        ValueLayout.ADDRESS,
                        ValueLayout.ADDRESS,
                        SIZE_T_LAYOUT,
                        ValueLayout.ADDRESS,
                        SIZE_T_LAYOUT,
                        ValueLayout.ADDRESS));

        this.ctaiOpenAuthenticatedObjectExpanded = downcall(
                lookup,
                "ctai_open_authenticated_object_expanded",
                FunctionDescriptor.of(
                        ValueLayout.JAVA_INT,
                        ValueLayout.JAVA_SHORT,
                        ValueLayout.ADDRESS,
                        ValueLayout.ADDRESS,
                        ValueLayout.ADDRESS,
                        SIZE_T_LAYOUT,
                        ValueLayout.ADDRESS,
                        SIZE_T_LAYOUT,
                        ValueLayout.ADDRESS,
                        SIZE_T_LAYOUT,
                        ValueLayout.ADDRESS));

        this.ctaiOpenAuthenticatedObjectExpandedWithReceipt = downcall(
                lookup,
                "ctai_open_authenticated_object_expanded_with_receipt",
                FunctionDescriptor.of(
                        ValueLayout.JAVA_INT,
                        ValueLayout.JAVA_SHORT,
                        ValueLayout.ADDRESS,
                        ValueLayout.ADDRESS,
                        ValueLayout.ADDRESS,
                        SIZE_T_LAYOUT,
                        ValueLayout.ADDRESS,
                        SIZE_T_LAYOUT,
                        ValueLayout.ADDRESS,
                        SIZE_T_LAYOUT,
                        ValueLayout.ADDRESS,
                        ValueLayout.ADDRESS));

        this.ctaiVerifySteReceipt = downcall(lookup, "ctai_verify_ste_receipt", FunctionDescriptor.of(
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
                SIZE_T_LAYOUT));

        this.ctaiAtomicStreamOpenerNewExpanded = downcall(
                lookup,
                "ctai_atomic_stream_opener_new_expanded",
                FunctionDescriptor.of(
                        ValueLayout.JAVA_INT,
                        ValueLayout.JAVA_SHORT,
                        ValueLayout.ADDRESS,
                        ValueLayout.ADDRESS,
                        ValueLayout.ADDRESS,
                        SIZE_T_LAYOUT,
                        SIZE_T_LAYOUT,
                        ValueLayout.ADDRESS));

        this.ctaiAtomicStreamPushChunk = downcall(lookup, "ctai_atomic_stream_push_chunk", FunctionDescriptor.of(
                ValueLayout.JAVA_INT,
                ValueLayout.ADDRESS,
                ValueLayout.ADDRESS,
                SIZE_T_LAYOUT,
                ValueLayout.ADDRESS));

        this.ctaiAtomicStreamFinishAndCommit = downcall(
                lookup,
                "ctai_atomic_stream_finish_and_commit",
                FunctionDescriptor.of(
                        ValueLayout.JAVA_INT,
                        ValueLayout.ADDRESS,
                        ValueLayout.ADDRESS));

        this.ctaiAtomicStreamOpenerFree = downcall(lookup, "ctai_atomic_stream_opener_free",
                FunctionDescriptor.ofVoid(ValueLayout.ADDRESS));

        this.ctaiVerifyFaultHardened = downcall(lookup, "ctai_verify_fault_hardened", FunctionDescriptor.of(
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
        try (ScratchArena scratch = ScratchArena.acquire()) {
            MemorySegment outEk = allocateOutBuffer(scratch);
            MemorySegment seedSeg = scratch.allocate(Ctqc.SEED_BYTES);
            try {
                int status = (int) ctaiKemKeygen.invokeExact(suite.id(), epoch, seedSeg, outEk);
                checkStatus(status, "ctai_kem_keygen");
                byte[] seed = seedSeg.toArray(ValueLayout.JAVA_BYTE);
                byte[] ek = copyBuffer(outEk);
                return new KemKeypair(suite, epoch, seed, ek);
            } catch (Throwable t) {
                throw rethrowUnchecked(t);
            } finally {
                zeroizeSegment(seedSeg);
                freeBuffer(outEk);
            }
        }
    }

    SigKeypair sigKeygen(Suite suite, int epoch) {
        Objects.requireNonNull(suite, "suite");
        requireNonNegativeEpoch(epoch, "epoch");
        try (ScratchArena scratch = ScratchArena.acquire()) {
            MemorySegment outVk = allocateOutBuffer(scratch);
            MemorySegment seedSeg = scratch.allocate(Ctqc.SEED_BYTES);
            try {
                int status = (int) ctaiSigKeygen.invokeExact(suite.id(), epoch, seedSeg, outVk);
                checkStatus(status, "ctai_sig_keygen");
                byte[] seed = seedSeg.toArray(ValueLayout.JAVA_BYTE);
                byte[] vk = copyBuffer(outVk);
                return new SigKeypair(suite, epoch, seed, vk);
            } catch (Throwable t) {
                throw rethrowUnchecked(t);
            } finally {
                zeroizeSegment(seedSeg);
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

        try (ScratchArena scratch = ScratchArena.acquire()) {
            MemorySegment policySeg = writePolicy(scratch, policy);
            SliceArg ekArg = requiredSlice(scratch, recipientEk);
            SliceArg aadArg = slice(scratch, aad);
            MemorySegment outEnv = allocateOutBuffer(scratch);
            MemorySegment senderSeedSeg = writeOptionalSeed(scratch, senderSeed, "senderSeed");
            SliceArg ptArg = null;
            try {
                ptArg = slice(scratch, plaintext);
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
                return copyBuffer(outEnv);
            } catch (Throwable t) {
                throw rethrowUnchecked(t);
            } finally {
                zeroizeSegment(senderSeedSeg);
                if (ptArg != null) {
                    zeroizeSegment(ptArg.ptr());
                }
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

        try (ScratchArena scratch = ScratchArena.acquire()) {
            MemorySegment policySeg = writePolicy(scratch, policy);
            SliceArg vkArg = optionalSlice(scratch, expectedSenderVk);
            SliceArg envArg = slice(scratch, envelope);
            SliceArg aadArg = slice(scratch, aad);
            MemorySegment outPt = allocateOutBuffer(scratch);
            MemorySegment recipSeedSeg = writeRequiredSeed(scratch, recipientSeed, "recipientSeed");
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
                return copyBuffer(outPt);
            } catch (Throwable t) {
                throw rethrowUnchecked(t);
            } finally {
                zeroizeSegment(recipSeedSeg);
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
        byte[][] ekSnapshot = recipientEks.toArray(new byte[0][]);
        if (ekSnapshot.length > MAX_RECIPIENTS) {
            int code = CtaiException.ERR_MALFORMED_HEADER;
            throw new CtaiException(code, statusMessage(code), "ctai_multi_seal");
        }

        try (ScratchArena scratch = ScratchArena.acquire()) {
            MemorySegment policySeg = writePolicy(scratch, policy);
            SliceArg ekSlicesArg = buildRequiredSliceArray(scratch, ekSnapshot, "recipientEks");
            SliceArg aadArg = slice(scratch, aad);
            MemorySegment outEnv = allocateOutBuffer(scratch);
            MemorySegment senderSeedSeg = writeOptionalSeed(scratch, senderSeed, "senderSeed");
            SliceArg ptArg = null;
            try {
                ptArg = slice(scratch, plaintext);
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
                return copyBuffer(outEnv);
            } catch (Throwable t) {
                throw rethrowUnchecked(t);
            } finally {
                zeroizeSegment(senderSeedSeg);
                if (ptArg != null) {
                    zeroizeSegment(ptArg.ptr());
                }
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

        try (ScratchArena scratch = ScratchArena.acquire()) {
            MemorySegment policySeg = writePolicy(scratch, policy);
            SliceArg vkArg = optionalSlice(scratch, expectedSenderVk);
            SliceArg envArg = slice(scratch, envelope);
            SliceArg aadArg = slice(scratch, aad);
            MemorySegment outPt = allocateOutBuffer(scratch);
            MemorySegment recipSeedSeg = writeRequiredSeed(scratch, recipientSeed, "recipientSeed");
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
                return copyBuffer(outPt);
            } catch (Throwable t) {
                throw rethrowUnchecked(t);
            } finally {
                zeroizeSegment(recipSeedSeg);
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

        try (ScratchArena scratch = ScratchArena.acquire()) {
            MemorySegment policySeg = writePolicy(scratch, policy);
            SliceArg aadArg = slice(scratch, aad);
            MemorySegment outEnv = allocateOutBuffer(scratch);
            MemorySegment senderSeedSeg = writeRequiredSeed(scratch, senderSeed, "senderSeed");
            SliceArg msgArg = null;
            try {
                msgArg = slice(scratch, message);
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
                return copyBuffer(outEnv);
            } catch (Throwable t) {
                throw rethrowUnchecked(t);
            } finally {
                zeroizeSegment(senderSeedSeg);
                if (msgArg != null) {
                    zeroizeSegment(msgArg.ptr());
                }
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

        try (ScratchArena scratch = ScratchArena.acquire()) {
            MemorySegment policySeg = writePolicy(scratch, policy);
            SliceArg vkArg = requiredSlice(scratch, senderVk);
            SliceArg envArg = slice(scratch, envelope);
            SliceArg detachedArg = optionalSlice(scratch, detachedMessage);
            SliceArg aadArg = slice(scratch, aad);
            MemorySegment outMsg = allocateOutBuffer(scratch);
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
                return copyBuffer(outMsg);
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

        try (ScratchArena scratch = ScratchArena.acquire()) {
            MemorySegment policySeg = writePolicy(scratch, policy);
            SliceArg ekArg = requiredSlice(scratch, recipientEk);
            SliceArg aadArg = slice(scratch, aad);
            MemorySegment outPtr = allocateOutPointer(scratch);
            MemorySegment handle = MemorySegment.NULL;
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
                handle = outPtr.get(ValueLayout.ADDRESS, 0L);
                StreamSealer sealer = new StreamSealer(this, handle);
                handle = MemorySegment.NULL;
                return sealer;
            } catch (Throwable t) {
                if (handle != null && handle.address() != 0L) {
                    try {
                        streamSealerFree(handle);
                    } catch (Throwable freeError) {
                        t.addSuppressed(freeError);
                    }
                }
                throw rethrowUnchecked(t);
            }
        }
    }

    byte[] streamSealerSealChunk(MemorySegment handle, byte[] plaintext, boolean isFinal) {
        try (ScratchArena scratch = ScratchArena.acquire()) {
            MemorySegment outChunk = allocateOutBuffer(scratch);
            SliceArg ptArg = null;
            try {
                ptArg = slice(scratch, plaintext);
                int status = (int) ctaiStreamSealerSealChunk.invokeExact(
                        handle,
                        ptArg.ptr(),
                        ptArg.len(),
                        (byte) (isFinal ? 1 : 0),
                        outChunk);
                checkStatus(status, "ctai_stream_sealer_seal_chunk");
                return copyBuffer(outChunk);
            } catch (Throwable t) {
                throw rethrowUnchecked(t);
            } finally {
                if (ptArg != null) {
                    zeroizeSegment(ptArg.ptr());
                }
                freeBuffer(outChunk);
            }
        }
    }

    int streamSealerSealChunkInto(MemorySegment handle, byte[] plaintext, boolean isFinal, byte[] outBuf) {
        try (ScratchArena scratch = ScratchArena.acquire()) {
            MemorySegment outLenSeg = scratch.allocate(SIZE_T_LAYOUT);
            writeSizeT(outLenSeg, 0L, 0L);
            SliceArg ptArg = null;
            MemorySegment outSeg = null;
            try {
                ptArg = slice(scratch, plaintext);
                outSeg = outBuf.length == 0 ? MemorySegment.NULL : scratch.allocate(outBuf.length, 1L);
                int status = (int) ctaiStreamSealerSealChunkInto.invokeExact(
                        handle,
                        ptArg.ptr(),
                        ptArg.len(),
                        (byte) (isFinal ? 1 : 0),
                        outSeg,
                        (long) outBuf.length,
                        outLenSeg);
                long written = readSizeT(outLenSeg, 0L);
                checkChunkIntoStatus(status, "ctai_stream_sealer_seal_chunk_into", written, outBuf.length);
                int n = Math.toIntExact(written);
                if (n > 0) {
                    MemorySegment.copy(outSeg, ValueLayout.JAVA_BYTE, 0L, outBuf, 0, n);
                }
                return n;
            } catch (Throwable t) {
                throw rethrowUnchecked(t);
            } finally {
                if (ptArg != null) {
                    zeroizeSegment(ptArg.ptr());
                }
                zeroizeSegment(outSeg);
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

        try (ScratchArena scratch = ScratchArena.acquire()) {
            MemorySegment policySeg = writePolicy(scratch, policy);
            SliceArg aadArg = slice(scratch, aad);
            MemorySegment outPtr = allocateOutPointer(scratch);
            MemorySegment recipSeedSeg = writeRequiredSeed(scratch, recipientSeed, "recipientSeed");
            MemorySegment handle = MemorySegment.NULL;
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
                handle = outPtr.get(ValueLayout.ADDRESS, 0L);
                StreamOpener opener = new StreamOpener(this, handle);
                handle = MemorySegment.NULL;
                return opener;
            } catch (Throwable t) {
                if (handle != null && handle.address() != 0L) {
                    try {
                        streamOpenerFree(handle);
                    } catch (Throwable freeError) {
                        t.addSuppressed(freeError);
                    }
                }
                throw rethrowUnchecked(t);
            } finally {
                zeroizeSegment(recipSeedSeg);
            }
        }
    }

    byte[] streamOpenerOpenChunk(MemorySegment handle, byte[] chunk) {
        try (ScratchArena scratch = ScratchArena.acquire()) {
            SliceArg chunkArg = slice(scratch, chunk);
            MemorySegment outPt = allocateOutBuffer(scratch);
            try {
                int status = (int) ctaiStreamOpenerOpenChunk.invokeExact(
                        handle,
                        chunkArg.ptr(),
                        chunkArg.len(),
                        outPt);
                checkStatus(status, "ctai_stream_opener_open_chunk");
                return copyBuffer(outPt);
            } catch (Throwable t) {
                throw rethrowUnchecked(t);
            } finally {
                freeBuffer(outPt);
            }
        }
    }

    int streamOpenerOpenChunkInto(MemorySegment handle, byte[] chunk, byte[] outBuf) {
        try (ScratchArena scratch = ScratchArena.acquire()) {
            MemorySegment outLenSeg = scratch.allocate(SIZE_T_LAYOUT);
            writeSizeT(outLenSeg, 0L, 0L);
            SliceArg chunkArg = null;
            MemorySegment outSeg = null;
            try {
                chunkArg = slice(scratch, chunk);
                outSeg = outBuf.length == 0 ? MemorySegment.NULL : scratch.allocate(outBuf.length, 1L);
                int status = (int) ctaiStreamOpenerOpenChunkInto.invokeExact(
                        handle,
                        chunkArg.ptr(),
                        chunkArg.len(),
                        outSeg,
                        (long) outBuf.length,
                        outLenSeg);
                long written = readSizeT(outLenSeg, 0L);
                checkChunkIntoStatus(status, "ctai_stream_opener_open_chunk_into", written, outBuf.length);
                int n = Math.toIntExact(written);
                if (n > 0) {
                    MemorySegment.copy(outSeg, ValueLayout.JAVA_BYTE, 0L, outBuf, 0, n);
                }
                return n;
            } catch (Throwable t) {
                throw rethrowUnchecked(t);
            } finally {
                zeroizeSegment(outSeg);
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
        try (ScratchArena scratch = ScratchArena.acquire()) {
            SliceArg envArg = slice(scratch, envelope);
            MemorySegment outInfo = scratch.allocate(CTAI_HEADER_INFO_LAYOUT);
            outInfo.fill((byte) 0);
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

    ExpandedKemKey expandKemKey(Suite suite, byte[] skSeed, int epoch, boolean cachedMatrixA) {
        Objects.requireNonNull(suite, "suite");
        requireNonNegativeEpoch(epoch, "epoch");
        try (ScratchArena scratch = ScratchArena.acquire()) {
            MemorySegment outPtr = allocateOutPointer(scratch);
            MemorySegment seedSeg = writeRequiredSeed(scratch, skSeed, "skSeed");
            MemorySegment handle = MemorySegment.NULL;
            try {
                MethodHandle fn = cachedMatrixA ? ctaiKemKeyExpandCachedMatrixA : ctaiKemKeyExpand;
                String op = cachedMatrixA ? "ctai_kem_key_expand_cached_matrix_a" : "ctai_kem_key_expand";
                int status = (int) fn.invokeExact(suite.id(), seedSeg, epoch, outPtr);
                checkStatus(status, op);
                handle = outPtr.get(ValueLayout.ADDRESS, 0L);
                ExpandedKemKey expanded = new ExpandedKemKey(this, suite, epoch, cachedMatrixA, handle);
                handle = MemorySegment.NULL;
                return expanded;
            } catch (Throwable t) {
                if (handle != null && handle.address() != 0L) {
                    try {
                        kemKeyFree(handle);
                    } catch (Throwable freeError) {
                        t.addSuppressed(freeError);
                    }
                }
                throw rethrowUnchecked(t);
            } finally {
                zeroizeSegment(seedSeg);
            }
        }
    }

    void kemKeyFree(MemorySegment handle) {
        if (handle == null || handle.address() == 0L) {
            return;
        }
        try {
            ctaiKemKeyFree.invokeExact(handle);
        } catch (Throwable t) {
            throw rethrowUnchecked(t);
        }
    }

    PreparedSigKey prepareSigKey(Suite suite, byte[] skSeed, int epoch) {
        Objects.requireNonNull(suite, "suite");
        requireNonNegativeEpoch(epoch, "epoch");
        try (ScratchArena scratch = ScratchArena.acquire()) {
            MemorySegment outPtr = allocateOutPointer(scratch);
            MemorySegment seedSeg = writeRequiredSeed(scratch, skSeed, "skSeed");
            MemorySegment handle = MemorySegment.NULL;
            try {
                int status = (int) ctaiSigKeyPrepare.invokeExact(suite.id(), seedSeg, epoch, outPtr);
                checkStatus(status, "ctai_sig_key_prepare");
                handle = outPtr.get(ValueLayout.ADDRESS, 0L);
                PreparedSigKey prepared = new PreparedSigKey(this, suite, epoch, handle);
                handle = MemorySegment.NULL;
                return prepared;
            } catch (Throwable t) {
                if (handle != null && handle.address() != 0L) {
                    try {
                        sigKeyFree(handle);
                    } catch (Throwable freeError) {
                        t.addSuppressed(freeError);
                    }
                }
                throw rethrowUnchecked(t);
            } finally {
                zeroizeSegment(seedSeg);
            }
        }
    }

    void sigKeyFree(MemorySegment handle) {
        if (handle == null || handle.address() == 0L) {
            return;
        }
        try {
            ctaiSigKeyFree.invokeExact(handle);
        } catch (Throwable t) {
            throw rethrowUnchecked(t);
        }
    }

    byte[] openExpanded(
            ExpandedKemKey recipientKey,
            Policy policy,
            byte[] expectedSenderVk,
            byte[] envelope,
            byte[] aad) {
        Objects.requireNonNull(recipientKey, "recipientKey");
        Objects.requireNonNull(policy, "policy");
        Objects.requireNonNull(envelope, "envelope");

        return recipientKey.withHandle(handle -> {
            try (ScratchArena scratch = ScratchArena.acquire()) {
                MemorySegment policySeg = writePolicy(scratch, policy);
                SliceArg vkArg = optionalSlice(scratch, expectedSenderVk);
                SliceArg envArg = slice(scratch, envelope);
                SliceArg aadArg = slice(scratch, aad);
                MemorySegment outPt = allocateOutBuffer(scratch);
                try {
                    int status = (int) ctaiOpenExpanded.invokeExact(
                            handle,
                            policySeg,
                            vkArg.ptr(),
                            vkArg.len(),
                            envArg.ptr(),
                            envArg.len(),
                            aadArg.ptr(),
                            aadArg.len(),
                            outPt);
                    checkStatus(status, "ctai_open_expanded");
                    return copyBuffer(outPt);
                } catch (Throwable t) {
                    throw rethrowUnchecked(t);
                } finally {
                    freeBuffer(outPt);
                }
            }
        });
    }

    byte[] multiOpenExpanded(
            ExpandedKemKey recipientKey,
            Policy policy,
            byte[] expectedSenderVk,
            byte[] envelope,
            byte[] aad) {
        Objects.requireNonNull(recipientKey, "recipientKey");
        Objects.requireNonNull(policy, "policy");
        Objects.requireNonNull(envelope, "envelope");

        return recipientKey.withHandle(handle -> {
            try (ScratchArena scratch = ScratchArena.acquire()) {
                MemorySegment policySeg = writePolicy(scratch, policy);
                SliceArg vkArg = optionalSlice(scratch, expectedSenderVk);
                SliceArg envArg = slice(scratch, envelope);
                SliceArg aadArg = slice(scratch, aad);
                MemorySegment outPt = allocateOutBuffer(scratch);
                try {
                    int status = (int) ctaiMultiOpenExpanded.invokeExact(
                            handle,
                            policySeg,
                            vkArg.ptr(),
                            vkArg.len(),
                            envArg.ptr(),
                            envArg.len(),
                            aadArg.ptr(),
                            aadArg.len(),
                            outPt);
                    checkStatus(status, "ctai_multi_open_expanded");
                    return copyBuffer(outPt);
                } catch (Throwable t) {
                    throw rethrowUnchecked(t);
                } finally {
                    freeBuffer(outPt);
                }
            }
        });
    }

    StreamOpener streamOpenerNewExpanded(ExpandedKemKey recipientKey, Policy policy, byte[] aad) {
        Objects.requireNonNull(recipientKey, "recipientKey");
        Objects.requireNonNull(policy, "policy");

        return recipientKey.withHandle(handle -> {
            try (ScratchArena scratch = ScratchArena.acquire()) {
                MemorySegment policySeg = writePolicy(scratch, policy);
                SliceArg aadArg = slice(scratch, aad);
                MemorySegment outPtr = allocateOutPointer(scratch);
                MemorySegment openerHandle = MemorySegment.NULL;
                try {
                    int status = (int) ctaiStreamOpenerNewExpanded.invokeExact(
                            handle,
                            policySeg,
                            aadArg.ptr(),
                            aadArg.len(),
                            outPtr);
                    checkStatus(status, "ctai_stream_opener_new_expanded");
                    openerHandle = outPtr.get(ValueLayout.ADDRESS, 0L);
                    StreamOpener opener = new StreamOpener(this, openerHandle);
                    openerHandle = MemorySegment.NULL;
                    return opener;
                } catch (Throwable t) {
                    if (openerHandle != null && openerHandle.address() != 0L) {
                        try {
                            streamOpenerFree(openerHandle);
                        } catch (Throwable freeError) {
                            t.addSuppressed(freeError);
                        }
                    }
                    throw rethrowUnchecked(t);
                }
            }
        });
    }

    byte[] sealPrepared(
            PreparedSigKey senderKey,
            Policy policy,
            byte[] recipientEk,
            byte[] plaintext,
            byte[] aad) {
        Objects.requireNonNull(senderKey, "senderKey");
        Objects.requireNonNull(policy, "policy");
        Objects.requireNonNull(recipientEk, "recipientEk");
        Objects.requireNonNull(plaintext, "plaintext");

        return senderKey.withHandle(handle -> {
            try (ScratchArena scratch = ScratchArena.acquire()) {
                MemorySegment policySeg = writePolicy(scratch, policy);
                SliceArg ekArg = requiredSlice(scratch, recipientEk);
                SliceArg aadArg = slice(scratch, aad);
                MemorySegment outEnv = allocateOutBuffer(scratch);
                SliceArg ptArg = null;
                try {
                    ptArg = slice(scratch, plaintext);
                    int status = (int) ctaiSealPrepared.invokeExact(
                            handle,
                            policySeg,
                            ekArg.ptr(),
                            ekArg.len(),
                            ptArg.ptr(),
                            ptArg.len(),
                            aadArg.ptr(),
                            aadArg.len(),
                            outEnv);
                    checkStatus(status, "ctai_seal_prepared");
                    return copyBuffer(outEnv);
                } catch (Throwable t) {
                    throw rethrowUnchecked(t);
                } finally {
                    if (ptArg != null) {
                        zeroizeSegment(ptArg.ptr());
                    }
                    freeBuffer(outEnv);
                }
            }
        });
    }

    byte[] multiSealPrepared(
            PreparedSigKey senderKey,
            Policy policy,
            List<byte[]> recipientEks,
            RecipientMode mode,
            byte[] plaintext,
            byte[] aad) {
        Objects.requireNonNull(senderKey, "senderKey");
        Objects.requireNonNull(policy, "policy");
        Objects.requireNonNull(recipientEks, "recipientEks");
        Objects.requireNonNull(mode, "mode");
        Objects.requireNonNull(plaintext, "plaintext");
        byte[][] ekSnapshot = recipientEks.toArray(new byte[0][]);
        if (ekSnapshot.length > MAX_RECIPIENTS) {
            int code = CtaiException.ERR_MALFORMED_HEADER;
            throw new CtaiException(code, statusMessage(code), "ctai_multi_seal_prepared");
        }

        return senderKey.withHandle(handle -> {
            try (ScratchArena scratch = ScratchArena.acquire()) {
                MemorySegment policySeg = writePolicy(scratch, policy);
                SliceArg ekSlicesArg = buildRequiredSliceArray(scratch, ekSnapshot, "recipientEks");
                SliceArg aadArg = slice(scratch, aad);
                MemorySegment outEnv = allocateOutBuffer(scratch);
                SliceArg ptArg = null;
                try {
                    ptArg = slice(scratch, plaintext);
                    int status = (int) ctaiMultiSealPrepared.invokeExact(
                            handle,
                            policySeg,
                            ekSlicesArg.ptr(),
                            ekSlicesArg.len(),
                            mode.code(),
                            ptArg.ptr(),
                            ptArg.len(),
                            aadArg.ptr(),
                            aadArg.len(),
                            outEnv);
                    checkStatus(status, "ctai_multi_seal_prepared");
                    return copyBuffer(outEnv);
                } catch (Throwable t) {
                    throw rethrowUnchecked(t);
                } finally {
                    if (ptArg != null) {
                        zeroizeSegment(ptArg.ptr());
                    }
                    freeBuffer(outEnv);
                }
            }
        });
    }

    byte[] signPrepared(
            PreparedSigKey senderKey,
            Policy policy,
            byte[] message,
            byte[] aad,
            boolean detached) {
        Objects.requireNonNull(senderKey, "senderKey");
        Objects.requireNonNull(policy, "policy");
        Objects.requireNonNull(message, "message");

        return senderKey.withHandle(handle -> {
            try (ScratchArena scratch = ScratchArena.acquire()) {
                MemorySegment policySeg = writePolicy(scratch, policy);
                SliceArg aadArg = slice(scratch, aad);
                MemorySegment outEnv = allocateOutBuffer(scratch);
                SliceArg msgArg = null;
                try {
                    msgArg = slice(scratch, message);
                    int status = (int) ctaiSignPrepared.invokeExact(
                            handle,
                            policySeg,
                            msgArg.ptr(),
                            msgArg.len(),
                            aadArg.ptr(),
                            aadArg.len(),
                            (byte) (detached ? 1 : 0),
                            outEnv);
                    checkStatus(status, "ctai_sign_prepared");
                    return copyBuffer(outEnv);
                } catch (Throwable t) {
                    throw rethrowUnchecked(t);
                } finally {
                    if (msgArg != null) {
                        zeroizeSegment(msgArg.ptr());
                    }
                    freeBuffer(outEnv);
                }
            }
        });
    }

    List<BatchOpenResult> openBatchExpanded(
            ExpandedKemKey recipientKey,
            Policy policy,
            byte[] expectedSenderVk,
            List<byte[]> envelopes,
            List<byte[]> aads) {
        Objects.requireNonNull(recipientKey, "recipientKey");
        Objects.requireNonNull(policy, "policy");
        Objects.requireNonNull(envelopes, "envelopes");
        byte[][] envSnapshot = envelopes.toArray(new byte[0][]);
        int count = envSnapshot.length;
        byte[][] aadSnapshot = aads == null ? null : aads.toArray(new byte[0][]);
        if (aadSnapshot != null && aadSnapshot.length != count) {
            throw new IllegalArgumentException(
                    "aads size (" + aadSnapshot.length + ") must match envelopes size (" + count + ")");
        }
        if (count > MAX_BATCH_COUNT) {
            int code = CtaiException.ERR_INVALID_ARGUMENT;
            throw new CtaiException(code, statusMessage(code), "ctai_open_batch_expanded");
        }
        for (int i = 0; i < count; i++) {
            Objects.requireNonNull(envSnapshot[i], "envelopes[" + i + "]");
        }

        return recipientKey.withHandle(handle -> {
            try (Arena arena = Arena.ofConfined()) {
                MemorySegment policySeg = writePolicy(arena, policy);
                SliceArg vkArg = optionalSlice(arena, expectedSenderVk);
                if (count == 0) {
                    try {
                        int globalStatus = (int) ctaiOpenBatchExpanded.invokeExact(
                                handle,
                                policySeg,
                                vkArg.ptr(),
                                vkArg.len(),
                                MemorySegment.NULL,
                                MemorySegment.NULL,
                                0L,
                                MemorySegment.NULL,
                                MemorySegment.NULL);
                        checkStatus(globalStatus, "ctai_open_batch_expanded");
                        return List.of();
                    } catch (Throwable t) {
                        throw rethrowUnchecked(t);
                    }
                }

                SliceArg envSlices = buildDataSliceArray(arena, envSnapshot, "envelopes", false);
                MemorySegment aadSlicesPtr = aadSnapshot == null
                        ? MemorySegment.NULL
                        : buildDataSliceArray(arena, aadSnapshot, "aads", true).ptr();
                long bufStride = CTAI_BUFFER_LAYOUT.byteSize();
                MemorySegment outPlaintexts = arena.allocate(CTAI_BUFFER_LAYOUT, count);
                MemorySegment outStatuses = arena.allocate(ValueLayout.JAVA_INT, count);
                try {
                    int globalStatus = (int) ctaiOpenBatchExpanded.invokeExact(
                            handle,
                            policySeg,
                            vkArg.ptr(),
                            vkArg.len(),
                            envSlices.ptr(),
                            aadSlicesPtr,
                            (long) count,
                            outPlaintexts,
                            outStatuses);
                    checkStatus(globalStatus, "ctai_open_batch_expanded");
                    List<BatchOpenResult> results = new ArrayList<>(count);
                    for (int i = 0; i < count; i++) {
                        int itemStatus = outStatuses.getAtIndex(ValueLayout.JAVA_INT, i);
                        byte[] pt = itemStatus == CtaiException.OK
                                ? copyBuffer(outPlaintexts.asSlice(i * bufStride, bufStride))
                                : null;
                        results.add(new BatchOpenResult(itemStatus, pt));
                    }
                    return List.copyOf(results);
                } catch (Throwable t) {
                    throw rethrowUnchecked(t);
                } finally {
                    for (int i = 0; i < count; i++) {
                        freeBuffer(outPlaintexts.asSlice(i * bufStride, bufStride));
                    }
                }
            }
        });
    }

    int[] verifyBatch(
            Suite suite,
            Policy policy,
            byte[] senderVk,
            List<byte[]> envelopes,
            List<byte[]> detachedMessages,
            List<byte[]> aads) {
        Objects.requireNonNull(suite, "suite");
        Objects.requireNonNull(policy, "policy");
        Objects.requireNonNull(senderVk, "senderVk");
        Objects.requireNonNull(envelopes, "envelopes");
        byte[][] envSnapshot = envelopes.toArray(new byte[0][]);
        int count = envSnapshot.length;
        byte[][] detSnapshot = detachedMessages == null ? null : detachedMessages.toArray(new byte[0][]);
        if (detSnapshot != null && detSnapshot.length != count) {
            throw new IllegalArgumentException(
                    "detachedMessages size (" + detSnapshot.length
                            + ") must match envelopes size (" + count + ")");
        }
        byte[][] aadSnapshot = aads == null ? null : aads.toArray(new byte[0][]);
        if (aadSnapshot != null && aadSnapshot.length != count) {
            throw new IllegalArgumentException(
                    "aads size (" + aadSnapshot.length + ") must match envelopes size (" + count + ")");
        }
        if (count > MAX_BATCH_COUNT) {
            int code = CtaiException.ERR_INVALID_ARGUMENT;
            throw new CtaiException(code, statusMessage(code), "ctai_verify_batch");
        }
        for (int i = 0; i < count; i++) {
            Objects.requireNonNull(envSnapshot[i], "envelopes[" + i + "]");
        }

        try (Arena arena = Arena.ofConfined()) {
            MemorySegment policySeg = writePolicy(arena, policy);
            SliceArg vkArg = requiredSlice(arena, senderVk);
            if (count == 0) {
                try {
                    int globalStatus = (int) ctaiVerifyBatch.invokeExact(
                            suite.id(),
                            policySeg,
                            vkArg.ptr(),
                            vkArg.len(),
                            MemorySegment.NULL,
                            MemorySegment.NULL,
                            MemorySegment.NULL,
                            0L,
                            MemorySegment.NULL);
                    checkStatus(globalStatus, "ctai_verify_batch");
                    return new int[0];
                } catch (Throwable t) {
                    throw rethrowUnchecked(t);
                }
            }

            SliceArg envSlices = buildDataSliceArray(arena, envSnapshot, "envelopes", false);
            MemorySegment detSlicesPtr = detSnapshot == null
                    ? MemorySegment.NULL
                    : buildOptionalSliceArray(arena, detSnapshot).ptr();
            MemorySegment aadSlicesPtr = aadSnapshot == null
                    ? MemorySegment.NULL
                    : buildDataSliceArray(arena, aadSnapshot, "aads", true).ptr();
            MemorySegment outStatuses = arena.allocate(ValueLayout.JAVA_INT, count);
            try {
                int globalStatus = (int) ctaiVerifyBatch.invokeExact(
                        suite.id(),
                        policySeg,
                        vkArg.ptr(),
                        vkArg.len(),
                        envSlices.ptr(),
                        detSlicesPtr,
                        aadSlicesPtr,
                        (long) count,
                        outStatuses);
                checkStatus(globalStatus, "ctai_verify_batch");
                return outStatuses.toArray(ValueLayout.JAVA_INT);
            } catch (Throwable t) {
                throw rethrowUnchecked(t);
            }
        }
    }

    SessionInitiateResult sessionInitiate(Suite suite, Policy policy, byte[] responderEk, byte[] aad) {
        Objects.requireNonNull(suite, "suite");
        Objects.requireNonNull(policy, "policy");
        Objects.requireNonNull(responderEk, "responderEk");

        try (ScratchArena scratch = ScratchArena.acquire()) {
            MemorySegment policySeg = writePolicy(scratch, policy);
            SliceArg ekArg = requiredSlice(scratch, responderEk);
            SliceArg aadArg = slice(scratch, aad);
            MemorySegment outPendingPtr = allocateOutPointer(scratch);
            MemorySegment outClientHello = allocateOutBuffer(scratch);
            MemorySegment pendingHandle = MemorySegment.NULL;
            try {
                int status = (int) ctaiSessionInitiate.invokeExact(
                        suite.id(),
                        policySeg,
                        ekArg.ptr(),
                        ekArg.len(),
                        aadArg.ptr(),
                        aadArg.len(),
                        outPendingPtr,
                        outClientHello);
                checkStatus(status, "ctai_session_initiate");
                pendingHandle = outPendingPtr.get(ValueLayout.ADDRESS, 0L);
                byte[] clientHello = copyBuffer(outClientHello);
                SessionPending pending = new SessionPending(this, pendingHandle);
                pendingHandle = MemorySegment.NULL;
                return new SessionInitiateResult(pending, clientHello);
            } catch (Throwable t) {
                if (pendingHandle != null && pendingHandle.address() != 0L) {
                    try {
                        sessionPendingFree(pendingHandle);
                    } catch (Throwable freeError) {
                        t.addSuppressed(freeError);
                    }
                }
                throw rethrowUnchecked(t);
            } finally {
                freeBuffer(outClientHello);
            }
        }
    }

    SessionAcceptResult sessionAcceptExpanded(
            Suite suite,
            Policy policy,
            ExpandedKemKey responderDk,
            byte[] clientHello,
            byte[] aad) {
        Objects.requireNonNull(suite, "suite");
        Objects.requireNonNull(policy, "policy");
        Objects.requireNonNull(responderDk, "responderDk");
        Objects.requireNonNull(clientHello, "clientHello");

        return responderDk.withHandle(dkHandle -> {
            try (ScratchArena scratch = ScratchArena.acquire()) {
                MemorySegment policySeg = writePolicy(scratch, policy);
                SliceArg chArg = slice(scratch, clientHello);
                SliceArg aadArg = slice(scratch, aad);
                MemorySegment outChanPtr = allocateOutPointer(scratch);
                MemorySegment outServerHello = allocateOutBuffer(scratch);
                MemorySegment chanHandle = MemorySegment.NULL;
                try {
                    int status = (int) ctaiSessionAcceptExpanded.invokeExact(
                            suite.id(),
                            policySeg,
                            dkHandle,
                            chArg.ptr(),
                            chArg.len(),
                            aadArg.ptr(),
                            aadArg.len(),
                            outChanPtr,
                            outServerHello);
                    checkStatus(status, "ctai_session_accept_expanded");
                    chanHandle = outChanPtr.get(ValueLayout.ADDRESS, 0L);
                    byte[] serverHello = copyBuffer(outServerHello);
                    SessionChannel channel = new SessionChannel(this, chanHandle);
                    chanHandle = MemorySegment.NULL;
                    return new SessionAcceptResult(channel, serverHello);
                } catch (Throwable t) {
                    if (chanHandle != null && chanHandle.address() != 0L) {
                        try {
                            sessionChannelFree(chanHandle);
                        } catch (Throwable freeError) {
                            t.addSuppressed(freeError);
                        }
                    }
                    throw rethrowUnchecked(t);
                } finally {
                    freeBuffer(outServerHello);
                }
            }
        });
    }

    SessionChannel sessionFinishInitiator(MemorySegment pendingHandle, byte[] serverHello) {
        try (ScratchArena scratch = ScratchArena.acquire()) {
            SliceArg shArg = slice(scratch, serverHello);
            MemorySegment outChanPtr = allocateOutPointer(scratch);
            MemorySegment chanHandle = MemorySegment.NULL;
            try {
                int status = (int) ctaiSessionFinishInitiator.invokeExact(
                        pendingHandle,
                        shArg.ptr(),
                        shArg.len(),
                        outChanPtr);
                checkStatus(status, "ctai_session_finish_initiator");
                chanHandle = outChanPtr.get(ValueLayout.ADDRESS, 0L);
                SessionChannel channel = new SessionChannel(this, chanHandle);
                chanHandle = MemorySegment.NULL;
                return channel;
            } catch (Throwable t) {
                if (chanHandle != null && chanHandle.address() != 0L) {
                    try {
                        sessionChannelFree(chanHandle);
                    } catch (Throwable freeError) {
                        t.addSuppressed(freeError);
                    }
                }
                throw rethrowUnchecked(t);
            }
        }
    }

    void sessionSetKeyPhaseLimit(MemorySegment channelHandle, long limit) {
        try {
            int status = (int) ctaiSessionSetKeyPhaseLimit.invokeExact(channelHandle, limit);
            checkStatus(status, "ctai_session_set_key_phase_limit");
        } catch (Throwable t) {
            throw rethrowUnchecked(t);
        }
    }

    int sessionFrameWireLen(MemorySegment channelHandle, int plaintextLen) {
        if (plaintextLen < 0) {
            throw new IllegalArgumentException("plaintextLen must be non-negative: " + plaintextLen);
        }
        try (ScratchArena scratch = ScratchArena.acquire()) {
            MemorySegment outLenSeg = scratch.allocate(SIZE_T_LAYOUT);
            writeSizeT(outLenSeg, 0L, 0L);
            try {
                int status = (int) ctaiSessionFrameWireLen.invokeExact(
                        channelHandle,
                        (long) plaintextLen,
                        outLenSeg);
                checkStatus(status, "ctai_session_frame_wire_len");
                return Math.toIntExact(readSizeT(outLenSeg, 0L));
            } catch (Throwable t) {
                throw rethrowUnchecked(t);
            }
        }
    }

    int sessionSealFrameInto(
            MemorySegment channelHandle,
            byte[] plaintext,
            byte[] outBuf,
            int outOffset,
            int outLen) {
        try (ScratchArena scratch = ScratchArena.acquire()) {
            MemorySegment outWrittenSeg = scratch.allocate(SIZE_T_LAYOUT);
            writeSizeT(outWrittenSeg, 0L, 0L);
            SliceArg ptArg = null;
            MemorySegment outSeg = null;
            try {
                ptArg = slice(scratch, plaintext);
                outSeg = outLen == 0 ? MemorySegment.NULL : scratch.allocate(outLen, 1L);
                MethodHandle sealHandle = plaintext.length <= CRITICAL_FAST_PATH_MAX_BYTES
                        ? ctaiSessionSealFrameIntoCritical
                        : ctaiSessionSealFrameInto;
                int status = (int) sealHandle.invokeExact(
                        channelHandle,
                        ptArg.ptr(),
                        ptArg.len(),
                        outSeg,
                        (long) outLen,
                        outWrittenSeg);
                long written = readSizeT(outWrittenSeg, 0L);
                checkChunkIntoStatus(status, "ctai_session_seal_frame_into", written, outLen);
                int n = Math.toIntExact(written);
                if (n > 0) {
                    MemorySegment.copy(outSeg, ValueLayout.JAVA_BYTE, 0L, outBuf, outOffset, n);
                }
                return n;
            } catch (Throwable t) {
                throw rethrowUnchecked(t);
            } finally {
                if (ptArg != null) {
                    zeroizeSegment(ptArg.ptr());
                }
                zeroizeSegment(outSeg);
            }
        }
    }

    int sessionOpenFrameInto(
            MemorySegment channelHandle,
            byte[] frame,
            byte[] outBuf,
            int outOffset,
            int outLen) {
        try (ScratchArena scratch = ScratchArena.acquire()) {
            MemorySegment outWrittenSeg = scratch.allocate(SIZE_T_LAYOUT);
            writeSizeT(outWrittenSeg, 0L, 0L);
            SliceArg frameArg = null;
            MemorySegment outSeg = null;
            try {
                frameArg = slice(scratch, frame);
                outSeg = outLen == 0 ? MemorySegment.NULL : scratch.allocate(outLen, 1L);
                MethodHandle openHandle = frame.length <= CRITICAL_FAST_PATH_MAX_BYTES
                        ? ctaiSessionOpenFrameIntoCritical
                        : ctaiSessionOpenFrameInto;
                int status = (int) openHandle.invokeExact(
                        channelHandle,
                        frameArg.ptr(),
                        frameArg.len(),
                        outSeg,
                        (long) outLen,
                        outWrittenSeg);
                long written = readSizeT(outWrittenSeg, 0L);
                checkChunkIntoStatus(status, "ctai_session_open_frame_into", written, outLen);
                int n = Math.toIntExact(written);
                if (n > 0) {
                    MemorySegment.copy(outSeg, ValueLayout.JAVA_BYTE, 0L, outBuf, outOffset, n);
                }
                return n;
            } catch (Throwable t) {
                throw rethrowUnchecked(t);
            } finally {
                zeroizeSegment(outSeg);
            }
        }
    }

    byte[] sessionOpenFrame(MemorySegment channelHandle, byte[] frame) {
        try (ScratchArena scratch = ScratchArena.acquire()) {
            MemorySegment outWrittenSeg = scratch.allocate(SIZE_T_LAYOUT);
            writeSizeT(outWrittenSeg, 0L, 0L);
            SliceArg frameArg = null;
            MemorySegment outSeg = null;
            try {
                frameArg = slice(scratch, frame);
                if (frame.length <= OPEN_FRAME_SCRATCH_FAST_LIMIT) {
                    outSeg = frame.length == 0 ? MemorySegment.NULL : scratch.allocate(frame.length, 1L);
                    int status = (int) ctaiSessionOpenFrameIntoCritical.invokeExact(
                            channelHandle,
                            frameArg.ptr(),
                            frameArg.len(),
                            outSeg,
                            (long) frame.length,
                            outWrittenSeg);
                    checkStatus(status, "ctai_session_open_frame_into");
                    int n = Math.toIntExact(readSizeT(outWrittenSeg, 0L));
                    if (n == 0) {
                        return new byte[0];
                    }
                    byte[] result = new byte[n];
                    MemorySegment.copy(outSeg, ValueLayout.JAVA_BYTE, 0L, result, 0, n);
                    return result;
                }

                // For large frames (> 32 KiB), probe exact plaintext length before allocating off-heap output
                // so malformed or oversized frames fail cleanly without a large temporary allocation.
                // Header-only probe with out_cap == 0 is O(1) and safe on the critical downcall path.
                int probeStatus = (int) ctaiSessionOpenFrameIntoCritical.invokeExact(
                        channelHandle,
                        frameArg.ptr(),
                        frameArg.len(),
                        MemorySegment.NULL,
                        0L,
                        outWrittenSeg);
                if (probeStatus == CtaiException.OK) {
                    return new byte[0];
                }
                if (probeStatus != CtaiException.ERR_BUFFER_TOO_SMALL) {
                    checkStatus(probeStatus, "ctai_session_open_frame_into");
                }
                long required = readSizeT(outWrittenSeg, 0L);
                int requiredInt = Math.toIntExact(required);
                outSeg = requiredInt == 0 ? MemorySegment.NULL : scratch.allocate(requiredInt, 1L);
                writeSizeT(outWrittenSeg, 0L, 0L);
                MethodHandle largeOpenHandle = frame.length <= CRITICAL_FAST_PATH_MAX_BYTES
                        ? ctaiSessionOpenFrameIntoCritical
                        : ctaiSessionOpenFrameInto;
                int status = (int) largeOpenHandle.invokeExact(
                        channelHandle,
                        frameArg.ptr(),
                        frameArg.len(),
                        outSeg,
                        required,
                        outWrittenSeg);
                checkStatus(status, "ctai_session_open_frame_into");
                int n = Math.toIntExact(readSizeT(outWrittenSeg, 0L));
                if (n == 0) {
                    return new byte[0];
                }
                byte[] result = new byte[n];
                MemorySegment.copy(outSeg, ValueLayout.JAVA_BYTE, 0L, result, 0, n);
                return result;
            } catch (Throwable t) {
                throw rethrowUnchecked(t);
            } finally {
                zeroizeSegment(outSeg);
            }
        }
    }

    SessionRekeyResult sessionInitiatePqRekey(MemorySegment channelHandle, Policy policy, byte[] peerEk) {
        try (ScratchArena scratch = ScratchArena.acquire()) {
            MemorySegment policySeg = writePolicy(scratch, policy);
            SliceArg ekArg = requiredSlice(scratch, peerEk);
            MemorySegment outPendingPtr = allocateOutPointer(scratch);
            MemorySegment outRekeyWire = allocateOutBuffer(scratch);
            MemorySegment pendingRekeyHandle = MemorySegment.NULL;
            try {
                int status = (int) ctaiSessionInitiatePqRekey.invokeExact(
                        channelHandle,
                        policySeg,
                        ekArg.ptr(),
                        ekArg.len(),
                        outPendingPtr,
                        outRekeyWire);
                checkStatus(status, "ctai_session_initiate_pq_rekey");
                pendingRekeyHandle = outPendingPtr.get(ValueLayout.ADDRESS, 0L);
                byte[] rekeyWire = copyBuffer(outRekeyWire);
                SessionPendingRekey pendingRekey = new SessionPendingRekey(this, pendingRekeyHandle);
                pendingRekeyHandle = MemorySegment.NULL;
                return new SessionRekeyResult(pendingRekey, rekeyWire);
            } catch (Throwable t) {
                if (pendingRekeyHandle != null && pendingRekeyHandle.address() != 0L) {
                    try {
                        sessionPendingRekeyFree(pendingRekeyHandle);
                    } catch (Throwable freeError) {
                        t.addSuppressed(freeError);
                    }
                }
                throw rethrowUnchecked(t);
            } finally {
                freeBuffer(outRekeyWire);
            }
        }
    }

    void sessionApplyPqRekeyExpanded(
            MemorySegment channelHandle,
            Policy policy,
            ExpandedKemKey ownDk,
            byte[] rekeyWire) {
        ownDk.withHandle(dkHandle -> {
            try (ScratchArena scratch = ScratchArena.acquire()) {
                MemorySegment policySeg = writePolicy(scratch, policy);
                SliceArg wireArg = slice(scratch, rekeyWire);
                try {
                    int status = (int) ctaiSessionApplyPqRekeyExpanded.invokeExact(
                            channelHandle,
                            policySeg,
                            dkHandle,
                            wireArg.ptr(),
                            wireArg.len());
                    checkStatus(status, "ctai_session_apply_pq_rekey_expanded");
                    return null;
                } catch (Throwable t) {
                    throw rethrowUnchecked(t);
                }
            }
        });
    }

    void sessionActivatePqRekey(MemorySegment channelHandle, MemorySegment pendingRekeyHandle) {
        try {
            int status = (int) ctaiSessionActivatePqRekey.invokeExact(channelHandle, pendingRekeyHandle);
            checkStatus(status, "ctai_session_activate_pq_rekey");
        } catch (Throwable t) {
            throw rethrowUnchecked(t);
        }
    }

    void sessionCancelPendingPqRekey(MemorySegment channelHandle) {
        try {
            int status = (int) ctaiSessionCancelPendingPqRekey.invokeExact(channelHandle);
            checkStatus(status, "ctai_session_cancel_pending_pq_rekey");
        } catch (Throwable t) {
            throw rethrowUnchecked(t);
        }
    }

    SessionInfo sessionInfo(MemorySegment channelHandle) {
        try (ScratchArena scratch = ScratchArena.acquire()) {
            MemorySegment outSuiteId = scratch.allocate(ValueLayout.JAVA_SHORT);
            MemorySegment outPqRekeyEpoch = scratch.allocate(ValueLayout.JAVA_INT);
            MemorySegment outTxPhaseGen = scratch.allocate(ValueLayout.JAVA_LONG);
            MemorySegment outRxPhaseGen = scratch.allocate(ValueLayout.JAVA_LONG);
            outSuiteId.set(ValueLayout.JAVA_SHORT, 0L, (short) 0);
            outPqRekeyEpoch.set(ValueLayout.JAVA_INT, 0L, 0);
            outTxPhaseGen.set(ValueLayout.JAVA_LONG, 0L, 0L);
            outRxPhaseGen.set(ValueLayout.JAVA_LONG, 0L, 0L);
            try {
                int status = (int) ctaiSessionInfo.invokeExact(
                        channelHandle,
                        outSuiteId,
                        outPqRekeyEpoch,
                        outTxPhaseGen,
                        outRxPhaseGen);
                checkStatus(status, "ctai_session_info");
                int suiteId = Short.toUnsignedInt(outSuiteId.get(ValueLayout.JAVA_SHORT, 0L));
                long pqRekeyEpoch = Integer.toUnsignedLong(outPqRekeyEpoch.get(ValueLayout.JAVA_INT, 0L));
                long txPhaseGen = outTxPhaseGen.get(ValueLayout.JAVA_LONG, 0L);
                long rxPhaseGen = outRxPhaseGen.get(ValueLayout.JAVA_LONG, 0L);
                return new SessionInfo(suiteId, pqRekeyEpoch, txPhaseGen, rxPhaseGen);
            } catch (Throwable t) {
                throw rethrowUnchecked(t);
            }
        }
    }

    void sessionPendingFree(MemorySegment handle) {
        if (handle == null || handle.address() == 0L) {
            return;
        }
        try {
            ctaiSessionPendingFree.invokeExact(handle);
        } catch (Throwable t) {
            throw rethrowUnchecked(t);
        }
    }

    void sessionChannelFree(MemorySegment handle) {
        if (handle == null || handle.address() == 0L) {
            return;
        }
        try {
            ctaiSessionChannelFree.invokeExact(handle);
        } catch (Throwable t) {
            throw rethrowUnchecked(t);
        }
    }

    void sessionPendingRekeyFree(MemorySegment handle) {
        if (handle == null || handle.address() == 0L) {
            return;
        }
        try {
            ctaiSessionPendingRekeyFree.invokeExact(handle);
        } catch (Throwable t) {
            throw rethrowUnchecked(t);
        }
    }

    MerkleBatch merkleSignBatchPrepared(
            Suite suite,
            Policy policy,
            PreparedSigKey signerKey,
            List<byte[]> messages,
            byte[] aad) {
        Objects.requireNonNull(suite, "suite");
        Objects.requireNonNull(policy, "policy");
        Objects.requireNonNull(signerKey, "signerKey");
        Objects.requireNonNull(messages, "messages");

        byte[][] msgSnapshot = messages.toArray(new byte[0][]);
        int count = msgSnapshot.length;
        if (count == 0 || count > MAX_MERKLE_BATCH_LEAVES) {
            int code = CtaiException.ERR_INVALID_ARGUMENT;
            throw new CtaiException(code, statusMessage(code), "ctai_merkle_sign_batch_prepared");
        }
        long aggregateBytes = 0L;
        for (int i = 0; i < count; i++) {
            byte[] msg = Objects.requireNonNull(msgSnapshot[i], "messages[" + i + "]");
            aggregateBytes += msg.length;
            if (aggregateBytes > MAX_MERKLE_AGGREGATE_BYTES) {
                int code = CtaiException.ERR_INVALID_ARGUMENT;
                throw new CtaiException(code, statusMessage(code), "ctai_merkle_sign_batch_prepared");
            }
        }

        return signerKey.withHandle(keyHandle -> {
            try (ScratchArena scratch = ScratchArena.acquire()) {
                MemorySegment policySeg = writePolicy(scratch, policy);
                SliceArg msgSlices = buildDataSliceArray(scratch, msgSnapshot, "messages", false);
                SliceArg aadArg = slice(scratch, aad);
                MemorySegment outBatchPtr = allocateOutPointer(scratch);
                MemorySegment batchHandle = MemorySegment.NULL;
                try {
                    int status = (int) ctaiMerkleSignBatchPrepared.invokeExact(
                            suite.id(),
                            policySeg,
                            keyHandle,
                            msgSlices.ptr(),
                            msgSlices.len(),
                            aadArg.ptr(),
                            aadArg.len(),
                            outBatchPtr);
                    checkStatus(status, "ctai_merkle_sign_batch_prepared");
                    batchHandle = outBatchPtr.get(ValueLayout.ADDRESS, 0L);
                    MerkleBatch batch = new MerkleBatch(this, batchHandle);
                    batchHandle = MemorySegment.NULL;
                    return batch;
                } catch (Throwable t) {
                    if (batchHandle != null && batchHandle.address() != 0L) {
                        try {
                            merkleBatchFree(batchHandle);
                        } catch (Throwable freeError) {
                            t.addSuppressed(freeError);
                        }
                    }
                    throw rethrowUnchecked(t);
                }
            }
        });
    }

    byte[] merkleBatchHeader(MemorySegment batchHandle) {
        try (ScratchArena scratch = ScratchArena.acquire()) {
            MemorySegment outHeader = allocateOutBuffer(scratch);
            try {
                int status = (int) ctaiMerkleBatchHeader.invokeExact(batchHandle, outHeader);
                checkStatus(status, "ctai_merkle_batch_header");
                return copyBuffer(outHeader);
            } catch (Throwable t) {
                throw rethrowUnchecked(t);
            } finally {
                freeBuffer(outHeader);
            }
        }
    }

    int merkleBatchLeafCount(MemorySegment batchHandle) {
        try (ScratchArena scratch = ScratchArena.acquire()) {
            MemorySegment outCountSeg = scratch.allocate(SIZE_T_LAYOUT);
            writeSizeT(outCountSeg, 0L, 0L);
            try {
                int status = (int) ctaiMerkleBatchLeafCount.invokeExact(batchHandle, outCountSeg);
                checkStatus(status, "ctai_merkle_batch_leaf_count");
                return Math.toIntExact(readSizeT(outCountSeg, 0L));
            } catch (Throwable t) {
                throw rethrowUnchecked(t);
            }
        }
    }

    byte[] merkleBatchExtractProof(MemorySegment batchHandle, int leafIndex) {
        if (leafIndex < 0) {
            int code = CtaiException.ERR_INVALID_ARGUMENT;
            throw new CtaiException(code, statusMessage(code), "ctai_merkle_batch_extract_proof");
        }
        try (ScratchArena scratch = ScratchArena.acquire()) {
            MemorySegment outProof = allocateOutBuffer(scratch);
            try {
                int status = (int) ctaiMerkleBatchExtractProof.invokeExact(
                        batchHandle,
                        (long) leafIndex,
                        outProof);
                checkStatus(status, "ctai_merkle_batch_extract_proof");
                return copyBuffer(outProof);
            } catch (Throwable t) {
                throw rethrowUnchecked(t);
            } finally {
                freeBuffer(outProof);
            }
        }
    }

    VerifiedMerkleRoot merkleVerifyHeader(
            Suite suite,
            Policy policy,
            byte[] senderVk,
            byte[] headerWire,
            byte[] aad) {
        Objects.requireNonNull(suite, "suite");
        Objects.requireNonNull(policy, "policy");
        Objects.requireNonNull(senderVk, "senderVk");
        Objects.requireNonNull(headerWire, "headerWire");

        try (ScratchArena scratch = ScratchArena.acquire()) {
            MemorySegment policySeg = writePolicy(scratch, policy);
            SliceArg vkArg = requiredSlice(scratch, senderVk);
            SliceArg hdrArg = slice(scratch, headerWire);
            SliceArg aadArg = slice(scratch, aad);
            MemorySegment outRootPtr = allocateOutPointer(scratch);
            MemorySegment rootHandle = MemorySegment.NULL;
            try {
                int status = (int) ctaiMerkleVerifyHeader.invokeExact(
                        suite.id(),
                        policySeg,
                        vkArg.ptr(),
                        vkArg.len(),
                        hdrArg.ptr(),
                        hdrArg.len(),
                        aadArg.ptr(),
                        aadArg.len(),
                        outRootPtr);
                checkStatus(status, "ctai_merkle_verify_header");
                rootHandle = outRootPtr.get(ValueLayout.ADDRESS, 0L);
                VerifiedMerkleRoot root = new VerifiedMerkleRoot(this, rootHandle);
                rootHandle = MemorySegment.NULL;
                return root;
            } catch (Throwable t) {
                if (rootHandle != null && rootHandle.address() != 0L) {
                    try {
                        merkleVerifiedRootFree(rootHandle);
                    } catch (Throwable freeError) {
                        t.addSuppressed(freeError);
                    }
                }
                throw rethrowUnchecked(t);
            }
        }
    }

    void merkleVerifyItemProof(MemorySegment verifiedRootHandle, byte[] message, byte[] proofWire) {
        try (ScratchArena scratch = ScratchArena.acquire()) {
            SliceArg msgArg = slice(scratch, message);
            SliceArg proofArg = slice(scratch, proofWire);
            try {
                MethodHandle verifyHandle = (message.length <= CRITICAL_FAST_PATH_MAX_BYTES
                        && proofWire.length <= CRITICAL_FAST_PATH_MAX_BYTES)
                        ? ctaiMerkleVerifyItemProofCritical
                        : ctaiMerkleVerifyItemProof;
                int status = (int) verifyHandle.invokeExact(
                        verifiedRootHandle,
                        msgArg.ptr(),
                        msgArg.len(),
                        proofArg.ptr(),
                        proofArg.len());
                checkStatus(status, "ctai_merkle_verify_item_proof");
            } catch (Throwable t) {
                throw rethrowUnchecked(t);
            }
        }
    }

    void merkleBatchFree(MemorySegment handle) {
        if (handle == null || handle.address() == 0L) {
            return;
        }
        try {
            ctaiMerkleBatchFree.invokeExact(handle);
        } catch (Throwable t) {
            throw rethrowUnchecked(t);
        }
    }

    void merkleVerifiedRootFree(MemorySegment handle) {
        if (handle == null || handle.address() == 0L) {
            return;
        }
        try {
            ctaiMerkleVerifiedRootFree.invokeExact(handle);
        } catch (Throwable t) {
            throw rethrowUnchecked(t);
        }
    }

    byte[] contextEncodeCanonical(int schemaKind, int schemaVersion, Map<String, byte[]> entries) {
        Objects.requireNonNull(entries, "entries");
        if (schemaKind < 0 || schemaKind > 0xFFFF || schemaVersion < 0 || schemaVersion > 0xFFFF) {
            int code = CtaiException.ERR_INVALID_ARGUMENT;
            throw new CtaiException(code, statusMessage(code), "ctai_context_encode_canonical");
        }
        List<Map.Entry<String, byte[]>> snapshot = new ArrayList<>(entries.size());
        for (Map.Entry<String, byte[]> entry : entries.entrySet()) {
            Objects.requireNonNull(entry, "entries element");
            String key = Objects.requireNonNull(entry.getKey(), "entries key");
            byte[] val = Objects.requireNonNull(entry.getValue(), "entries[" + key + "]");
            snapshot.add(Map.entry(key, val));
        }
        int count = snapshot.size();
        if (count > 0xFFFF) {
            int code = CtaiException.ERR_INVALID_ARGUMENT;
            throw new CtaiException(code, statusMessage(code), "ctai_context_encode_canonical");
        }

        try (ScratchArena scratch = ScratchArena.acquire()) {
            MemorySegment outAad = allocateOutBuffer(scratch);
            MemorySegment entriesSeg;
            if (count == 0) {
                entriesSeg = MemorySegment.NULL;
            } else {
                long stride = CTAI_CONTEXT_ENTRY_LAYOUT.byteSize();
                entriesSeg = scratch.allocate(CTAI_CONTEXT_ENTRY_LAYOUT, count);
                for (int i = 0; i < count; i++) {
                    Map.Entry<String, byte[]> entry = snapshot.get(i);
                    byte[] keyBytes = entry.getKey().getBytes(StandardCharsets.UTF_8);
                    byte[] valBytes = entry.getValue();
                    SliceArg keyArg = requiredSlice(scratch, keyBytes);
                    SliceArg valArg = requiredSlice(scratch, valBytes);
                    long offset = i * stride;
                    CTX_ENTRY_KEY_VH.set(entriesSeg, offset, keyArg.ptr());
                    writeSizeT(CTX_ENTRY_KEY_LEN_VH, entriesSeg, offset, keyArg.len());
                    CTX_ENTRY_VAL_VH.set(entriesSeg, offset, valArg.ptr());
                    writeSizeT(CTX_ENTRY_VAL_LEN_VH, entriesSeg, offset, valArg.len());
                }
            }
            try {
                int status = (int) ctaiContextEncodeCanonical.invokeExact(
                        (char) schemaKind,
                        (char) schemaVersion,
                        entriesSeg,
                        (long) count,
                        outAad);
                checkStatus(status, "ctai_context_encode_canonical");
                return copyBuffer(outAad);
            } catch (Throwable t) {
                throw rethrowUnchecked(t);
            } finally {
                freeBuffer(outAad);
            }
        }
    }

    byte[] sealAuthenticatedObjectPrepared(
            Suite suite,
            Policy policy,
            byte[] recipientEk,
            PreparedSigKey senderKey,
            byte[] plaintext,
            byte[] canonicalCtxAad) {
        Objects.requireNonNull(suite, "suite");
        Objects.requireNonNull(policy, "policy");
        Objects.requireNonNull(recipientEk, "recipientEk");
        Objects.requireNonNull(senderKey, "senderKey");
        Objects.requireNonNull(plaintext, "plaintext");
        Objects.requireNonNull(canonicalCtxAad, "canonicalCtxAad");

        return senderKey.withHandle(keyHandle -> {
            try (ScratchArena scratch = ScratchArena.acquire()) {
                MemorySegment policySeg = writePolicy(scratch, policy);
                SliceArg ekArg = requiredSlice(scratch, recipientEk);
                SliceArg aadArg = requiredSlice(scratch, canonicalCtxAad);
                MemorySegment outEnv = allocateOutBuffer(scratch);
                SliceArg ptArg = null;
                try {
                    ptArg = slice(scratch, plaintext);
                    int status = (int) ctaiSealAuthenticatedObjectPrepared.invokeExact(
                            suite.id(),
                            policySeg,
                            ekArg.ptr(),
                            ekArg.len(),
                            keyHandle,
                            ptArg.ptr(),
                            ptArg.len(),
                            aadArg.ptr(),
                            aadArg.len(),
                            outEnv);
                    checkStatus(status, "ctai_seal_authenticated_object_prepared");
                    return copyBuffer(outEnv);
                } catch (Throwable t) {
                    throw rethrowUnchecked(t);
                } finally {
                    if (ptArg != null) {
                        zeroizeSegment(ptArg.ptr());
                    }
                    freeBuffer(outEnv);
                }
            }
        });
    }

    byte[] openAuthenticatedObjectExpanded(
            Suite suite,
            Policy policy,
            ExpandedKemKey recipientDk,
            byte[] expectedSenderVk,
            byte[] envelope,
            byte[] canonicalCtxAad) {
        Objects.requireNonNull(suite, "suite");
        Objects.requireNonNull(policy, "policy");
        Objects.requireNonNull(recipientDk, "recipientDk");
        Objects.requireNonNull(expectedSenderVk, "expectedSenderVk");
        Objects.requireNonNull(envelope, "envelope");
        Objects.requireNonNull(canonicalCtxAad, "canonicalCtxAad");

        return recipientDk.withHandle(dkHandle -> {
            try (ScratchArena scratch = ScratchArena.acquire()) {
                MemorySegment policySeg = writePolicy(scratch, policy);
                SliceArg vkArg = requiredSlice(scratch, expectedSenderVk);
                SliceArg envArg = slice(scratch, envelope);
                SliceArg aadArg = requiredSlice(scratch, canonicalCtxAad);
                MemorySegment outPt = allocateOutBuffer(scratch);
                try {
                    int status = (int) ctaiOpenAuthenticatedObjectExpanded.invokeExact(
                            suite.id(),
                            policySeg,
                            dkHandle,
                            vkArg.ptr(),
                            vkArg.len(),
                            envArg.ptr(),
                            envArg.len(),
                            aadArg.ptr(),
                            aadArg.len(),
                            outPt);
                    checkStatus(status, "ctai_open_authenticated_object_expanded");
                    return copyBuffer(outPt);
                } catch (Throwable t) {
                    throw rethrowUnchecked(t);
                } finally {
                    freeBuffer(outPt);
                }
            }
        });
    }

    OpenedAuthenticatedObject openAuthenticatedObjectExpandedWithReceipt(
            Suite suite,
            Policy policy,
            ExpandedKemKey recipientDk,
            byte[] expectedSenderVk,
            byte[] envelope,
            byte[] canonicalCtxAad) {
        Objects.requireNonNull(suite, "suite");
        Objects.requireNonNull(policy, "policy");
        Objects.requireNonNull(recipientDk, "recipientDk");
        Objects.requireNonNull(expectedSenderVk, "expectedSenderVk");
        Objects.requireNonNull(envelope, "envelope");
        Objects.requireNonNull(canonicalCtxAad, "canonicalCtxAad");

        return recipientDk.withHandle(dkHandle -> {
            try (ScratchArena scratch = ScratchArena.acquire()) {
                MemorySegment policySeg = writePolicy(scratch, policy);
                SliceArg vkArg = requiredSlice(scratch, expectedSenderVk);
                SliceArg envArg = slice(scratch, envelope);
                SliceArg aadArg = requiredSlice(scratch, canonicalCtxAad);
                MemorySegment outPt = allocateOutBuffer(scratch);
                MemorySegment outReceipt = allocateOutBuffer(scratch);
                try {
                    int status = (int) ctaiOpenAuthenticatedObjectExpandedWithReceipt.invokeExact(
                            suite.id(),
                            policySeg,
                            dkHandle,
                            vkArg.ptr(),
                            vkArg.len(),
                            envArg.ptr(),
                            envArg.len(),
                            aadArg.ptr(),
                            aadArg.len(),
                            outPt,
                            outReceipt);
                    checkStatus(status, "ctai_open_authenticated_object_expanded_with_receipt");
                    byte[] plaintext = copyBuffer(outPt);
                    byte[] receipt = copyBuffer(outReceipt);
                    return new OpenedAuthenticatedObject(plaintext, receipt);
                } catch (Throwable t) {
                    throw rethrowUnchecked(t);
                } finally {
                    try {
                        freeBuffer(outPt);
                    } finally {
                        freeBuffer(outReceipt);
                    }
                }
            }
        });
    }

    void verifySteReceipt(
            Suite suite,
            Policy policy,
            byte[] senderVk,
            byte[] plaintext,
            byte[] canonicalCtxAad,
            byte[] receipt) {
        Objects.requireNonNull(suite, "suite");
        Objects.requireNonNull(policy, "policy");
        Objects.requireNonNull(senderVk, "senderVk");
        Objects.requireNonNull(plaintext, "plaintext");
        Objects.requireNonNull(canonicalCtxAad, "canonicalCtxAad");
        Objects.requireNonNull(receipt, "receipt");

        try (ScratchArena scratch = ScratchArena.acquire()) {
            MemorySegment policySeg = writePolicy(scratch, policy);
            SliceArg vkArg = requiredSlice(scratch, senderVk);
            SliceArg aadArg = requiredSlice(scratch, canonicalCtxAad);
            SliceArg rcptArg = requiredSlice(scratch, receipt);
            SliceArg ptArg = null;
            try {
                ptArg = slice(scratch, plaintext);
                int status = (int) ctaiVerifySteReceipt.invokeExact(
                        suite.id(),
                        policySeg,
                        vkArg.ptr(),
                        vkArg.len(),
                        ptArg.ptr(),
                        ptArg.len(),
                        aadArg.ptr(),
                        aadArg.len(),
                        rcptArg.ptr(),
                        rcptArg.len());
                checkStatus(status, "ctai_verify_ste_receipt");
            } catch (Throwable t) {
                throw rethrowUnchecked(t);
            } finally {
                if (ptArg != null) {
                    zeroizeSegment(ptArg.ptr());
                }
            }
        }
    }

    AtomicStreamOpener atomicStreamOpenerNewExpanded(
            Suite suite,
            Policy policy,
            ExpandedKemKey recipientDk,
            byte[] canonicalCtxAad,
            long maxOutputBytes) {
        Objects.requireNonNull(suite, "suite");
        Objects.requireNonNull(policy, "policy");
        Objects.requireNonNull(recipientDk, "recipientDk");
        Objects.requireNonNull(canonicalCtxAad, "canonicalCtxAad");
        if (maxOutputBytes < 0L) {
            throw new IllegalArgumentException("maxOutputBytes must be non-negative: " + maxOutputBytes);
        }
        long clampedMaxOutputBytes = (!SIZE_T_IS_64 && maxOutputBytes > 0xFFFF_FFFFL)
                ? 0xFFFF_FFFFL
                : maxOutputBytes;

        return recipientDk.withHandle(dkHandle -> {
            try (ScratchArena scratch = ScratchArena.acquire()) {
                MemorySegment policySeg = writePolicy(scratch, policy);
                SliceArg aadArg = requiredSlice(scratch, canonicalCtxAad);
                MemorySegment outPtr = allocateOutPointer(scratch);
                MemorySegment openerHandle = MemorySegment.NULL;
                try {
                    int status = (int) ctaiAtomicStreamOpenerNewExpanded.invokeExact(
                            suite.id(),
                            policySeg,
                            dkHandle,
                            aadArg.ptr(),
                            aadArg.len(),
                            clampedMaxOutputBytes,
                            outPtr);
                    checkStatus(status, "ctai_atomic_stream_opener_new_expanded");
                    openerHandle = outPtr.get(ValueLayout.ADDRESS, 0L);
                    AtomicStreamOpener opener = new AtomicStreamOpener(this, openerHandle);
                    openerHandle = MemorySegment.NULL;
                    return opener;
                } catch (Throwable t) {
                    if (openerHandle != null && openerHandle.address() != 0L) {
                        try {
                            atomicStreamOpenerFree(openerHandle);
                        } catch (Throwable freeError) {
                            t.addSuppressed(freeError);
                        }
                    }
                    throw rethrowUnchecked(t);
                }
            }
        });
    }

    boolean atomicStreamPushChunk(MemorySegment openerHandle, byte[] chunk) {
        try (ScratchArena scratch = ScratchArena.acquire()) {
            SliceArg chunkArg = slice(scratch, chunk);
            MemorySegment outIsFinalSeg = scratch.allocate(ValueLayout.JAVA_BYTE);
            outIsFinalSeg.set(ValueLayout.JAVA_BYTE, 0L, (byte) 0);
            try {
                int status = (int) ctaiAtomicStreamPushChunk.invokeExact(
                        openerHandle,
                        chunkArg.ptr(),
                        chunkArg.len(),
                        outIsFinalSeg);
                checkStatus(status, "ctai_atomic_stream_push_chunk");
                return outIsFinalSeg.get(ValueLayout.JAVA_BYTE, 0L) != 0;
            } catch (Throwable t) {
                throw rethrowUnchecked(t);
            }
        }
    }

    byte[] atomicStreamFinishAndCommit(MemorySegment openerHandle) {
        try (ScratchArena scratch = ScratchArena.acquire()) {
            MemorySegment outPt = allocateOutBuffer(scratch);
            try {
                int status = (int) ctaiAtomicStreamFinishAndCommit.invokeExact(openerHandle, outPt);
                checkStatus(status, "ctai_atomic_stream_finish_and_commit");
                return copyBuffer(outPt);
            } catch (Throwable t) {
                throw rethrowUnchecked(t);
            } finally {
                freeBuffer(outPt);
            }
        }
    }

    void atomicStreamOpenerFree(MemorySegment handle) {
        if (handle == null || handle.address() == 0L) {
            return;
        }
        try {
            ctaiAtomicStreamOpenerFree.invokeExact(handle);
        } catch (Throwable t) {
            throw rethrowUnchecked(t);
        }
    }

    byte[] verifyFaultHardened(
            Suite suite,
            Policy policy,
            byte[] senderVk,
            byte[] envelope,
            byte[] detachedPayload,
            byte[] aad) {
        Objects.requireNonNull(suite, "suite");
        Objects.requireNonNull(policy, "policy");
        Objects.requireNonNull(senderVk, "senderVk");
        Objects.requireNonNull(envelope, "envelope");

        try (ScratchArena scratch = ScratchArena.acquire()) {
            MemorySegment policySeg = writePolicy(scratch, policy);
            SliceArg vkArg = requiredSlice(scratch, senderVk);
            SliceArg envArg = slice(scratch, envelope);
            SliceArg detachedArg = optionalSlice(scratch, detachedPayload);
            SliceArg aadArg = slice(scratch, aad);
            MemorySegment outPayload = allocateOutBuffer(scratch);
            try {
                int status = (int) ctaiVerifyFaultHardened.invokeExact(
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
                        outPayload);
                checkStatus(status, "ctai_verify_fault_hardened");
                return copyBuffer(outPayload);
            } catch (Throwable t) {
                throw rethrowUnchecked(t);
            } finally {
                freeBuffer(outPayload);
            }
        }
    }

    private void checkStatus(int status, String operation) {
        if (status != CtaiException.OK) {
            throw new CtaiException(status, statusMessage(status), operation);
        }
    }

    private void checkChunkIntoStatus(int status, String operation, long outLen, int outCap) {
        if (status == CtaiException.OK) {
            return;
        }
        if (status == CtaiException.ERR_BUFFER_TOO_SMALL) {
            throw new CtaiException(
                    status,
                    statusMessage(status),
                    operation + " (required=" + outLen + ", capacity=" + outCap + ")",
                    outLen);
        }
        throw new CtaiException(status, statusMessage(status), operation);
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

    private static MemorySegment allocateOutBuffer(SegmentAllocator allocator) {
        MemorySegment buf = allocator.allocate(CTAI_BUFFER_LAYOUT);
        buf.fill((byte) 0);
        return buf;
    }

    private static MemorySegment allocateOutPointer(SegmentAllocator allocator) {
        MemorySegment ptr = allocator.allocate(ValueLayout.ADDRESS);
        ptr.set(ValueLayout.ADDRESS, 0L, MemorySegment.NULL);
        return ptr;
    }

    private static byte[] copyBuffer(MemorySegment outBuf) {
        long len = readSizeT(BUF_LEN_VH, outBuf, 0L);
        if (len == 0L) {
            return new byte[0];
        }
        MemorySegment ptr = (MemorySegment) BUF_PTR_VH.get(outBuf, 0L);
        if (ptr == null || ptr.address() == 0L) {
            return new byte[0];
        }
        int byteLen = Math.toIntExact(len);
        MemorySegment view = ptr.reinterpret(byteLen);
        return view.toArray(ValueLayout.JAVA_BYTE);
    }

    private static MemorySegment writePolicy(SegmentAllocator allocator, Policy policy) {
        MemorySegment seg = allocator.allocate(CTAI_POLICY_LAYOUT);
        seg.fill((byte) 0);
        POLICY_PRESET_VH.set(seg, 0L, policy.preset().code());
        POLICY_MIN_EPOCH_VH.set(seg, 0L, policy.minKeyEpoch());
        POLICY_REQ_SIG_VH.set(seg, 0L, (byte) (policy.requireSenderSignature() ? 1 : 0));
        return seg;
    }

    private MemorySegment writeRequiredSeed(SegmentAllocator allocator, byte[] seed, String paramName) {
        Objects.requireNonNull(seed, paramName);
        if (seed.length != Ctqc.SEED_BYTES) {
            int code = CtaiException.ERR_INVALID_KEY_LENGTH;
            throw new CtaiException(code, statusMessage(code), paramName + " length=" + seed.length);
        }
        return allocator.allocateFrom(ValueLayout.JAVA_BYTE, seed);
    }

    private MemorySegment writeOptionalSeed(SegmentAllocator allocator, byte[] seed, String paramName) {
        if (seed == null) {
            return MemorySegment.NULL;
        }
        return writeRequiredSeed(allocator, seed, paramName);
    }

    private static void zeroizeSegment(MemorySegment seg) {
        if (seg != null && seg.address() != 0L && seg.byteSize() > 0L) {
            seg.fill((byte) 0);
        }
    }

    private static void requireNonNegativeEpoch(int epoch, String paramName) {
        if (epoch < 0) {
            throw new IllegalArgumentException(paramName + " must be non-negative: " + epoch);
        }
    }

    private static SliceArg slice(SegmentAllocator allocator, byte[] bytes) {
        if (bytes == null || bytes.length == 0) {
            return new SliceArg(MemorySegment.NULL, 0L);
        }
        return new SliceArg(allocator.allocateFrom(ValueLayout.JAVA_BYTE, bytes), (long) bytes.length);
    }

    private static SliceArg requiredSlice(SegmentAllocator allocator, byte[] bytes) {
        if (bytes.length == 0) {
            // Non-NULL 0-length pointer preserves distinction from C NULL for required key slices.
            return new SliceArg(allocator.allocate(1L), 0L);
        }
        return new SliceArg(allocator.allocateFrom(ValueLayout.JAVA_BYTE, bytes), (long) bytes.length);
    }

    private static SliceArg optionalSlice(SegmentAllocator allocator, byte[] bytes) {
        if (bytes == null) {
            return new SliceArg(MemorySegment.NULL, 0L);
        }
        if (bytes.length == 0) {
            // Non-NULL pointer with length 0 signals Some(&[]) rather than None across ctai-ffi.
            return new SliceArg(allocator.allocate(1L), 0L);
        }
        return new SliceArg(allocator.allocateFrom(ValueLayout.JAVA_BYTE, bytes), (long) bytes.length);
    }

    private static SliceArg buildRequiredSliceArray(
            SegmentAllocator allocator,
            byte[][] items,
            String paramName) {
        int count = items.length;
        if (count == 0) {
            // Non-NULL pointer with count == 0 ensures empty list maps to MALFORMED_HEADER rather than NULL_POINTER.
            return new SliceArg(allocator.allocate(1L), 0L);
        }
        long stride = CTAI_BYTE_SLICE_LAYOUT.byteSize();
        MemorySegment arraySeg = allocator.allocate(CTAI_BYTE_SLICE_LAYOUT, count);
        for (int i = 0; i < count; i++) {
            byte[] item = Objects.requireNonNull(items[i], paramName + "[" + i + "]");
            SliceArg itemArg = requiredSlice(allocator, item);
            long offset = i * stride;
            SLICE_PTR_VH.set(arraySeg, offset, itemArg.ptr());
            writeSizeT(SLICE_LEN_VH, arraySeg, offset, itemArg.len());
        }
        return new SliceArg(arraySeg, (long) count);
    }

    private static SliceArg buildDataSliceArray(
            SegmentAllocator allocator,
            byte[][] items,
            String paramName,
            boolean allowNullElements) {
        int count = items.length;
        if (count == 0) {
            return new SliceArg(MemorySegment.NULL, 0L);
        }
        long stride = CTAI_BYTE_SLICE_LAYOUT.byteSize();
        MemorySegment arraySeg = allocator.allocate(CTAI_BYTE_SLICE_LAYOUT, count);
        for (int i = 0; i < count; i++) {
            byte[] item = items[i];
            if (!allowNullElements) {
                Objects.requireNonNull(item, paramName + "[" + i + "]");
            }
            SliceArg itemArg = slice(allocator, item);
            long offset = i * stride;
            SLICE_PTR_VH.set(arraySeg, offset, itemArg.ptr());
            writeSizeT(SLICE_LEN_VH, arraySeg, offset, itemArg.len());
        }
        return new SliceArg(arraySeg, (long) count);
    }

    private static SliceArg buildOptionalSliceArray(SegmentAllocator allocator, byte[][] items) {
        int count = items.length;
        if (count == 0) {
            return new SliceArg(MemorySegment.NULL, 0L);
        }
        long stride = CTAI_BYTE_SLICE_LAYOUT.byteSize();
        MemorySegment arraySeg = allocator.allocate(CTAI_BYTE_SLICE_LAYOUT, count);
        for (int i = 0; i < count; i++) {
            SliceArg itemArg = optionalSlice(allocator, items[i]);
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

    private static long readSizeT(MemorySegment seg, long offset) {
        if (SIZE_T_IS_64) {
            return seg.get(ValueLayout.JAVA_LONG, offset);
        }
        return Integer.toUnsignedLong(seg.get(ValueLayout.JAVA_INT, offset));
    }

    private static void writeSizeT(MemorySegment seg, long offset, long value) {
        if (SIZE_T_IS_64) {
            seg.set(ValueLayout.JAVA_LONG, offset, value);
        } else {
            seg.set(ValueLayout.JAVA_INT, offset, Math.toIntExact(value));
        }
    }

    private static MethodHandle downcall(
            SymbolLookup lookup,
            String name,
            FunctionDescriptor descriptor) {
        return downcallWithOptions(lookup, name, descriptor);
    }

    /**
     * Binds a guaranteed sub-50 µs, non-blocking, off-heap-only C ABI symbol with
     * {@link Linker.Option#critical(boolean)} ({@code allowHeapAccess = false}).
     *
     * <p><strong>STRICT SAFETY INVARIANT:</strong> NEVER call this helper for heavy or allocating
     * PQC operations ({@code keygen}, ML-DSA, SLH-DSA, FrodoKEM, {@code seal}/{@code open},
     * {@code multi_*}, {@code sign}/{@code verify}, {@code session_initiate}/{@code accept}/
     * {@code rekey}, {@code merkle_sign_batch}, {@code merkle_verify_header}, {@code batch_*},
     * or {@code *_free}). Only the 9 audited sub-50 µs off-heap functions may use critical
     * downcalls, and callers MUST pass strictly off-heap {@link MemorySegment} arguments.
     */
    private static MethodHandle downcallCritical(
            SymbolLookup lookup,
            String name,
            FunctionDescriptor descriptor) {
        return downcallWithOptions(lookup, name, descriptor, CRITICAL_NO_HEAP);
    }

    private static MethodHandle downcallWithOptions(
            SymbolLookup lookup,
            String name,
            FunctionDescriptor descriptor,
            Linker.Option... options) {
        MemorySegment symbol = lookup.find(name)
                .orElseThrow(() -> new UnsatisfiedLinkError("Missing symbol in ctai_ffi: " + name));
        MethodHandle mh = LINKER.downcallHandle(symbol, descriptor, options);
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

    private static final class ScratchSlot {
        final MemorySegment segment = Arena.ofAuto().allocate(SCRATCH_BYTES, 16L);
        boolean inUse;
    }

    /**
     * Thread-local reusable 64 KiB off-heap bump allocator backed by {@link SegmentAllocator#slicingAllocator},
     * spilling cleanly to a confined {@link Arena} when an allocation exceeds remaining scratch space,
     * on re-entrant calls, or on virtual threads. Every used byte in both the thread-local buffer and
     * any overflow segments is unconditionally zeroized on {@link #close()}.
     */
    private static final class ScratchArena implements SegmentAllocator, AutoCloseable {
        private final ScratchSlot slot;
        private final SegmentAllocator slicer;
        private long used;
        private Arena overflowArena;
        private List<MemorySegment> overflowSegments;
        private boolean closed;

        static ScratchArena acquire() {
            if (Thread.currentThread().isVirtual()) {
                return new ScratchArena(null);
            }
            ScratchSlot slot = THREAD_SCRATCH.get();
            if (!slot.inUse) {
                ScratchArena arena = new ScratchArena(slot);
                slot.inUse = true;
                return arena;
            }
            return new ScratchArena(null);
        }

        private ScratchArena(ScratchSlot slot) {
            this.slot = slot;
            this.slicer = slot != null ? SegmentAllocator.slicingAllocator(slot.segment) : null;
        }

        @Override
        public MemorySegment allocate(long byteSize, long byteAlignment) {
            if (byteSize < 0L || byteAlignment <= 0L || Long.bitCount(byteAlignment) != 1) {
                throw new IllegalArgumentException(
                        "Invalid allocation size/alignment: size=" + byteSize + ", align=" + byteAlignment);
            }
            if (slicer != null && byteAlignment <= 16L) {
                long aligned = (used + byteAlignment - 1L) & ~(byteAlignment - 1L);
                if (aligned <= SCRATCH_BYTES && byteSize <= SCRATCH_BYTES - aligned) {
                    try {
                        MemorySegment seg = slicer.allocate(byteSize, byteAlignment);
                        used = aligned + byteSize;
                        return seg;
                    } catch (IndexOutOfBoundsException ignored) {
                        // Fall through to confined overflow arena
                    }
                }
            }
            if (overflowArena == null) {
                overflowArena = Arena.ofConfined();
            }
            if (overflowSegments == null) {
                overflowSegments = new ArrayList<>(4);
            }
            MemorySegment seg = overflowArena.allocate(byteSize, byteAlignment);
            if (byteSize > 0L) {
                overflowSegments.add(seg);
            }
            return seg;
        }

        @Override
        public void close() {
            if (closed) {
                return;
            }
            closed = true;
            try {
                if (slot != null && used > 0L) {
                    slot.segment.asSlice(0L, used).fill((byte) 0);
                    used = 0L;
                }
            } finally {
                try {
                    if (overflowSegments != null) {
                        for (MemorySegment seg : overflowSegments) {
                            zeroizeSegment(seg);
                        }
                        overflowSegments.clear();
                    }
                } finally {
                    try {
                        if (overflowArena != null) {
                            overflowArena.close();
                            overflowArena = null;
                        }
                    } finally {
                        if (slot != null) {
                            slot.inUse = false;
                        }
                    }
                }
            }
        }
    }

    private record SliceArg(MemorySegment ptr, long len) {
    }
}
