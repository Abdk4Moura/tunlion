/* tslint:disable */
/* eslint-disable */

/**
 * The answerer's half: the answer to send, then the keys.
 */
export class ChannelAnswer {
    private constructor();
    free(): void;
    [Symbol.dispose](): void;
    answer(): Uint8Array;
    /**
     * The keys; a second call throws.
     */
    keys(): ChannelKeys;
}

/**
 * Both directions of a keyed link.
 */
export class ChannelKeys {
    private constructor();
    free(): void;
    [Symbol.dispose](): void;
    /**
     * The link identity a proof binds for one end (see `channel::link_identity`).
     */
    linkIdentity(fingerprint: string): string;
    /**
     * Open a sealed message: one kind byte (0 control, 1 frame), then the
     * body. Throws when it does not authenticate.
     */
    open(msg: Uint8Array): Uint8Array;
    openHeartbeat(frame: Uint8Array): Uint8Array | undefined;
    /**
     * Seal a control message (the JSON text).
     */
    sealControl(text: string): Uint8Array;
    /**
     * Seal a data frame (`[sid][offset][payload]`).
     */
    sealFrame(frame: Uint8Array): Uint8Array;
    sealHeartbeat(frame: Uint8Array): Uint8Array;
}

/**
 * The offerer's half of the link key exchange (`channel`): the side that
 * created the DataChannel sends `offer()` first.
 */
export class ChannelOfferer {
    free(): void;
    [Symbol.dispose](): void;
    /**
     * Take the answer; throws the refusal sentence when it is not one.
     * Consumes the key pair: a second call throws.
     */
    finish(answer: Uint8Array, fp_offerer: string, fp_answerer: string): ChannelKeys;
    /**
     * Vector seam: the key pair from a fixed 64-byte seed.
     */
    static fromSeed(seed: Uint8Array): ChannelOfferer;
    constructor();
    offer(): Uint8Array;
}

/**
 * A browser link uses exactly the native manager's transition policy.
 */
export class LinkHeartbeat {
    free(): void;
    [Symbol.dispose](): void;
    acknowledge(nonce: bigint, received_ms: bigint, now_ms: bigint): void;
    advance(verified: boolean, now_ms: bigint): boolean;
    heartbeatSupported(): void;
    constructor(now_ms: bigint);
    probeDue(now_ms: bigint): boolean;
    rttMs(now_ms: bigint): bigint | undefined;
    /**
     * Gathering completed on this generation: ready again, must re-prove.
     */
    transportReady(now_ms: bigint): void;
    /**
     * ICE restart gathering on this generation: hold at Dialing (no ack-age
     * deadlines against a path being rebuilt), mirroring the native
     * registry's gathering branch.
     */
    transportRestarting(): void;
    tryProbe(nonce: bigint, now_ms: bigint): boolean;
    /**
     * The verdict at the browser's monotonic clock time `now_ms` (from
     * `performance.now()`), the same pure decision as the native manager.
     */
    verdictAt(now_ms: bigint): string;
}

/**
 * A live pairing session for the browser (SPAKE2 plus ML-KEM-768). Owns
 * the secret scalar and the decapsulation key.
 */
export class PakeSession {
    free(): void;
    [Symbol.dispose](): void;
    /**
     * Decapsulating side: take the peer's ciphertext. false if malformed.
     */
    absorbCiphertext(ct: Uint8Array): boolean;
    /**
     * The ciphertext to send with our confirmation (encapsulating side).
     */
    ciphertext(): Uint8Array | undefined;
    /**
     * Consume the peer's element and encapsulation key (empty when the
     * payload had none). Returns "ok", "wait" (this side encapsulates and
     * has no key yet; nothing consumed) or "malformed".
     */
    finish(peer_msg: Uint8Array, peer_ek: Uint8Array): string;
    /**
     * Vector seam: [`PakeSession::finish_js`] with fixed encapsulation coins.
     */
    finishWithCoins(peer_msg: Uint8Array, peer_ek: Uint8Array, coins: Uint8Array): string;
    /**
     * Vector seam: a session whose randomness comes from a 32-byte seed.
     */
    static fromSeed(password: Uint8Array, nameplate: Uint8Array, seed: Uint8Array): PakeSession;
    /**
     * Whether the peer's element was consumed.
     */
    hasK(): boolean;
    /**
     * Whether the session key exists (both halves in).
     */
    hasKey(): boolean;
    /**
     * Our ML-KEM-768 encapsulation key, sent with the element.
     */
    kemKey(): Uint8Array;
    /**
     * The 33-byte outbound SPAKE2 element to relay to the peer.
     */
    message(): Uint8Array;
    /**
     * Begin with the OS CSPRNG (crypto.getRandomValues).
     */
    constructor(password: Uint8Array, nameplate: Uint8Array);
    /**
     * The confirmation MAC THIS side sends; None until the session key
     * exists. Handles fingerprint sorting + symmetric role derivation.
     */
    ourConfirm(my_fp: string, their_fp: string, caps: string): Uint8Array | undefined;
    /**
     * The 64-hex pinned secret, from the session key.
     */
    secret(): string | undefined;
    /**
     * Verify the peer's confirmation MAC under the session key.
     */
    verifyPeerConfirm(my_fp: string, their_fp: string, caps: string, received: Uint8Array): boolean;
}

/**
 * Canonicalize a JS string[] capability set (for confirm-MAC parity).
 */
export function canonicalCaps(caps: any[]): string;

/**
 * Answer an offer; throws the refusal sentence when it is not one.
 */
export function channelAnswer(offer: Uint8Array, fp_offerer: string, fp_answerer: string): ChannelAnswer;

/**
 * Vector seam: [`channel_answer`] with fixed encapsulation coins.
 */
export function channelAnswerWithCoins(offer: Uint8Array, fp_offerer: string, fp_answerer: string, coins: Uint8Array): ChannelAnswer;

/**
 * The refusal sentence, so the browser shows the CLI's words.
 */
export function channelRefusalLine(): string;

/**
 * Constant-time MAC comparison exposed for the browser verify step.
 */
export function ctEq(a: Uint8Array, b: Uint8Array): boolean;

/**
 * Normalize a spoken code (mirrors backend `_norm_code`).
 */
export function normCode(raw: string): string;

/**
 * Split a user-CHOSEN code into [password, nameplate_or_empty_string]. The
 * trailing group is the nameplate ONLY if it is 3-5 ASCII digits.
 */
export function splitChosenCode(normalized: string): any[];

/**
 * Split a normalized code into [nameplate, password].
 */
export function splitCode(normalized: string): any[];

export type InitInput = RequestInfo | URL | Response | BufferSource | WebAssembly.Module;

export interface InitOutput {
    readonly memory: WebAssembly.Memory;
    readonly __wbg_linkheartbeat_free: (a: number, b: number) => void;
    readonly linkheartbeat_new: (a: bigint) => number;
    readonly linkheartbeat_heartbeatSupported: (a: number) => void;
    readonly linkheartbeat_tryProbe: (a: number, b: bigint, c: bigint) => number;
    readonly linkheartbeat_probeDue: (a: number, b: bigint) => number;
    readonly linkheartbeat_acknowledge: (a: number, b: bigint, c: bigint, d: bigint) => void;
    readonly linkheartbeat_transportRestarting: (a: number) => void;
    readonly linkheartbeat_transportReady: (a: number, b: bigint) => void;
    readonly linkheartbeat_advance: (a: number, b: number, c: bigint) => number;
    readonly linkheartbeat_verdictAt: (a: number, b: bigint) => [number, number];
    readonly linkheartbeat_rttMs: (a: number, b: bigint) => [number, bigint];
    readonly __wbg_pakesession_free: (a: number, b: number) => void;
    readonly pakesession_new: (a: number, b: number, c: number, d: number) => number;
    readonly pakesession_fromSeed: (a: number, b: number, c: number, d: number, e: number, f: number) => [number, number, number];
    readonly pakesession_finishWithCoins: (a: number, b: number, c: number, d: number, e: number, f: number, g: number) => [number, number];
    readonly pakesession_message: (a: number) => [number, number];
    readonly pakesession_kemKey: (a: number) => [number, number];
    readonly pakesession_finish: (a: number, b: number, c: number, d: number, e: number) => [number, number];
    readonly pakesession_hasK: (a: number) => number;
    readonly pakesession_hasKey: (a: number) => number;
    readonly pakesession_ciphertext: (a: number) => [number, number];
    readonly pakesession_absorbCiphertext: (a: number, b: number, c: number) => number;
    readonly pakesession_ourConfirm: (a: number, b: number, c: number, d: number, e: number, f: number, g: number) => [number, number];
    readonly pakesession_verifyPeerConfirm: (a: number, b: number, c: number, d: number, e: number, f: number, g: number, h: number, i: number) => number;
    readonly pakesession_secret: (a: number) => [number, number];
    readonly __wbg_channelofferer_free: (a: number, b: number) => void;
    readonly channelofferer_new: () => number;
    readonly channelofferer_fromSeed: (a: number, b: number) => [number, number, number];
    readonly channelofferer_offer: (a: number) => [number, number];
    readonly channelofferer_finish: (a: number, b: number, c: number, d: number, e: number, f: number, g: number) => [number, number, number];
    readonly __wbg_channelanswer_free: (a: number, b: number) => void;
    readonly channelanswer_answer: (a: number) => [number, number];
    readonly channelanswer_keys: (a: number) => [number, number, number];
    readonly channelAnswer: (a: number, b: number, c: number, d: number, e: number, f: number) => [number, number, number];
    readonly channelAnswerWithCoins: (a: number, b: number, c: number, d: number, e: number, f: number, g: number, h: number) => [number, number, number];
    readonly __wbg_channelkeys_free: (a: number, b: number) => void;
    readonly channelkeys_sealHeartbeat: (a: number, b: number, c: number) => [number, number];
    readonly channelkeys_openHeartbeat: (a: number, b: number, c: number) => [number, number];
    readonly channelkeys_sealControl: (a: number, b: number, c: number) => [number, number];
    readonly channelkeys_sealFrame: (a: number, b: number, c: number) => [number, number];
    readonly channelkeys_open: (a: number, b: number, c: number) => [number, number, number, number];
    readonly channelkeys_linkIdentity: (a: number, b: number, c: number) => [number, number];
    readonly channelRefusalLine: () => [number, number];
    readonly canonicalCaps: (a: number, b: number) => [number, number];
    readonly ctEq: (a: number, b: number, c: number, d: number) => number;
    readonly normCode: (a: number, b: number) => [number, number];
    readonly splitCode: (a: number, b: number) => [number, number];
    readonly splitChosenCode: (a: number, b: number) => [number, number];
    readonly __wbindgen_malloc: (a: number, b: number) => number;
    readonly __wbindgen_realloc: (a: number, b: number, c: number, d: number) => number;
    readonly __wbindgen_exn_store: (a: number) => void;
    readonly __externref_table_alloc: () => number;
    readonly __wbindgen_externrefs: WebAssembly.Table;
    readonly __wbindgen_free: (a: number, b: number, c: number) => void;
    readonly __externref_table_dealloc: (a: number) => void;
    readonly __externref_drop_slice: (a: number, b: number) => void;
    readonly __wbindgen_start: () => void;
}

export type SyncInitInput = BufferSource | WebAssembly.Module;

/**
 * Instantiates the given `module`, which can either be bytes or
 * a precompiled `WebAssembly.Module`.
 *
 * @param {{ module: SyncInitInput }} module - Passing `SyncInitInput` directly is deprecated.
 *
 * @returns {InitOutput}
 */
export function initSync(module: { module: SyncInitInput } | SyncInitInput): InitOutput;

/**
 * If `module_or_path` is {RequestInfo} or {URL}, makes a request and
 * for everything else, calls `WebAssembly.instantiate` directly.
 *
 * @param {{ module_or_path: InitInput | Promise<InitInput> }} module_or_path - Passing `InitInput` directly is deprecated.
 *
 * @returns {Promise<InitOutput>}
 */
export default function __wbg_init (module_or_path?: { module_or_path: InitInput | Promise<InitInput> } | InitInput | Promise<InitInput>): Promise<InitOutput>;
